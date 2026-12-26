import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { schnorr } from "@noble/curves/secp256k1.js";
import { createLocalJWKSet, jwtVerify } from "jose";
import { readConfig } from "../src/config.ts";
import { createProviders } from "../src/providers.ts";
import { createSignInServer } from "../src/server.ts";
import { openStore, type Store } from "../src/store.ts";
import { openTokens } from "../src/tokens.ts";
import { standInProvider, standInRelay } from "./stand-in.ts";

const TENANT = "11111111-2222-3333-4444-555555555555";
const RELAY = "wss://buzz.example.org";
const URL_ = "https://buzz.example.org/sign-in";
const RETURN_TO = "http://127.0.0.1:43210/callback/abc";

const APP = "99999999-2222-3333-4444-555555555555";

const settings = {
  RELAY_URL: RELAY,
  BUZZ_RELAY_INTERNAL_URL: "http://relay:3000",
  GOOGLE_CLIENT_ID: "google-client",
  GOOGLE_CLIENT_SECRET: "google-secret",
  GOOGLE_ALLOWED: "example.org, friend@gmail.com",
  MICROSOFT_TENANT_ID: TENANT,
  MICROSOFT_CLIENT_ID: "microsoft-client",
  MICROSOFT_CLIENT_SECRET: "microsoft-secret",
  MICROSOFT_APP_CLIENT_ID: APP,
};

let google: Awaited<ReturnType<typeof standInProvider>>;
let microsoft: typeof google;
let relay: Awaited<ReturnType<typeof standInRelay>>;
let directory: string;
let store: Store;
let origin: string;
let stop: () => void;

before(async () => {
  google = await standInProvider("google-client", "google-secret");
  microsoft = await standInProvider("microsoft-client", "microsoft-secret");
  relay = await standInRelay();
});
after(() => {
  for (const server of [google, microsoft, relay]) server.close();
});
beforeEach(async () => {
  google.claims = {
    sub: "g-1",
    email: "Ada@example.org",
    email_verified: true,
    hd: "example.org",
  };
  microsoft.claims = {
    sub: "pairwise",
    oid: "m-1",
    preferred_username: "grace@corp.example",
  };
  google.forged = microsoft.forged = {};
  relay.commands = [];
  relay.status = 200;
  directory = await mkdtemp(join(tmpdir(), "buzz-sign-in-"));
  const read = readConfig(settings);
  const config = {
    ...read,
    data: directory,
    relayApi: relay.url,
    providers: read.providers.map((provider) => ({
      ...provider,
      issuer: (provider.id === "google" ? google : microsoft).issuer,
    })),
  };
  store = openStore(directory);
  const server = createSignInServer(
    config,
    store,
    await openTokens(config),
    createProviders(config, true),
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  stop = () => {
    server.close();
    server.closeAllConnections();
  };
});
afterEach(async () => {
  stop();
  store.close();
  await rm(directory, { recursive: true });
});

// ── A browser and an app ────────────────────────────────────────────────

const sha256 = (value: string) => createHash("sha256").update(value).digest();
/** The public address, as the proxy maps it to this server. */
const local = (url: string) => url.replace("https://buzz.example.org", origin);

function startUrl(challenge: string, change: Record<string, string> = {}) {
  const query = new URLSearchParams({
    return_to: RETURN_TO,
    handoff_challenge: challenge,
    handoff_challenge_method: "S256",
    ...change,
  });
  return `${origin}/sign-in/v1/login/start?${query}`;
}

/** Signs in through the pages, up to where the browser returns to the app. */
async function browse(provider: "google" | "microsoft", change?: Record<string, string>) {
  const secret = randomBytes(32).toString("base64url");
  const page = await fetch(startUrl(sha256(secret).toString("base64url"), change));
  const cookie = page.headers.get("set-cookie")?.split(";")[0] ?? "";
  const text = await page.text();
  const link = new RegExp(`href="(/sign-in/login/${provider}[^"]+)"`).exec(text)?.[1];
  assert.ok(link, text);
  const step = async (url: string) =>
    fetch(url, { redirect: "manual", headers: { cookie } });
  const toProvider = await step(origin + link);
  const back = await step(toProvider.headers.get("location") ?? "");
  const callback = local(back.headers.get("location") ?? "");
  const done = await step(callback);
  return { secret, cookie, callback, link, done };
}
async function signIn(provider: "google" | "microsoft" = "google") {
  const { secret, done } = await browse(provider);
  const location = new URL(done.headers.get("location") ?? "about:blank");
  assert.equal(`${location.origin}${location.pathname}`, RETURN_TO, await done.text());
  const response = await post("/v1/login/exchange", {
    code: location.searchParams.get("code"),
    handoff_secret: secret,
  });
  assert.equal(response.status, 200);
  return (await response.json()) as { session_token: string; expires_at: string; email: string };
}

function person() {
  const key = schnorr.utils.randomSecretKey();
  const pubkey = Buffer.from(schnorr.getPublicKey(key)).toString("hex");
  const sign = (message: Uint8Array) => Buffer.from(schnorr.sign(message, key)).toString("hex");
  return {
    pubkey,
    sign,
    proof(path: string, body: string, at = Date.now() / 1000, nonce = randomBytes(16)) {
      const event = [
        0,
        pubkey,
        Math.floor(at),
        27235,
        [
          ["u", `${URL_}${path}`],
          ["method", "POST"],
          ["payload", sha256(body).toString("hex")],
          ["nonce", nonce.toString("hex")],
        ],
        "",
      ] as const;
      const id = sha256(JSON.stringify(event));
      return `Nostr ${Buffer.from(
        JSON.stringify({
          id: id.toString("hex"),
          pubkey,
          created_at: event[2],
          kind: event[3],
          tags: event[4],
          content: "",
          sig: sign(id),
        }),
      ).toString("base64")}`;
    },
  };
}
type Person = ReturnType<typeof person>;

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(`${origin}/sign-in${path}`, {
    method: "POST",
    headers: {
      "Content-Type":
        body instanceof URLSearchParams
          ? "application/x-www-form-urlencoded"
          : "application/json",
      ...headers,
    },
    body: body instanceof URLSearchParams ? String(body) : JSON.stringify(body),
  });

function assertion(token: string, who: Person, path = "/v1/identity/assertions", relay_url = RELAY) {
  const body = { relay_url, nostr_pubkey: who.pubkey };
  return post(path, body, {
    Authorization: `Bearer ${token}`,
    "Nostr-Authorization": who.proof(path, JSON.stringify(body)),
  });
}
function enroll(token: string, owner: Person, agent: Person, conditions = "") {
  const path = "/v1/nip-fi/agent-grant";
  const signature = owner.sign(sha256(`nostr:agent-auth:${agent.pubkey}:${conditions}`));
  const form = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token: token,
    subject_token_type: "urn:nostr:params:oauth:token-type:nip-fa-session",
    requested_token_type: "urn:nostr:params:oauth:token-type:nip-fi-agent-grant",
    agent_pubkey: agent.pubkey,
    owner_attestation: JSON.stringify(["auth", owner.pubkey, conditions, signature]),
  });
  return post(path, form, { "Nostr-Authorization": agent.proof(path, String(form)) });
}
async function denied(response: Response, status: number, code: string) {
  assert.deepEqual([response.status, await response.json()], [status, { error: code }]);
}
async function verify(token: string, typ: string) {
  const jwks = await (await fetch(`${origin}/sign-in/.well-known/jwks.json`)).json();
  return (
    await jwtVerify(token, createLocalJWKSet(jwks as never), {
      typ,
      issuer: URL_,
      audience: "https://buzz.example.org",
    })
  ).payload;
}

// ── Signing in ──────────────────────────────────────────────────────────

for (const [provider, email] of [
  ["google", "ada@example.org"],
  ["microsoft", "grace@corp.example"],
] as const)
  test(`signs in with ${provider} and vouches for the person's key`, async () => {
    const session = await signIn(provider);
    assert.equal(session.email, email);
    const check = await fetch(`${origin}/sign-in/v1/session`, {
      headers: { Authorization: `Bearer ${session.session_token}` },
    });
    assert.deepEqual(await check.json(), {
      expires_at: session.expires_at,
      email,
      profile_projection: null,
      // For connecting Teams and Outlook, which a Google account has neither of.
      ...(provider === "microsoft" && {
        microsoft: { tenant_id: TENANT, app_client_id: APP },
      }),
    });

    const who = person();
    const response = await assertion(session.session_token, who);
    assert.equal(response.status, 200);
    const issued = (await response.json()) as { assertion: string; expires_at: number };
    const claims = await verify(issued.assertion, "nip-fi+jwt");
    assert.equal(claims.nostr_pubkey, who.pubkey);
    assert.equal(claims.exp, issued.expires_at);
    assert.ok(!JSON.stringify(claims).includes(email));
  });

test("lets in only the Google accounts it was told to", async () => {
  const refused = async (claims: object) => {
    google.claims = { sub: "x", email_verified: true, ...claims };
    const { done, link, cookie } = await browse("google");
    assert.equal(done.status, 403);
    assert.match(await done.text(), /can’t use this Buzz/);
    // Choosing again asks Google for another account.
    await fetch(origin + link, { headers: { cookie }, redirect: "manual" })
      .then((step) => fetch(step.headers.get("location") ?? "", { redirect: "manual" }));
    assert.equal(google.asked?.get("prompt"), "select_account");
  };
  await refused({ email: "stranger@gmail.com" });
  await refused({ email: "ada@other.example", hd: "other.example" });
  // An address at the domain that its Workspace does not vouch for.
  await refused({ email: "ada@example.org" });
  await refused({ email: "friend@gmail.com", email_verified: false });

  google.claims = { sub: "f", email: "friend@gmail.com", email_verified: true };
  assert.equal((await signIn()).email, "friend@gmail.com");
});

test("refuses an ID token that is not for this sign-in", async () => {
  for (const forged of [
    { iss: "https://issuer.example" },
    { aud: "another-client" },
    { nonce: "another" },
  ]) {
    microsoft.forged = forged;
    assert.equal((await browse("microsoft")).done.status, 502, JSON.stringify(forged));
  }
  assert.equal(store.accounts().length, 0);
});

test("a provider's answer works once, in the browser that asked", async () => {
  const { callback, cookie, done } = await browse("google");
  assert.equal(done.status, 302);
  assert.equal((await fetch(callback, { headers: { cookie } })).status, 400);

  const page = await fetch(startUrl(sha256("x").toString("base64url")));
  const link = /href="(\/sign-in\/login\/google[^"]+)"/.exec(await page.text())?.[1];
  assert.equal((await fetch(origin + link, { redirect: "manual" })).status, 400);
});

test("returns only to the app on this computer", async () => {
  const challenge = sha256("x").toString("base64url");
  const changes: Record<string, string>[] = [
    { return_to: "http://localhost:1/" },
    { return_to: "http://127.0.0.2:1/" },
    { return_to: "http://127.0.0.1@evil.example/" },
    { return_to: "https://127.0.0.1:1/" },
    { return_to: "https://evil.example/" },
    { handoff_challenge_method: "plain" },
    { handoff_challenge: "short" },
    { dpop_jkt: challenge },
  ];
  for (const change of changes)
    assert.equal((await fetch(startUrl(challenge, change))).status, 400, JSON.stringify(change));
  assert.equal((await fetch(startUrl(challenge, { return_to: "http://[::1]:9/x" }))).status, 200);
});

test("a code needs its secret and works once", async () => {
  const wrong = await browse("google");
  const code = new URL(wrong.done.headers.get("location") ?? "").searchParams.get("code");
  await denied(await post("/v1/login/exchange", { code, handoff_secret: "no" }), 400, "invalid_request");
  await denied(
    await post("/v1/login/exchange", { code, handoff_secret: wrong.secret }),
    400,
    "invalid_request",
  );
});

test("signs out with the header the app sends", async () => {
  const { session_token } = await signIn();
  await post("/v1/auth/logout", {}, { "X-BB-Session-Credential": session_token });
  await denied(await assertion(session_token, person()), 401, "session_expired");
});

// ── Keys ────────────────────────────────────────────────────────────────

test("an account keeps one key, and a key one account", async () => {
  const [ada, grace] = [await signIn(), await signIn("microsoft")];
  const [first, second] = [person(), person()];
  assert.equal((await assertion(ada.session_token, first)).status, 200);
  await denied(await assertion(ada.session_token, second), 403, "binding_mismatch");
  await denied(await assertion(grace.session_token, first), 403, "binding_mismatch");
  // The refused tries bound nothing.
  assert.equal((await assertion(grace.session_token, second)).status, 200);
});

test("refuses other relays, stale, borrowed and replayed proofs", async () => {
  const { session_token } = await signIn();
  const [who, other] = [person(), person()];
  const path = "/v1/identity/assertions";
  const body = { relay_url: RELAY, nostr_pubkey: who.pubkey };
  const send = (proof: string, sent: object = body) =>
    post(path, sent, { Authorization: `Bearer ${session_token}`, "Nostr-Authorization": proof });
  const text = JSON.stringify(body);

  await denied(
    await assertion(session_token, who, path, "wss://other.example"),
    403,
    "authorization_denied",
  );
  await denied(await send(who.proof(path, text, Date.now() / 1000 - 130)), 403, "invalid_proof");
  await denied(await send(other.proof(path, text)), 403, "invalid_proof");
  await denied(await send(who.proof("/v1/other", text)), 403, "invalid_proof");
  await denied(await send(who.proof(path, `${text} `)), 403, "invalid_proof");
  await denied(await send(who.proof(path, text), { ...body, extra: "" }), 400, "invalid_request");
  const proof = who.proof(path, text);
  assert.equal((await send(proof)).status, 200);
  await denied(await send(proof), 403, "invalid_proof");
  await denied(
    await post(path, { relay_url: "x".repeat(5000), nostr_pubkey: "" }, {
      Authorization: `Bearer ${session_token}`,
    }),
    413,
    "request_too_large",
  );
});

// ── Agents ──────────────────────────────────────────────────────────────

const AGENT = "/v1/nip-fi/agent-assertion";
const bob = { sub: "g-2", email: "bob@example.org", email_verified: true, hd: "example.org" };

test("vouches for an owner's agent until it is revoked", async () => {
  const { session_token } = await signIn();
  const [owner, agent] = [person(), person()];
  // Not before the owner's own key is known.
  await denied(await enroll(session_token, owner, agent), 400, "invalid_grant");
  await assertion(session_token, owner);
  await denied(await enroll(session_token, owner, agent, "kind=1"), 400, "invalid_grant");
  await denied(await enroll(session_token, person(), agent), 400, "invalid_grant");

  const response = await enroll(session_token, owner, agent);
  assert.equal(response.status, 200);
  const { access_token, ...grant } = (await response.json()) as Record<string, string>;
  assert.deepEqual(grant, {
    issued_token_type: "urn:nostr:params:oauth:token-type:nip-fi-agent-grant",
    token_type: "N_A",
    expires_in: 30 * 86_400,
    nostr_owner_pubkey: owner.pubkey,
    nip_fi_issuer: URL_,
  });
  const issued = await assertion(access_token ?? "", agent, AGENT);
  const claims = await verify(((await issued.json()) as { assertion: string }).assertion, "nip-fi-agent+jwt");
  assert.equal(claims.nostr_pubkey, agent.pubkey);
  assert.equal(claims.nostr_owner_pubkey, owner.pubkey);
  await denied(await assertion(session_token, agent, AGENT), 401, "invalid_grant");

  // Someone else can neither take nor revoke it, nor use its key as their own.
  google.claims = bob;
  const other = await signIn();
  await denied(await assertion(other.session_token, agent), 403, "binding_mismatch");
  const stranger = person();
  await assertion(other.session_token, stranger);
  await denied(await enroll(other.session_token, stranger, agent), 400, "invalid_grant");
  const revoke = (token: string) =>
    post("/v1/nip-fi/agent-revoke", new URLSearchParams({ agent_pubkey: agent.pubkey }), {
      Authorization: `Bearer ${token}`,
    });
  await denied(await revoke(other.session_token), 404, "agent_not_found");

  // A relay that is down leaves the agent revoked, and asks for another try.
  relay.status = 503;
  await denied(await revoke(session_token), 503, "issuance_unavailable");
  await denied(await assertion(access_token ?? "", agent, AGENT), 401, "invalid_grant");
  relay.status = 200;
  assert.equal((await revoke(session_token)).status, 200);
  const command = relay.commands.at(-1);
  assert.deepEqual(command?.body, { pubkey: agent.pubkey });
  const signed = await verify(command?.token ?? "", "nip-fi-command+jwt");
  assert.equal(signed.target_pubkey, agent.pubkey);
  assert.equal(signed.sub, "buzz-sign-in");
  await denied(await enroll(session_token, owner, agent), 400, "invalid_grant");
});

test("blocking ends a person's sessions and agents, and later sign-ins", async () => {
  const { session_token } = await signIn();
  const [owner, agent] = [person(), person()];
  await assertion(session_token, owner);
  const { access_token } = (await (await enroll(session_token, owner, agent)).json()) as Record<string, string>;
  const [account] = store.accounts();
  store.block(account?.id ?? "");
  await denied(await assertion(session_token, owner), 401, "session_expired");
  await denied(await assertion(access_token ?? "", agent, AGENT), 401, "invalid_grant");
  assert.equal((await browse("google")).done.status, 403);

  // Unblocking restores neither; it takes a new sign-in.
  store.endAccess(account?.id ?? "");
  store.unblock(account?.id ?? "");
  await denied(await assertion(session_token, owner), 401, "session_expired");
  await denied(await assertion(access_token ?? "", agent, AGENT), 401, "invalid_grant");
  assert.equal((await assertion((await signIn()).session_token, owner)).status, 200);
});

// ── Settings ────────────────────────────────────────────────────────────

test("refuses settings that would let everyone in", () => {
  const wrong = (change: Record<string, string>, message: RegExp) =>
    assert.throws(() => readConfig({ ...settings, ...change }), message);
  wrong({ GOOGLE_ALLOWED: "" }, /GOOGLE_ALLOWED/);
  wrong({ GOOGLE_ALLOWED: "gmail.com" }, /each Gmail address/);
  wrong({ MICROSOFT_TENANT_ID: "common" }, /tenant/);
  // One registration for both would let this server read people's email.
  wrong({ MICROSOFT_CLIENT_ID: APP }, /must not be/);
  wrong({ RELAY_URL: "ws://buzz.example.org" }, /wss/);
  assert.throws(() => readConfig({ RELAY_URL: RELAY, BUZZ_RELAY_INTERNAL_URL: "http://relay:3000" }), /Google or the Microsoft/);
  const googleOnly = readConfig({
    RELAY_URL: "wss://localhost:3443",
    BUZZ_RELAY_INTERNAL_URL: "http://relay:3000",
    GOOGLE_CLIENT_ID: "id",
    GOOGLE_CLIENT_SECRET: "secret",
    GOOGLE_ALLOWED: "example.org",
  });
  assert.equal(googleOnly.url, "https://localhost:3443/sign-in");
  assert.deepEqual(googleOnly.providers.map(({ id }) => id), ["google"]);
});
