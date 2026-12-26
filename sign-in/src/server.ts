/** The HTTP routes: the browser sign-in, and NIP-FA for the Buzz app. */
import { createHash } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { Config, ProviderId } from "./config.ts";
import { PUBKEY, verifyAttestation, verifyProof } from "./nostr.ts";
import { choicePage, NAMES, problemPage, STYLE } from "./page.ts";
import type { Providers } from "./providers.ts";
import { AGENT_SECONDS, now, secret, type Session, type Store } from "./store.ts";
import type { Tokens } from "./tokens.ts";

const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
const SESSION_TYPE = "urn:nostr:params:oauth:token-type:nip-fa-session";
const AGENT_GRANT_TYPE = "urn:nostr:params:oauth:token-type:nip-fi-agent-grant";
const COOKIE = "buzz_sign_in";
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
/** Requests a minute from one address. An office can share one. */
const REQUESTS_A_MINUTE = 600;

const PAGE_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": `default-src 'none'; style-src 'sha256-${createHash("sha256").update(STYLE).digest("base64")}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
};

/** A JSON denial, by its NIP-FA code. */
class Denial extends Error {
  status: number;
  constructor(status: number, code: string) {
    super(code);
    this.status = status;
  }
}
/** An error's own words and its causes', without the claims they may carry. */
const explain = (error: unknown): string =>
  error instanceof Error
    ? [error.message, ...(error.cause ? [explain(error.cause)] : [])].join(": ")
    : "";
/** A page that ends the browser's sign-in. */
class Problem extends Error {}

type Context = { request: IncomingMessage; response: ServerResponse; url: URL };
type Route = (context: Context) => unknown;

/** Serves `config.url`, the `{adapter_base}` that clients are given. */
export function createSignInServer(
  config: Config,
  store: Store,
  tokens: Tokens,
  providers: Providers,
): Server {
  const base = new URL(config.url).pathname.replace(/\/$/, "");
  const invalid = () => new Denial(400, "invalid_request");

  // ── Requests ──────────────────────────────────────────────────────────

  const header = (request: IncomingMessage, name: string) => {
    const values = request.headersDistinct[name] ?? [];
    if (values.length > 1) throw invalid();
    return values[0];
  };
  const bearer = (request: IncomingMessage) => {
    const value = header(request, "authorization");
    if (value === undefined) return undefined;
    const token = /^Bearer +(\S+)$/i.exec(value)?.[1];
    if (!token) throw invalid();
    return token;
  };
  const signedIn = (request: IncomingMessage): Session => {
    const token = bearer(request);
    if (!token) throw new Denial(401, "session_required");
    const session = store.session(token);
    if (!session) throw new Denial(401, "session_expired");
    return session;
  };
  const body = async (request: IncomingMessage, type: string, limit: number) => {
    if (
      header(request, "content-encoding") !== undefined ||
      header(request, "content-type")?.split(";")[0]?.trim().toLowerCase() !== type
    )
      throw invalid();
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      size += chunk.length;
      if (size > limit) throw new Denial(413, "request_too_large");
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  };
  /** Exactly the named string fields of a JSON object. */
  const fields = <Name extends string>(raw: Buffer, ...names: Name[]) => {
    let value: unknown;
    try {
      value = JSON.parse(raw.toString("utf8"));
    } catch {
      throw invalid();
    }
    if (
      typeof value !== "object" ||
      value === null ||
      Object.keys(value).length !== names.length ||
      !names.every((name) => typeof (value as Record<string, unknown>)[name] === "string")
    )
      throw invalid();
    return value as Record<Name, string>;
  };
  /** Exactly the named fields of a form, each once. */
  const form = <Name extends string>(raw: Buffer, ...names: Name[]) => {
    const values = [...new URLSearchParams(raw.toString("utf8"))];
    const found = Object.fromEntries(values);
    if (values.length !== names.length || !names.every((name) => name in found))
      throw invalid();
    return found as Record<Name, string>;
  };
  const json = (response: ServerResponse, value: unknown, status = 200) => {
    response.writeHead(status, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    response.end(JSON.stringify(value));
  };

  // ── The browser ───────────────────────────────────────────────────────

  const html = (response: ServerResponse, text: string, status = 200) => {
    response.writeHead(status, PAGE_HEADERS);
    response.end(text);
  };
  const redirect = (response: ServerResponse, to: URL | string) => {
    response.writeHead(302, {
      Location: String(to),
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
    });
    response.end();
  };
  const browser = (request: IncomingMessage) =>
    request.headers.cookie
      ?.split(/; */)
      .find((cookie) => cookie.startsWith(`${COOKIE}=`))
      ?.slice(COOKIE.length + 1);
  const login = (request: IncomingMessage, id: string | null) => {
    const found = store.login(id ?? "", browser(request) ?? "");
    if (!found)
      throw new Problem("This sign-in expired or was already used. Start again from Buzz.");
    return found;
  };
  const choices = (id: string, problem?: string) =>
    choicePage(
      config.providers.map((provider) => ({
        id: provider.id,
        href: `${base}/login/${provider.id}?login=${id}`,
      })),
      problem,
    );
  const sendToProvider = async (
    response: ServerResponse,
    id: ProviderId,
    login: string,
    chooseAccount: boolean,
  ) => {
    let step: Awaited<ReturnType<Providers["start"]>>;
    try {
      step = await providers.start(id, login, chooseAccount);
    } catch (error) {
      console.error(`Could not start a ${NAMES[id]} sign-in: ${explain(error)}`);
      html(response, choices(login, `Couldn’t reach ${NAMES[id]}. Try again in a moment.`), 502);
      return;
    }
    store.chooseProvider(login, id, step.verifier, step.nonce);
    redirect(response, step.url);
  };

  const start: Route = async ({ request, response, url }) => {
    const only = (name: string) => {
      const values = url.searchParams.getAll(name);
      return values.length === 1 ? (values[0] ?? "") : "";
    };
    const return_to = only("return_to");
    const callback = URL.parse(return_to);
    // The app's own listener on this computer, and nowhere else.
    if (
      callback?.protocol !== "http:" ||
      !/^http:\/\/(127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/.test(return_to) ||
      callback.hash ||
      !TOKEN.test(only("handoff_challenge")) ||
      only("handoff_challenge_method") !== "S256" ||
      url.searchParams.has("dpop_jkt")
    )
      throw new Problem("This sign-in link isn’t valid. Start again from Buzz.");
    const cookie = browser(request) ?? secret();
    const chooseAccount = url.searchParams.get("prompt") === "login";
    const id = store.startLogin({
      browser: cookie,
      return_to,
      challenge: only("handoff_challenge"),
      choose_account: Number(chooseAccount),
    });
    response.setHeader(
      "Set-Cookie",
      `${COOKIE}=${cookie}; Path=${base || "/"}; Max-Age=600; HttpOnly; Secure; SameSite=Lax`,
    );
    const [provider, other] = config.providers;
    if (provider && !other)
      return sendToProvider(response, provider.id, id, chooseAccount);
    html(response, choices(id));
  };

  const choose =
    (id: ProviderId): Route =>
    ({ request, response, url }) => {
      const current = login(request, url.searchParams.get("login"));
      return sendToProvider(response, id, current.id, !!current.choose_account);
    };

  const callback =
    (id: ProviderId): Route =>
    async ({ request, response, url }) => {
      const current = login(request, url.searchParams.get("state"));
      const retry = (problem: string, status: number) =>
        html(response, choices(current.id, problem), status);
      if (
        current.provider !== id ||
        !current.nonce ||
        !store.endProviderStep(current.id, current.nonce)
      )
        return retry("That sign-in was already used. Choose an account again.", 400);
      if (url.searchParams.has("error")) {
        // Such as access_denied when the person cancels, or the tenant's refusal.
        console.warn(
          `${NAMES[id]} refused a sign-in:`,
          JSON.stringify(url.searchParams.get("error")),
          JSON.stringify(url.searchParams.get("error_description")),
        );
        return retry(`${NAMES[id]} didn’t finish signing you in. Try again.`, 403);
      }
      let answer: Awaited<ReturnType<Providers["finish"]>>;
      try {
        answer = await providers.finish(id, current, url.search);
      } catch (error) {
        console.error(`A ${NAMES[id]} sign-in failed: ${explain(error)}`);
        return retry(`${NAMES[id]} didn’t finish signing you in. Try again.`, 502);
      }
      const code = answer.person && store.finishLogin(current, answer.person);
      if (!code) {
        // Otherwise the provider would silently use the same account again.
        store.chooseAnotherAccount(current.id);
        return retry(
          `${answer.email} can’t use this Buzz. Choose another account, or ask your administrator for access.`,
          403,
        );
      }
      const to = new URL(current.return_to);
      to.searchParams.set("code", code);
      redirect(response, to);
    };

  // ── The app (NIP-FA) ──────────────────────────────────────────────────

  const describe = (session: Session) => ({
    expires_at: new Date(session.expires_at * 1000).toISOString().replace(".000Z", "Z"),
    email: session.email,
    profile_projection: null,
    ...(session.provider === "microsoft" &&
      config.microsoftApp && { microsoft: config.microsoftApp }),
  });
  /** The body's proven key, for this server's relay. */
  const assertionRequest = (request: IncomingMessage, path: string, raw: Buffer) => {
    const { relay_url, nostr_pubkey } = fields(raw, "relay_url", "nostr_pubkey");
    const header_ = header(request, "nostr-authorization");
    if (!PUBKEY.test(nostr_pubkey) || header_ === undefined) throw invalid();
    if (relay_url !== config.relay) throw new Denial(403, "authorization_denied");
    const proof = verifyProof(header_, {
      url: `${config.url}${path}`,
      body: raw,
      pubkey: nostr_pubkey,
      now: now(),
    });
    if (!proof) throw new Denial(403, "invalid_proof");
    return { pubkey: nostr_pubkey, proof };
  };

  const exchange: Route = async ({ request, response }) => {
    const { code, handoff_secret } = fields(
      await body(request, "application/json", 4096),
      "code",
      "handoff_secret",
    );
    const token = store.exchange(code, handoff_secret, config.sessionSeconds);
    const session = token && store.session(token);
    if (!session) throw invalid();
    json(response, { session_token: token, ...describe(session) });
  };

  const personAssertion: Route = async ({ request, response }) => {
    const session = signedIn(request);
    const raw = await body(request, "application/json", 4096);
    const path = "/v1/identity/assertions";
    const { pubkey, proof } = assertionRequest(request, path, raw);
    if (proof.nonce && !store.useProof(proof.id)) throw new Denial(403, "invalid_proof");
    if (!store.bind(session.id, pubkey)) throw new Denial(403, "binding_mismatch");
    json(response, await tokens.person(session.id, pubkey, session.expires_at));
  };

  const agentGrant: Route = async ({ request, response }) => {
    if (request.headers.authorization !== undefined || request.headers.cookie !== undefined)
      throw invalid();
    const header_ = header(request, "nostr-authorization");
    const raw = await body(request, "application/x-www-form-urlencoded", 8192);
    const sent = form(
      raw,
      "grant_type",
      "subject_token",
      "subject_token_type",
      "requested_token_type",
      "agent_pubkey",
      "owner_attestation",
    );
    const proof =
      header_ !== undefined &&
      verifyProof(header_, {
        url: `${config.url}/v1/nip-fi/agent-grant`,
        body: raw,
        pubkey: sent.agent_pubkey,
        now: now(),
      });
    const session = store.session(sent.subject_token);
    if (
      sent.grant_type !== GRANT_TYPE ||
      sent.subject_token_type !== SESSION_TYPE ||
      sent.requested_token_type !== AGENT_GRANT_TYPE ||
      !proof ||
      !session ||
      !store.useProof(proof.id)
    )
      throw invalid();
    const owner = verifyAttestation(sent.owner_attestation, sent.agent_pubkey);
    const grant = owner && store.enrollAgent(session.id, owner, sent.agent_pubkey);
    if (!grant) throw new Denial(400, "invalid_grant");
    json(response, {
      access_token: grant,
      issued_token_type: AGENT_GRANT_TYPE,
      token_type: "N_A",
      expires_in: session.last_sign_in + AGENT_SECONDS - now(),
      nostr_owner_pubkey: owner,
      nip_fi_issuer: config.url,
    });
  };

  const agentAssertion: Route = async ({ request, response }) => {
    const grant = bearer(request);
    const agent = grant && store.agentByGrant(grant);
    if (!agent) throw new Denial(401, "invalid_grant");
    const raw = await body(request, "application/json", 4096);
    const path = "/v1/nip-fi/agent-assertion";
    const { pubkey, proof } = assertionRequest(request, path, raw);
    if (pubkey !== agent.pubkey) throw invalid();
    if (!store.useProof(proof.id)) throw invalid();
    json(response, await tokens.agent(agent.account, pubkey, agent.owner));
  };

  const agentRevoke: Route = async ({ request, response }) => {
    const session = signedIn(request);
    const raw = await body(request, "application/x-www-form-urlencoded", 1024);
    const { agent_pubkey } = form(raw, "agent_pubkey");
    if (!store.revokeAgent(session.id, agent_pubkey))
      throw new Denial(404, "agent_not_found");
    // The revocation stands. A failure here is answered 503, and the client's
    // retry disconnects again.
    await tokens.disconnect(agent_pubkey);
    json(response, { revoked: true });
  };

  const signOut: Route = ({ request, response }) => {
    // The Buzz app names its session in this header, and only here.
    const token = header(request, "x-bb-session-credential") ?? bearer(request);
    if (token) store.signOut(token);
    json(response, {});
  };

  const routes = new Map<string, Route>([
    ["GET /healthz", ({ response }) => json(response, { ok: true })],
    ["GET /.well-known/jwks.json", ({ response }) => json(response, tokens.jwks)],
    ["GET /v1/login/start", start],
    ["POST /v1/login/exchange", exchange],
    ["GET /v1/session", ({ request, response }) => json(response, describe(signedIn(request)))],
    ["POST /v1/identity/assertions", personAssertion],
    ["POST /v1/nip-fi/agent-grant", agentGrant],
    ["POST /v1/nip-fi/agent-assertion", agentAssertion],
    ["POST /v1/nip-fi/agent-revoke", agentRevoke],
    ["POST /v1/auth/logout", signOut],
    ...config.providers.flatMap(({ id }): [string, Route][] => [
      [`GET /login/${id}`, choose(id)],
      [`GET /callback/${id}`, callback(id)],
    ]),
  ]);

  const counts = new Map<string, number>();
  const minute = setInterval(() => {
    counts.clear();
    store.prune();
  }, 60_000).unref();
  const limit = (request: IncomingMessage) => {
    // The proxy in front appends the address it saw; earlier ones are claims.
    const forwarded = request.headers["x-forwarded-for"];
    const address =
      String(forwarded ?? "").split(",").at(-1)?.trim() || String(request.socket.remoteAddress);
    const count = (counts.get(address) ?? 0) + 1;
    counts.set(address, count);
    return count <= REQUESTS_A_MINUTE;
  };

  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://sign-in");
    const path = url.pathname.startsWith(`${base}/`) ? url.pathname.slice(base.length) : "";
    const route = routes.get(`${request.method} ${path}`);
    try {
      if (!route) return json(response, { error: "not_found" }, 404);
      if (path !== "/healthz" && !limit(request)) {
        response.setHeader("Retry-After", "30");
        throw new Denial(429, "rate_limited");
      }
      await route({ request, response, url });
    } catch (error) {
      if (response.headersSent) return response.destroy();
      if (error instanceof Problem) return html(response, problemPage(error.message), 400);
      if (error instanceof Denial) {
        // An unread body would otherwise be taken for the next request.
        if (!request.complete) response.setHeader("Connection", "close");
        return json(response, { error: error.message }, error.status);
      }
      console.error(`${request.method} ${path} failed:`, error);
      json(response, { error: "issuance_unavailable" }, 503);
    }
  });
  server.requestTimeout = 30_000;
  server.on("close", () => clearInterval(minute));
  return server;
}
