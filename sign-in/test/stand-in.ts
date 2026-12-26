/** Stands in for Google and Microsoft: an OpenID Connect provider that signs
 * in `claims` at once, and a relay that records disconnects. */
import { createHash, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

export async function standInProvider(clientId: string, clientSecret: string) {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...(await exportJWK(publicKey)), kid: "one", alg: "RS256", use: "sig" };
  const codes = new Map<string, URLSearchParams>();
  const state = {
    issuer: "",
    claims: {} as Record<string, unknown>,
    /** Replaces the ID token's issuer, nonce or audience. */
    forged: {} as Record<string, unknown>,
    asked: undefined as URLSearchParams | undefined,
    close: () => server.close(),
  };
  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? "", state.issuer);
    const json = (value: unknown, status = 200) => {
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(value));
    };
    if (url.pathname === "/.well-known/openid-configuration")
      return json({
        issuer: state.issuer,
        authorization_endpoint: `${state.issuer}/authorize`,
        token_endpoint: `${state.issuer}/token`,
        jwks_uri: `${state.issuer}/jwks`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        code_challenge_methods_supported: ["S256"],
      });
    if (url.pathname === "/jwks") return json({ keys: [jwk] });
    if (url.pathname === "/authorize") {
      state.asked = url.searchParams;
      const code = randomUUID();
      codes.set(code, url.searchParams);
      const to = new URL(url.searchParams.get("redirect_uri") ?? "");
      to.searchParams.set("code", code);
      to.searchParams.set("state", url.searchParams.get("state") ?? "");
      response.writeHead(302, { Location: String(to) });
      return response.end();
    }
    let body = "";
    for await (const chunk of request) body += chunk;
    const form = new URLSearchParams(body);
    const basic = Buffer.from(
      request.headers.authorization?.replace("Basic ", "") ?? "",
      "base64",
    ).toString();
    const asked = codes.get(form.get("code") ?? "");
    codes.delete(form.get("code") ?? "");
    const challenge = createHash("sha256")
      .update(form.get("code_verifier") ?? "")
      .digest("base64url");
    const authenticated =
      basic === `${clientId}:${clientSecret}` ||
      (form.get("client_id") === clientId && form.get("client_secret") === clientSecret);
    if (
      !asked ||
      !authenticated ||
      asked.get("code_challenge") !== challenge ||
      asked.get("redirect_uri") !== form.get("redirect_uri")
    )
      return json({ error: "invalid_grant" }, 400);
    const id_token = await new SignJWT({
      iss: state.issuer,
      aud: clientId,
      nonce: asked.get("nonce"),
      ...state.claims,
      ...state.forged,
    })
      .setProtectedHeader({ alg: "RS256", kid: "one" })
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);
    json({ access_token: "unused", token_type: "Bearer", id_token });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  state.issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return state;
}

export async function standInRelay() {
  const state = {
    url: "",
    status: 200,
    commands: [] as { token: string; body: unknown }[],
    close: () => server.close(),
  };
  const server = createServer(async (request, response) => {
    let body = "";
    for await (const chunk of request) body += chunk;
    const token = String(request.headers["nostr-federated-identity"]).replace("Bearer ", "");
    state.commands.push({ token, body: JSON.parse(body) });
    response.writeHead(state.status).end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  state.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return state;
}
