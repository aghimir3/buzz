/** Signing in with Google and Microsoft: OpenID Connect with PKCE. */
import * as oidc from "openid-client";
import type { Config, Provider, ProviderId } from "./config.ts";
import type { Account, Login } from "./store.ts";

export type Person = Pick<Account, "provider" | "subject" | "email">;

/** `person` is undefined when the account is real but not let in. */
export type Answer = Readonly<{ email: string; person: Person | undefined }>;

export type Providers = ReturnType<typeof createProviders>;

const text = (value: unknown) => (typeof value === "string" ? value : "");

/** Who an ID token names, once its signature and issuer are verified. */
export function answer(provider: Provider, claims: Record<string, unknown>): Answer {
  if (provider.id === "microsoft") {
    // The issuer already limits this to one tenant. `oid` is the person there,
    // and stays the same if the app is registered again; emails can change.
    const email = text(claims.email) || text(claims.preferred_username);
    const subject = text(claims.oid);
    if (!subject || !email) throw new Error("Microsoft sent no account ID or email.");
    return { email, person: { provider: provider.id, subject, email } };
  }
  const email = text(claims.email).toLowerCase();
  const subject = text(claims.sub);
  if (!subject || !email) throw new Error("Google sent no account ID or email.");
  // Google vouches for who holds an address only for Gmail and Workspace
  // (`hd`); any other address may have changed hands since it was verified.
  const domain = text(claims.hd).toLowerCase();
  const vouched =
    claims.email_verified === true && (!!domain || email.endsWith("@gmail.com"));
  const allowed =
    provider.allowed.has(email) || (!!domain && provider.allowed.has(domain));
  return {
    email,
    person: vouched && allowed ? { provider: provider.id, subject, email } : undefined,
  };
}

/** `insecure` is for tests, whose stand-in provider has no TLS. */
export function createProviders(config: Config, insecure = false) {
  const discovered = new Map<ProviderId, Promise<oidc.Configuration>>();
  const find = (id: ProviderId) => {
    const provider = config.providers.find((candidate) => candidate.id === id);
    if (!provider) throw new Error(`${id} sign-in is not set up.`);
    return provider;
  };
  const client = (provider: Provider) => {
    let found = discovered.get(provider.id);
    if (!found) {
      found = oidc.discovery(
        new URL(provider.issuer),
        provider.clientId,
        provider.clientSecret,
        undefined,
        { timeout: 10, ...(insecure && { execute: [oidc.allowInsecureRequests] }) },
      );
      discovered.set(provider.id, found);
      // The next sign-in asks again.
      found.catch(() => discovered.delete(provider.id));
    }
    return found;
  };
  const callback = (id: ProviderId) => `${config.url}/callback/${id}`;

  return {
    async start(id: ProviderId, state: string, chooseAccount: boolean) {
      const verifier = oidc.randomPKCECodeVerifier();
      const nonce = oidc.randomNonce();
      const url = oidc.buildAuthorizationUrl(await client(find(id)), {
        redirect_uri: callback(id),
        scope: "openid email profile",
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
        state,
        nonce,
        ...(chooseAccount && { prompt: "select_account" }),
      });
      return { url, verifier, nonce };
    },
    async finish(id: ProviderId, login: Login, query: string): Promise<Answer> {
      if (!login.verifier || !login.nonce) throw new Error("No sign-in under way.");
      const provider = find(id);
      const tokens = await oidc.authorizationCodeGrant(
        await client(provider),
        new URL(`${callback(id)}${query}`),
        {
          pkceCodeVerifier: login.verifier,
          expectedState: login.id,
          expectedNonce: login.nonce,
          idTokenExpected: true,
        },
      );
      return answer(provider, tokens.claims() ?? {});
    },
  };
}
