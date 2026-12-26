/** The signing key, and the NIP-FI tokens the relay accepts from it. */
import { randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  SignJWT,
} from "jose";
import { ASSERTION_SECONDS, type Config } from "./config.ts";
import { now } from "./store.ts";

/** This server's name in disconnect commands; the relay's
 * `authorized_principals` for this issuer must list it. */
export const PRINCIPAL = "buzz-sign-in";
const DISCONNECT = "/api/nip-fi/disconnect";

export type Tokens = Awaited<ReturnType<typeof openTokens>>;

/** The key in `directory`, made on first start. */
async function signingKey(directory: string): Promise<JWK> {
  const path = join(directory, "signing-key.json");
  try {
    return JSON.parse(await readFile(path, "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const { privateKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = await exportJWK(privateKey);
  await writeFile(path, JSON.stringify(jwk), { mode: 0o600, flag: "wx" });
  return jwk;
}

export async function openTokens(config: Config) {
  const jwk = await signingKey(config.data);
  const kid = await calculateJwkThumbprint(jwk);
  const key = await importJWK(jwk, "ES256");
  const audience = `https://${new URL(config.relay).host}`;
  const sign = (typ: string, subject: string, expires: number, claims: object) =>
    new SignJWT({ ...claims })
      .setProtectedHeader({ alg: "ES256", typ, kid })
      .setIssuer(config.url)
      .setSubject(subject)
      .setAudience(audience)
      .setIssuedAt(now())
      .setExpirationTime(expires)
      .sign(key);

  return {
    jwks: {
      keys: [
        { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, kid, alg: "ES256", use: "sig" },
      ],
    },
    async person(account: string, pubkey: string, sessionEnds: number) {
      const expires_at = Math.min(now() + ASSERTION_SECONDS, sessionEnds);
      return {
        assertion: await sign("nip-fi+jwt", account, expires_at, {
          nostr_pubkey: pubkey,
        }),
        nostr_pubkey: pubkey,
        expires_at,
      };
    },
    async agent(account: string, pubkey: string, owner: string) {
      const expires_at = now() + ASSERTION_SECONDS;
      return {
        assertion: await sign("nip-fi-agent+jwt", account, expires_at, {
          nostr_pubkey: pubkey,
          nostr_owner_pubkey: owner,
        }),
        nostr_pubkey: pubkey,
        expires_at,
      };
    },
    /** Closes a key's connections, and those of the agents it owns, and keeps
     * out assertions issued until now. Throws unless the relay did. */
    async disconnect(pubkey: string) {
      const issued = now();
      const command = await sign("nip-fi-command+jwt", PRINCIPAL, issued + 30, {
        jti: randomUUID(),
        method: "POST",
        path: DISCONNECT,
        cmd: "disconnect",
        target_pubkey: pubkey,
        until: issued + ASSERTION_SECONDS,
        revoke_through: issued,
      });
      const response = await fetch(`${config.relayApi}${DISCONNECT}`, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
        headers: {
          "Content-Type": "application/json",
          "Nostr-Federated-Identity": `Bearer ${command}`,
        },
        body: JSON.stringify({ pubkey }),
      });
      if (!response.ok)
        throw new Error(`The relay refused to disconnect a key: ${response.status}`);
    },
  };
}
