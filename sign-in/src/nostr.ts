/** Nostr signatures: NIP-98 request proofs and NIP-OA owner attestations. */
import { createHash } from "node:crypto";
import { schnorr } from "@noble/curves/secp256k1.js";

export const PUBKEY = /^[0-9a-f]{64}$/;
const SIGNATURE = /^[0-9a-f]{128}$/;
const CLOCK_SECONDS = 120;

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest();

function signed(signature: string, message: Buffer, pubkey: string) {
  try {
    return schnorr.verify(
      Buffer.from(signature, "hex"),
      message,
      Buffer.from(pubkey, "hex"),
    );
  } catch {
    // Not a point on the curve.
    return false;
  }
}

/** The proof's event id and whether it is single-use, or undefined unless
 * `header` proves that `pubkey` signed this POST of `body` to `url`. */
export function verifyProof(
  header: string,
  request: { url: string; body: Buffer; pubkey: string; now: number },
): { id: string; nonce: boolean } | undefined {
  if (!header.startsWith("Nostr ")) return;
  let event: Record<string, unknown>;
  try {
    event = JSON.parse(Buffer.from(header.slice(6), "base64").toString("utf8"));
  } catch {
    return;
  }
  if (typeof event !== "object" || event === null) return;
  const { id, pubkey, created_at, kind, tags, content, sig } = event;
  if (
    pubkey !== request.pubkey ||
    !PUBKEY.test(request.pubkey) ||
    kind !== 27235 ||
    typeof created_at !== "number" ||
    !Number.isInteger(created_at) ||
    Math.abs(request.now - created_at) > CLOCK_SECONDS ||
    typeof content !== "string" ||
    typeof sig !== "string" ||
    !SIGNATURE.test(sig) ||
    !Array.isArray(tags) ||
    !tags.every(
      (tag) => Array.isArray(tag) && tag.every((part) => typeof part === "string"),
    )
  )
    return;
  const only = (name: string) => {
    const found = (tags as string[][]).filter((tag) => tag[0] === name);
    return found.length === 1 ? found[0]?.[1] : undefined;
  };
  if (
    only("u") !== request.url ||
    only("method") !== "POST" ||
    only("payload") !== sha256(request.body).toString("hex")
  )
    return;
  const hash = sha256(JSON.stringify([0, pubkey, created_at, kind, tags, content]));
  if (id !== hash.toString("hex") || !signed(sig, hash, request.pubkey)) return;
  return {
    id: hash.toString("hex"),
    nonce: (tags as string[][]).some((tag) => tag[0] === "nonce"),
  };
}

/** The owner that a NIP-OA `auth` tag names for `agent`, or undefined. Tags
 * with conditions are refused: this server can't hold an agent to them. */
export function verifyAttestation(tag: string, agent: string): string | undefined {
  let parts: unknown;
  try {
    parts = JSON.parse(tag);
  } catch {
    return;
  }
  if (!Array.isArray(parts) || parts.length !== 4) return;
  const [name, owner, conditions, signature] = parts as unknown[];
  if (
    name !== "auth" ||
    typeof owner !== "string" ||
    !PUBKEY.test(owner) ||
    owner === agent ||
    conditions !== "" ||
    typeof signature !== "string" ||
    !SIGNATURE.test(signature)
  )
    return;
  const message = sha256(`nostr:agent-auth:${agent}:`);
  return signed(signature, message, owner) ? owner : undefined;
}
