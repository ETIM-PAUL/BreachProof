// Reading an encrypted report in the browser. The secret key never leaves the page.
// Mirrors crates/report: "BPRPT1" || ephemeral X25519 key (32) || nonce (12) || ChaCha20-Poly1305.
// Key = HKDF-SHA256(shared secret, salt = ephemeral pub || recipient pub, info = "breachproof.report.v1").
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

const MAGIC = new TextEncoder().encode("BPRPT1");
const HEADER = 6 + 32 + 12;
const INFO = new TextEncoder().encode("breachproof.report.v1");

export class ReportError extends Error {}

export function fromHex(h: string): Uint8Array {
  const s = h.trim().toLowerCase();
  if (s.length % 2 || !/^[0-9a-f]*$/.test(s)) throw new ReportError("not valid hex");
  return Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
}

export const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** sha256 of the whole ciphertext: the value committed to inside the proof and recorded on-chain. */
export const reportHash = (blob: Uint8Array) => toHex(sha256(blob));

/** The public half of a report secret, as registered on a bounty. */
export function publicKeyOf(secretHex: string): string {
  const s = fromHex(secretHex);
  if (s.length !== 32) throw new ReportError("the secret key must be 64 hex characters");
  return toHex(x25519.getPublicKey(s));
}

export function decryptReport(secretHex: string, blob: Uint8Array): Uint8Array {
  const secret = fromHex(secretHex);
  if (secret.length !== 32) throw new ReportError("the secret key must be 64 hex characters");
  if (blob.length < HEADER + 16 || MAGIC.some((b, i) => blob[i] !== b)) throw new ReportError("not a Breachproof report");
  const eph = blob.slice(6, 38);
  const nonce = blob.slice(38, 50);
  const me = x25519.getPublicKey(secret);
  const shared = x25519.getSharedSecret(secret, eph);
  const salt = new Uint8Array(64);
  salt.set(eph, 0);
  salt.set(me, 32);
  const key = hkdf(sha256, shared, salt, INFO, 32);
  try {
    return chacha20poly1305(key, nonce).decrypt(blob.slice(HEADER));
  } catch {
    throw new ReportError("could not decrypt: wrong key, or the report was altered");
  }
}
