// Submits a receipt through the same code the page uses (submitProof), signing with a
// keypair read from HUNTER_SECRET instead of Freighter.
// Usage: BOUNTY_CONTRACT is read from src/config.ts (override with the BOUNTY env var).
//   HUNTER_SECRET=S... node --experimental-strip-types scripts/claim-from-receipt.ts <id> <claim|fix> <receipt.json>
import { readFileSync } from "node:fs";
import { Keypair } from "@stellar/stellar-sdk";
import { keypairSigner, submitProof } from "../src/chain.ts";
import { parseReceipt } from "../src/proof.ts";

const [id, kind, file] = process.argv.slice(2);
if (!id || (kind !== "claim" && kind !== "fix") || !file) throw new Error("usage: <id> <claim|fix> <receipt.json>");
const secret = process.env.HUNTER_SECRET;
if (!secret) throw new Error("set HUNTER_SECRET");
const { seal, journal } = parseReceipt(readFileSync(file, "utf8"));
const r = await submitProof(keypairSigner(Keypair.fromSecret(secret)), kind, Number(id), seal, journal, (s) => console.log(" ", s));
console.log(JSON.stringify({ hash: r.hash, paid: r.paid === null ? null : String(r.paid) }));
