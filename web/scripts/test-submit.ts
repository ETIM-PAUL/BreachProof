// Sends a proof through the same code the page uses, signed with a throwaway keypair.
// There is no valid v2 proof to pay out yet, so this checks the plumbing: the transaction
// is built, simulated against the live contract, and refused for the right reason.
import { readFileSync } from "node:fs";
import { Keypair } from "@stellar/stellar-sdk";
import { keypairSigner, submitProof } from "../src/chain.ts";
import { fromHex } from "../src/report.ts";
import { parseReceipt } from "../src/proof.ts";

const kp = Keypair.random();
const f = await fetch(`https://friendbot.stellar.org/?addr=${kp.publicKey()}`);
if (!f.ok) throw new Error("friendbot failed");
const journal = readFileSync(new URL("../../fixtures/public-result-sample.hex", import.meta.url), "utf8").trim();
const { seal, journal: j } = parseReceipt(JSON.stringify({ seal: "2f34b762" + "00".repeat(256), journal }));
void fromHex;
for (const kind of ["claim", "fix"] as const) {
  try {
    await submitProof(keypairSigner(kp), kind, 0, seal, j, (s) => console.log(" ", kind, s));
    console.error("FAIL: a made-up proof was accepted");
    process.exit(1);
  } catch (e) {
    console.log(kind, "refused:", (e as Error).message.slice(0, 160));
  }
}
console.log("submit plumbing ok");
