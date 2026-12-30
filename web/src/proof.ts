// A hunter's receipt file (from `breachproof prove`) and the facts in its public journal.
import { StrKey } from "@stellar/stellar-sdk";
import { fromHex, toHex } from "./report.ts";

export interface Receipt {
  seal: string;
  journal: string;
}

export interface JournalFacts {
  ledger: number;
  targetContract: string;
  targetWasmHash: string;
  ruleId: number;
  broken: boolean;
  reason: number;
  hunter: string;
  reportHash: string;
  damage: bigint;
  damageReference: bigint;
}

const JOURNAL_LEN = 334;

/** Parse receipt.json, checking only its shape; the chain checks the proof itself. */
export function parseReceipt(text: string): { receipt: Receipt; seal: Uint8Array; journal: Uint8Array } {
  let j: any;
  try { j = JSON.parse(text); } catch { throw new Error("that file is not a receipt (not JSON)"); }
  if (typeof j?.seal !== "string" || typeof j?.journal !== "string") throw new Error("that file is not a receipt: it needs seal and journal");
  const seal = fromHex(j.seal), journal = fromHex(j.journal);
  if (seal.length === 0) throw new Error("the receipt has an empty seal");
  if (journal.length !== JOURNAL_LEN) throw new Error(`the journal is ${journal.length} bytes; this version expects ${JOURNAL_LEN}. Re-prove with the current prover.`);
  return { receipt: { seal: j.seal, journal: j.journal }, seal, journal };
}

const be = (b: Uint8Array): bigint => b.reduce((a, x) => (a << 8n) | BigInt(x), 0n);

/** Read the journal layout (BPR2): see crates/public-result. */
export function readJournal(j: Uint8Array): JournalFacts {
  if (j.length !== JOURNAL_LEN || String.fromCharCode(...j.slice(0, 4)) !== "BPR2") throw new Error("not a Breachproof journal");
  return {
    ledger: Number(be(j.slice(36, 40))),
    targetContract: StrKey.encodeContract(j.slice(72, 104) as never),
    targetWasmHash: toHex(j.slice(104, 136)),
    ruleId: Number(be(j.slice(168, 172))),
    broken: j[172] === 1,
    reason: j[173],
    hunter: StrKey.encodeEd25519PublicKey(j.slice(174, 206) as never),
    reportHash: toHex(j.slice(238, 270)),
    damage: be(j.slice(270, 286)),
    damageReference: be(j.slice(286, 302)),
  };
}

export interface Check {
  ok: boolean;
  text: string;
}

/** What can be told before sending: does this proof fit that bounty? The chain makes the real decision. */
export function checkAgainstBounty(f: JournalFacts, b: { targetContract: string; targetWasmHash: string; ruleId: number; status: string }): { kind: "claim" | "fix"; checks: Check[] } {
  const kind = f.broken ? "claim" : "fix";
  const checks: Check[] = [
    { ok: f.targetContract === b.targetContract, text: f.targetContract === b.targetContract ? "Same target contract" : "This proof is about a different contract than the bounty" },
    { ok: f.ruleId === b.ruleId, text: f.ruleId === b.ruleId ? "Same rule" : "This proof is for a different rule than the bounty" },
  ];
  if (kind === "claim") {
    checks.push({ ok: f.targetWasmHash === b.targetWasmHash, text: f.targetWasmHash === b.targetWasmHash ? "Proven on the code the bounty registered" : "Proven on different code than the bounty registered" });
    checks.push({ ok: b.status === "Open", text: b.status === "Open" ? "The bounty is open" : "The bounty is already paid" });
  } else {
    checks.push({ ok: b.status !== "Open", text: b.status !== "Open" ? "A claim was paid, so a fix can be verified" : "Nothing was claimed yet, so there is nothing to fix" });
    checks.push({ ok: f.targetWasmHash !== b.targetWasmHash, text: f.targetWasmHash !== b.targetWasmHash ? "Proven on different code (the fix)" : "This proof is on the original code, not a fix" });
  }
  return { kind, checks };
}
