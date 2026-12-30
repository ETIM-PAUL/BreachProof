import { readFileSync } from "node:fs";
import { StrKey } from "@stellar/stellar-sdk";
import { ReportError, decryptReport, fromHex, publicKeyOf, reportHash, toHex } from "../src/report.ts";
import { parseReceipt, readJournal } from "../src/proof.ts";
const j = (x: unknown) => JSON.stringify(x, (_, v) => (typeof v === "bigint" ? v.toString() + "n" : v));
const eq = (a: unknown, b: unknown, m: string) => { if (j(a) !== j(b)) { console.error("FAIL", m, "\n got", String(a), "\n want", String(b)); process.exit(1); } };
const throws = (f: () => unknown, m: string) => { try { f(); } catch (e) { return; } console.error("FAIL expected an error:", m); process.exit(1); };

// A report encrypted by the Rust crate (crates/report, pinned vector) decrypts here.
const secret = toHex(new Uint8Array(32).fill(7));
const blob = fromHex(readFileSync(new URL("./report-vector.hex", import.meta.url), "utf8"));
eq(new TextDecoder().decode(decryptReport(secret, blob)), "withdraw() skips require_auth", "rust vector decrypts");
eq(publicKeyOf(secret).length, 64, "public key");
eq(reportHash(blob).length, 64, "report hash");
// Wrong key, flipped byte, truncation, foreign data.
throws(() => decryptReport(toHex(new Uint8Array(32).fill(8)), blob), "wrong key");
for (const i of [0, 10, 40, 55, blob.length - 1]) { const bad = blob.slice(); bad[i] ^= 1; throws(() => decryptReport(secret, bad), `byte ${i}`); }
throws(() => decryptReport(secret, blob.slice(0, 40)), "truncated");
throws(() => decryptReport("abcd", blob), "short key");
try { decryptReport("abcd", blob); } catch (e) { eq(e instanceof ReportError, true, "typed error"); }

// The journal sample from the guest decodes to the values the Rust test pins.
const sampleHex = readFileSync(new URL("../../fixtures/public-result-sample.hex", import.meta.url), "utf8").trim();
const f = readJournal(fromHex(sampleHex));
eq(f.broken, true, "broken");
eq(f.ruleId, 1, "rule");
eq(f.hunter, "GDME7LFVCCVMPBHVVBMMMGJKOSX5SHGEQDK4A4ZNRX3MWGUI2Q3JOAQ5", "hunter");
eq(f.damage, 800000n, "damage");
eq(f.damageReference, 1300000n, "reference");
eq(f.ledger, 6349907, "ledger");
eq(StrKey.isValidContract(f.targetContract), true, "target is a contract id");
eq(f.targetContract, "CDSMSJSUWFT3F45VPPAIF3RPKGGG7UWDB7IGLW5LH4PKKE2GGMKANH7Q", "target");
eq(f.reportHash, "4242424242424242424242424242424242424242424242424242424242424242", "report hash");
const ok = parseReceipt(JSON.stringify({ seal: "2f34b762aa", journal: sampleHex }));
eq(ok.journal.length, 334, "receipt journal");
throws(() => parseReceipt("not json"), "not json");
throws(() => parseReceipt(JSON.stringify({ seal: "aa" })), "missing journal");
throws(() => parseReceipt(JSON.stringify({ seal: "", journal: sampleHex })), "empty seal");
throws(() => parseReceipt(JSON.stringify({ seal: "aa", journal: sampleHex.slice(2) })), "short journal");
console.log("report and receipt ok");

import { checkAgainstBounty } from "../src/proof.ts";
{
  const f = readJournal(fromHex(sampleHex));
  const b = { targetContract: f.targetContract, targetWasmHash: f.targetWasmHash, ruleId: 1, status: "Open" };
  const all = (r: ReturnType<typeof checkAgainstBounty>) => r.checks.every((c) => c.ok);
  eq(checkAgainstBounty(f, b).kind, "claim", "broken proof claims");
  eq(all(checkAgainstBounty(f, b)), true, "fits an open bounty");
  eq(all(checkAgainstBounty(f, { ...b, status: "Paid" })), false, "paid bounty");
  eq(all(checkAgainstBounty(f, { ...b, targetWasmHash: "00" })), false, "other code");
  eq(all(checkAgainstBounty(f, { ...b, ruleId: 2 })), false, "other rule");
  eq(all(checkAgainstBounty(f, { ...b, targetContract: "C" })), false, "other contract");
  const fix = { ...f, broken: false, targetWasmHash: "cd" };
  eq(checkAgainstBounty(fix, { ...b, status: "Paid" }).kind, "fix", "holds proof fixes");
  eq(all(checkAgainstBounty(fix, { ...b, status: "Paid" })), true, "fix fits a paid bounty");
  eq(all(checkAgainstBounty(fix, b)), false, "fix before any claim");
  eq(all(checkAgainstBounty({ ...fix, targetWasmHash: f.targetWasmHash }, { ...b, status: "Paid" })), false, "fix on the old code");
  console.log("bounty checks ok");
}
