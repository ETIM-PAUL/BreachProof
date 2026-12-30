import {
  Account, Address, Contract, Keypair, StrKey, TransactionBuilder, nativeToScVal, rpc, scValToNative, xdr,
} from "@stellar/stellar-sdk";
import { BOUNTY_CONTRACT, HORIZON_URL, NETWORK_PASSPHRASE, READ_ACCOUNT, RPC_URL } from "./config.ts";

export const server = new rpc.Server(RPC_URL);

/** Anything that can sign a transaction: Freighter in the browser, a keypair in tests. */
export interface Signer {
  address: string;
  sign(txXdr: string): Promise<string>;
}

export function keypairSigner(kp: Keypair): Signer {
  return {
    address: kp.publicKey(),
    async sign(txXdr) {
      const tx = TransactionBuilder.fromXDR(txXdr, NETWORK_PASSPHRASE);
      tx.sign(kp);
      return tx.toXDR();
    },
  };
}

export function hexToBytes(hex: string, what: string): Uint8Array {
  const h = hex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) throw new Error(`${what} must be 64 hex characters`);
  return Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
}

export const bytesToHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export function contractIdToBytes(id: string, what: string): Uint8Array {
  if (!StrKey.isValidContract(id.trim())) throw new Error(`${what} is not a valid contract address (C...)`);
  return Uint8Array.from(StrKey.decodeContract(id.trim()));
}

/** Parse "12.5" into 7-decimal stroops without floating point. */
export function xlmToStroops(s: string): bigint {
  const m = /^(\d+)(?:\.(\d{1,7}))?$/.exec(s.trim());
  if (!m) throw new Error("reward must be a number with up to 7 decimals");
  const v = BigInt(m[1]) * 10_000_000n + BigInt((m[2] ?? "").padEnd(7, "0"));
  if (v <= 0n) throw new Error("reward must be positive");
  return v;
}

/** The wasm hash a contract instance is running, read from the ledger. */
export async function fetchWasmHash(contractId: string): Promise<string> {
  contractIdToBytes(contractId, "target contract");
  const res = await server.getLedgerEntries(new Contract(contractId.trim()).getFootprint());
  const entry = res.entries[0];
  if (!entry) throw new Error("contract not found on testnet");
  // SDK 17 returns plain-object XDR: { type, <fields> }.
  const data = entry.val as { type: string; contractData?: any };
  const v = data.type === "contractData" ? data.contractData?.val : undefined;
  const exec = v?.type === "scvContractInstance" ? v.instance.executable : undefined;
  if (exec?.type !== "contractExecutableWasm") throw new Error("target is not a wasm contract");
  return bytesToHex(Uint8Array.from(exec.wasmHash.value));
}

export interface NewBounty {
  rewardToken: string;
  rewardStroops: bigint;
  targetContract: string;
  targetWasmHash: string;
  ruleId: number;
  ruleToken: string;
  imageId: string;
  reportKey: string;
  pauseOnClaim: boolean;
  /** Ledgers the protocol has to patch after a claim before the hunter may publish. */
  patchWindow: number;
  /** How far a proven snapshot may differ from the live target, in basis points; 10000 turns the check off. */
  anchorToleranceBps: number;
}

const bytes32 = (b: Uint8Array) => xdr.ScVal.scvBytes(b as never);

export function createBountyOp(owner: string, b: NewBounty, contract = BOUNTY_CONTRACT): xdr.Operation {
  return new Contract(contract).call(
    "create_bounty",
    new Address(owner).toScVal(),
    new Address(b.rewardToken.trim()).toScVal(),
    nativeToScVal(b.rewardStroops, { type: "i128" }),
    bytes32(contractIdToBytes(b.targetContract, "target contract")),
    bytes32(hexToBytes(b.targetWasmHash, "target wasm hash")),
    nativeToScVal(b.ruleId, { type: "u32" }),
    bytes32(contractIdToBytes(b.ruleToken, "rule token")),
    bytes32(hexToBytes(b.imageId, "image id")),
    bytes32(hexToBytes(b.reportKey, "report key")),
    nativeToScVal(b.pauseOnClaim, { type: "bool" }),
    nativeToScVal(b.patchWindow, { type: "u32" }),
    nativeToScVal(b.anchorToleranceBps, { type: "u32" }),
  );
}

export interface Posted {
  hash: string;
  bountyId: number;
}

/** Simulate, sign, send and wait. `onStatus` reports progress to the UI. */
async function sendOp(signer: Signer, op: xdr.Operation, onStatus: (s: string) => void, fee = "100000"): Promise<{ hash: string; returnValue?: xdr.ScVal }> {
  onStatus("Preparing transaction…");
  const account = await server.getAccount(signer.address);
  const raw = new TransactionBuilder(account, { fee, networkPassphrase: NETWORK_PASSPHRASE }).addOperation(op).setTimeout(120).build();
  const prepared = await server.prepareTransaction(raw); // simulates, adds footprint, resources and auth
  onStatus("Waiting for your signature…");
  const signed = TransactionBuilder.fromXDR(await signer.sign(prepared.toXDR()), NETWORK_PASSPHRASE);
  onStatus("Submitting…");
  const sent = await server.sendTransaction(signed);
  if (sent.status === "ERROR") throw new Error(`rejected by the network: ${sent.errorResult?.toXDR("base64") ?? "unknown"}`);
  let r = await server.getTransaction(sent.hash);
  for (let i = 0; i < 30 && r.status === rpc.Api.GetTransactionStatus.NOT_FOUND; i++) {
    await new Promise((res) => setTimeout(res, 1000));
    r = await server.getTransaction(sent.hash);
  }
  if (r.status !== rpc.Api.GetTransactionStatus.SUCCESS) throw new Error(`transaction failed (${r.status})`);
  return { hash: sent.hash, returnValue: r.returnValue };
}

export async function postBounty(signer: Signer, b: NewBounty, onStatus: (s: string) => void = () => {}): Promise<Posted> {
  const r = await sendOp(signer, createBountyOp(signer.address, b), onStatus);
  return { hash: r.hash, bountyId: Number(scValToNative(r.returnValue!)) };
}

/** `claim` (an exploit proof) or `verify_fix` (a proof that the rule now holds). */
export function proofOp(kind: "claim" | "fix", id: number, seal: Uint8Array, journal: Uint8Array, contract = BOUNTY_CONTRACT): xdr.Operation {
  return new Contract(contract).call(
    kind === "claim" ? "claim" : "verify_fix",
    nativeToScVal(id, { type: "u32" }),
    xdr.ScVal.scvBytes(seal as never),
    xdr.ScVal.scvBytes(journal as never),
  );
}

/** Send a proof. Anyone may submit; the payout goes to the hunter inside the proof. */
export async function submitProof(signer: Signer, kind: "claim" | "fix", id: number, seal: Uint8Array, journal: Uint8Array, onStatus: (s: string) => void = () => {}): Promise<{ hash: string; paid: bigint | null }> {
  const r = await sendOp(signer, proofOp(kind, id, seal, journal), onStatus);
  return { hash: r.hash, paid: kind === "claim" && r.returnValue ? BigInt(scValToNative(r.returnValue)) : null };
}

export interface BountyView {
  id: number;
  owner: string;
  rewardToken: string;
  reward: bigint;
  targetContract: string;
  targetWasmHash: string;
  ruleId: number;
  ruleToken: string;
  imageId: string;
  reportKey: string;
  pauseOnClaim: boolean;
  patchWindow: number;
  /** null for a bounty on the first contract version, which had no live check. */
  anchorToleranceBps: number | null;
  status: string;
}

async function read(fn: string, ...args: xdr.ScVal[]): Promise<unknown> {
  const tx = new TransactionBuilder(new Account(READ_ACCOUNT, "0"), { fee: "100", networkPassphrase: NETWORK_PASSPHRASE })
    .addOperation(new Contract(BOUNTY_CONTRACT).call(fn, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error(sim.error);
  return scValToNative(sim.result!.retval);
}

export async function listBounties(): Promise<BountyView[]> {
  const n = Number(await read("bounty_count"));
  const out: BountyView[] = [];
  for (let id = 0; id < n; id++) {
    const b = (await read("get_bounty", nativeToScVal(id, { type: "u32" }))) as Record<string, any>;
    const hex = (x: Uint8Array) => bytesToHex(Uint8Array.from(x));
    const cid = (x: Uint8Array) => StrKey.encodeContract(Uint8Array.from(x) as never);
    out.push({
      id,
      owner: String(b.owner),
      rewardToken: String(b.reward_token),
      reward: BigInt(b.reward),
      targetContract: cid(b.target_contract),
      targetWasmHash: hex(b.target_wasm_hash),
      ruleId: Number(b.rule_id),
      ruleToken: cid(b.rule_token),
      imageId: hex(b.image_id),
      reportKey: hex(b.report_key),
      pauseOnClaim: Boolean(b.pause_on_claim),
      patchWindow: Number(b.patch_window ?? 0),
      anchorToleranceBps: b.anchor_tolerance_bps === undefined ? null : Number(b.anchor_tolerance_bps),
      status: Array.isArray(b.status) ? String(b.status[0]) : String(b.status),
    });
  }
  return out;
}

// ---- claim tracking -------------------------------------------------------

export type ClaimState =
  | { state: "waiting" } // not in a ledger yet
  | { state: "paid"; paid: bigint; ledger: number }
  | { state: "failed"; ledger: number }
  | { state: "not-a-claim"; reason: string };

/** What a transaction looked like on the ledger, reduced to what the tracker needs. */
export interface TxFacts {
  status: "NOT_FOUND" | "SUCCESS" | "FAILED";
  ledger?: number;
  /** Function and contract of its first operation, if it invokes a contract. */
  invoked?: { fn: string; contract: string };
  returnValue?: unknown;
}

/** Pure decision: is this transaction a claim on our bounty contract, and where is it? */
export function classifyClaim(t: TxFacts, bountyContract = BOUNTY_CONTRACT): ClaimState {
  if (t.status === "NOT_FOUND") return { state: "waiting" };
  if (!t.invoked) return { state: "not-a-claim", reason: "this transaction does not call a contract" };
  if (t.invoked.contract !== bountyContract) return { state: "not-a-claim", reason: "this transaction is for a different contract" };
  if (t.invoked.fn !== "claim") return { state: "not-a-claim", reason: `this transaction calls ${t.invoked.fn}, not claim` };
  if (t.status === "FAILED") return { state: "failed", ledger: t.ledger ?? 0 };
  return { state: "paid", paid: BigInt(t.returnValue as bigint), ledger: t.ledger ?? 0 };
}

export async function trackClaim(txHash: string): Promise<ClaimState> {
  if (!/^[0-9a-fA-F]{64}$/.test(txHash.trim())) throw new Error("a transaction hash is 64 hex characters");
  const r = await server.getTransaction(txHash.trim().toLowerCase());
  if (r.status === rpc.Api.GetTransactionStatus.NOT_FOUND) return classifyClaim({ status: "NOT_FOUND" });
  const tx = TransactionBuilder.fromXDR(r.envelopeXdr as never, NETWORK_PASSPHRASE) as unknown as {
    operations: { type: string; func?: { type: string; invokeContract?: { contractAddress: unknown; functionName: unknown } } }[];
  };
  const op = tx.operations[0];
  const ic = op?.type === "invokeHostFunction" ? op.func?.invokeContract : undefined;
  const invoked = ic ? { fn: String(ic.functionName), contract: Address.fromScAddress(ic.contractAddress as never).toString() } : undefined;
  const ok = r.status === rpc.Api.GetTransactionStatus.SUCCESS;
  return classifyClaim({
    status: ok ? "SUCCESS" : "FAILED",
    ledger: r.ledger,
    invoked,
    returnValue: ok && r.returnValue ? scValToNative(r.returnValue as never) : undefined,
  });
}

export interface ClaimRecordView {
  hunter: string;
  paid: bigint;
  reportHash: string;
  claimedAt: number;
  patchDeadline: number;
  paused: boolean;
}

/** The on-chain record of a paid claim, or null when the deployed contract has none. */
export async function getClaim(id: number): Promise<ClaimRecordView | null> {
  try {
    const c = (await read("get_claim", nativeToScVal(id, { type: "u32" }))) as Record<string, any>;
    return { hunter: String(c.hunter), paid: BigInt(c.paid), reportHash: bytesToHex(Uint8Array.from(c.report_hash)), claimedAt: Number(c.claimed_at), patchDeadline: Number(c.patch_deadline), paused: Boolean(c.paused) };
  } catch {
    return null;
  }
}

export interface FixRecordView {
  fixedWasmHash: string;
  verifiedAt: number;
}

/** The verified fix on a bounty, or null when none was proven (or the contract predates fixes). */
export async function getFix(id: number): Promise<FixRecordView | null> {
  try {
    const f = (await read("get_fix", nativeToScVal(id, { type: "u32" }))) as Record<string, any> | null | undefined;
    if (!f) return null;
    return { fixedWasmHash: bytesToHex(Uint8Array.from(f.fixed_wasm_hash)), verifiedAt: Number(f.verified_at) };
  } catch {
    return null;
  }
}

export interface DisclosureView {
  deadline: number;
  fixed: boolean;
  fixedInTime: boolean;
  publishable: boolean;
}

export async function getDisclosure(id: number): Promise<DisclosureView | null> {
  try {
    const d = (await read("disclosure", nativeToScVal(id, { type: "u32" }))) as Record<string, any>;
    return { deadline: Number(d.deadline), fixed: Boolean(d.fixed), fixedInTime: Boolean(d.fixed_in_time), publishable: Boolean(d.publishable) };
  } catch {
    return null;
  }
}

export async function latestLedger(): Promise<number> {
  return (await server.getLatestLedger()).sequence;
}

export const SECONDS_PER_LEDGER = 5;

export type Countdown =
  | { state: "fixed"; inTime: boolean }
  | { state: "embargoed"; ledgersLeft: number; text: string }
  | { state: "publishable"; text: string };

/** "3d 4h", "5h 12m", "9m": a ledger count as a human duration. */
export function duration(ledgers: number): string {
  const s = Math.max(0, ledgers) * SECONDS_PER_LEDGER;
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

/** What the card shows for a paid bounty, given the chain's disclosure record and the current ledger. */
export function countdown(d: DisclosureView, now: number): Countdown {
  if (d.fixed) return { state: "fixed", inTime: d.fixedInTime };
  if (d.publishable || now > d.deadline) return { state: "publishable", text: `deadline passed ${duration(now - d.deadline)} ago` };
  return { state: "embargoed", ledgersLeft: d.deadline - now, text: duration(d.deadline - now) };
}

export interface HunterView {
  address: string;
  findings: number;
  fixes: number;
  fixesInTime: number;
  /** One line per paid bounty, oldest first. */
  bounties: { id: number; reward: bigint; paid: bigint; claimedAt: number; fixed: boolean }[];
}

/** Everything the chain says about one hunter address. Works for an address that was never paid (all zeros). */
export async function getHunter(address: string): Promise<HunterView> {
  const who = new Address(address.trim()).toScVal();
  const rec = (await read("hunter_record", who)) as Record<string, any>;
  const ids = (await read("hunter_bounties", who)) as number[];
  const bounties = [];
  for (const id of ids) {
    const [b, c, f] = await Promise.all([
      read("get_bounty", nativeToScVal(id, { type: "u32" })) as Promise<Record<string, any>>,
      getClaim(Number(id)),
      getFix(Number(id)),
    ]);
    bounties.push({ id: Number(id), reward: BigInt(b.reward), paid: c?.paid ?? 0n, claimedAt: c?.claimedAt ?? 0, fixed: !!f });
  }
  return { address, findings: Number(rec.findings), fixes: Number(rec.fixes), fixesInTime: Number(rec.fixes_in_time), bounties };
}

export const RULES: Record<number, { name: string; plain: string }> = {
  1: { name: "Solvency", plain: "Nobody can take tokens that are not theirs, and a share never becomes worth less." },
  2: { name: "Supply conservation", plain: "Tokens are never created or destroyed without the total supply recording it." },
  3: { name: "Fixed admin", plain: "The contract's admin can never change." },
  4: { name: "No transfer without auth", plain: "Nobody's tokens move unless that holder signed." },
  5: { name: "No locked funds", plain: "The contract never ends up holding tokens that nobody can claim." },
};

export interface TimelineStep {
  label: string;
  detail: string;
  state: "done" | "active" | "todo" | "fail";
}

export interface TimelineInput {
  status: string;
  rewardText: string;
  pauseOnClaim: boolean;
  patchWindow: number;
  claim: ClaimRecordView | null;
  fix: FixRecordView | null;
  disclosure: DisclosureView | null;
  now: number;
}

/** The life of a bounty as a list of steps, each done, in progress, waiting or failed. */
export function buildTimeline(t: TimelineInput): TimelineStep[] {
  const paid = t.status === "Paid";
  const steps: TimelineStep[] = [{ label: "Posted and funded", detail: `${t.rewardText} held in escrow by the contract`, state: "done" }];
  if (t.status === "Cancelled") {
    steps.push({ label: "Cancelled", detail: "The protocol took the escrow back after the 30-day minimum; nothing was paid", state: "fail" });
    return steps;
  }
  steps.push(
    paid
      ? {
          label: "Proof verified, hunter paid",
          detail: t.claim ? `${(Number(t.claim.paid) / 1e7).toLocaleString(undefined, { maximumFractionDigits: 7 })} ${t.rewardText.replace(/^[\d.,]+\s*/, "")} paid at ledger ${t.claim.claimedAt}, by proven damage` : "Paid",
          state: "done",
        }
      : { label: "Waiting for a proof", detail: "A hunter proves privately that the rule can be broken; the chain checks it", state: "active" },
  );
  if (t.pauseOnClaim) {
    steps.push(
      !paid
        ? { label: "Target paused", detail: "Your contract will be paused in the same transaction as the payout", state: "todo" }
        : t.claim?.paused
          ? { label: "Target paused", detail: "Paused in the same transaction as the payout", state: "done" }
          : { label: "Target not paused", detail: "The contract had not named this bounty as its guardian, so it kept running", state: "fail" },
    );
  }
  const days = Math.round((t.patchWindow * SECONDS_PER_LEDGER) / 86400);
  if (!paid) {
    steps.push({ label: "Fix and re-prove", detail: days > 0 ? `The protocol gets ${days} days after a claim to patch and prove the exploit now fails` : "The protocol patches after a claim and proves the exploit now fails", state: "todo" });
    steps.push({ label: "Hunter may publish", detail: "After the fix is proven, or when the patch deadline passes", state: "todo" });
    return steps;
  }
  const d = t.disclosure;
  if (t.fix || d?.fixed) {
    const late = d ? !d.fixedInTime : false;
    steps.push({ label: late ? "Fix verified (late)" : "Fix verified", detail: t.fix ? `Exploit fails on patched code, proven at ledger ${t.fix.verifiedAt}` : "Proven on-chain", state: "done" });
  } else if (d) {
    const c = countdown(d, t.now);
    steps.push({
      label: "Waiting for the fix",
      detail: c.state === "embargoed" ? `Patch deadline in ${c.text}` : "The patch deadline has passed",
      state: c.state === "embargoed" ? "active" : "fail",
    });
  } else {
    steps.push({ label: "Waiting for the fix", detail: "No fix proven yet", state: "active" });
  }
  const may = !!d && (d.fixed || d.publishable || t.now > d.deadline);
  steps.push({ label: "Hunter may publish", detail: may ? "Fixed or past the deadline: disclosure is open" : "Embargoed until the fix is proven or the deadline passes", state: may ? "done" : "todo" });
  return steps;
}

/**
 * The hash of the transaction that called `fn` on `contract` in `ledger`. The contract stores the
 * ledger of a claim and of a fix but not the transaction, so this reads the ledger's operations
 * from Horizon. Returns null if it cannot be found or Horizon is unreachable.
 */
export async function findTx(ledger: number, fn: string, contract = BOUNTY_CONTRACT): Promise<string | null> {
  try {
    let url: string | null = `${HORIZON_URL}/ledgers/${ledger}/operations?limit=200&include_failed=false`;
    for (let page = 0; url && page < 5; page++) {
      const r = await (await fetch(url)).json();
      const records: any[] = r?._embedded?.records ?? [];
      for (const o of records) {
        if (o.type !== "invoke_host_function" || !Array.isArray(o.parameters) || o.parameters.length < 2) continue;
        try {
          const c = scValToNative(xdr.ScVal.fromXDR(o.parameters[0].value, "base64"));
          const f = scValToNative(xdr.ScVal.fromXDR(o.parameters[1].value, "base64"));
          if (String(c) === contract && String(f) === fn) return o.transaction_hash as string;
        } catch { /* not a contract call */ }
      }
      url = records.length === 200 ? (r?._links?.next?.href ?? null) : null;
    }
  } catch { /* offline or rate limited: the card simply shows no link */ }
  return null;
}
