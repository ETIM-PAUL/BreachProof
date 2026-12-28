import {
  Account, Address, Contract, Keypair, StrKey, TransactionBuilder, nativeToScVal, rpc, scValToNative, xdr,
} from "@stellar/stellar-sdk";
import { BOUNTY_CONTRACT, NETWORK_PASSPHRASE, READ_ACCOUNT, RPC_URL } from "./config.ts";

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
  );
}

export interface Posted {
  hash: string;
  bountyId: number;
}

/** Simulate, sign, send and wait. `onStatus` reports progress to the UI. */
export async function postBounty(signer: Signer, b: NewBounty, onStatus: (s: string) => void = () => {}): Promise<Posted> {
  onStatus("Preparing transaction…");
  const account = await server.getAccount(signer.address);
  const raw = new TransactionBuilder(account, { fee: "100000", networkPassphrase: NETWORK_PASSPHRASE })
    .addOperation(createBountyOp(signer.address, b))
    .setTimeout(120)
    .build();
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
  return { hash: sent.hash, bountyId: Number(scValToNative(r.returnValue!)) };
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
      status: Array.isArray(b.status) ? String(b.status[0]) : String(b.status),
    });
  }
  return out;
}
