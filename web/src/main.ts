import { getAddress, requestAccess, signTransaction } from "@stellar/freighter-api";
import {
  type BountyView, type Signer, fetchWasmHash, listBounties, postBounty, xlmToStroops,
} from "./chain.ts";
import { DEMO, EXPLORER_TX, EXPLOIT_IMAGE_ID, NATIVE_XLM_CONTRACT, NETWORK_PASSPHRASE } from "./config.ts";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const input = (id: string) => $<HTMLInputElement>(id);

let signer: Signer | null = null;

function setStatus(msg: string, kind: "" | "ok" | "err" = "") {
  const s = $("status");
  s.textContent = msg;
  s.className = kind;
}

function statusLink(prefix: string, hash: string) {
  const s = $("status");
  s.className = "ok";
  s.textContent = prefix + " ";
  const a = document.createElement("a");
  a.href = EXPLORER_TX + hash;
  a.target = "_blank";
  a.rel = "noreferrer";
  a.textContent = "View transaction";
  s.append(a);
}

const short = (s: string) => (s.length > 18 ? `${s.slice(0, 8)}…${s.slice(-6)}` : s);

function freighterSigner(address: string): Signer {
  return {
    address,
    async sign(xdr) {
      const r = await signTransaction(xdr, { networkPassphrase: NETWORK_PASSPHRASE, address });
      if (r.error) throw new Error(r.error.message ?? "signing was cancelled");
      return r.signedTxXdr;
    },
  };
}

async function connect() {
  try {
    const r = await requestAccess();
    if (r.error) throw new Error(r.error.message ?? "Freighter refused the connection");
    signer = freighterSigner(r.address);
    $("connect").textContent = short(r.address);
    setStatus("");
  } catch (e) {
    setStatus(`Could not connect: ${(e as Error).message}. Is the Freighter extension installed and unlocked?`, "err");
  }
}

async function readWasm() {
  const t = input("target").value.trim();
  if (!t) return;
  try {
    input("wasm").value = await fetchWasmHash(t);
    input("target").classList.remove("bad");
  } catch (e) {
    input("target").classList.add("bad");
    setStatus((e as Error).message, "err");
  }
}

async function refreshList() {
  const el = $("list");
  try {
    const all = await listBounties();
    if (!all.length) return void (el.innerHTML = '<p class="muted">No bounties yet.</p>');
    el.replaceChildren(...all.reverse().map(card));
  } catch (e) {
    el.innerHTML = "";
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = `Could not load bounties: ${(e as Error).message}`;
    el.append(p);
  }
}

function card(b: BountyView): HTMLElement {
  const native = b.rewardToken === NATIVE_XLM_CONTRACT;
  const amount = native ? `${(Number(b.reward) / 1e7).toLocaleString(undefined, { maximumFractionDigits: 7 })} XLM` : `${b.reward} units`;
  const div = document.createElement("div");
  div.className = "card";
  const top = document.createElement("div");
  top.className = "top";
  const r = document.createElement("span");
  r.className = "reward";
  r.textContent = amount;
  const pill = document.createElement("span");
  pill.className = `pill ${b.status === "Open" ? "open" : ""}`;
  pill.textContent = b.status === "Open" ? "Open" : b.status;
  top.append(r, pill);
  const kv = document.createElement("div");
  kv.className = "kv";
  for (const [k, v] of [
    ["Bounty", `#${b.id}`],
    ["Protects", short(b.targetContract)],
    ["Code", short(b.targetWasmHash)],
    ["Rule", b.ruleId === 1 ? "Solvency" : String(b.ruleId)],
    ["Posted by", short(b.owner)],
  ]) {
    const a = document.createElement("span");
    a.textContent = k;
    const c = document.createElement("span");
    c.textContent = v;
    kv.append(a, c);
  }
  div.append(top, kv);
  return div;
}

async function submit(ev: Event) {
  ev.preventDefault();
  if (!signer) await connect();
  if (!signer) return;
  const btn = $<HTMLButtonElement>("post");
  btn.disabled = true;
  try {
    const posted = await postBounty(
      signer,
      {
        rewardToken: input("rewardToken").value,
        rewardStroops: xlmToStroops(input("reward").value),
        targetContract: input("target").value,
        targetWasmHash: input("wasm").value,
        ruleId: Number($<HTMLSelectElement>("rule").value),
        ruleToken: input("ruleToken").value,
        imageId: input("image").value,
        reportKey: input("reportKey").value,
      },
      (s) => setStatus(s),
    );
    statusLink(`Bounty #${posted.bountyId} is live and funded.`, posted.hash);
    await refreshList();
  } catch (e) {
    setStatus((e as Error).message, "err");
  } finally {
    btn.disabled = false;
  }
}

input("rewardToken").value = NATIVE_XLM_CONTRACT;
input("image").value = EXPLOIT_IMAGE_ID;
$("connect").addEventListener("click", connect);
$("fetch").addEventListener("click", readWasm);
input("target").addEventListener("change", readWasm);
$("demo").addEventListener("click", async () => {
  input("target").value = DEMO.vault;
  input("ruleToken").value = DEMO.token;
  await readWasm();
});
$("form").addEventListener("submit", submit);

getAddress().then((r) => { if (!r.error && r.address) { signer = freighterSigner(r.address); $("connect").textContent = short(r.address); } }).catch(() => {});
refreshList();
