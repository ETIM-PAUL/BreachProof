import { getAddress, requestAccess, signTransaction } from "@stellar/freighter-api";
import {
  type BountyView, type Signer, fetchWasmHash, findTx, getClaim, getDisclosure, getFix, getHunter, latestLedger, buildTimeline, RULES, type TimelineStep, listBounties, postBounty, trackClaim, xlmToStroops,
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

// ---- claim tracker ----
let trackTimer: number | undefined;

function paintSteps(state: "idle" | "waiting" | "paid" | "failed") {
  $("steps").hidden = state === "idle";
  const sub = $("s-submitted"), paid = $("s-paid");
  sub.className = state === "waiting" ? "active" : state === "idle" ? "" : "done";
  paid.className = state === "paid" ? "done" : state === "failed" ? "fail" : "";
  if (state === "failed") sub.className = "done";
}

function trackMsg(text: string, kind: "" | "ok" | "err" = "") {
  const m = $("trackmsg");
  m.textContent = text;
  m.className = kind;
}

async function startTracking(hash: string) {
  window.clearTimeout(trackTimer);
  const h = hash.trim();
  const tick = async () => {
    try {
      const s = await trackClaim(h);
      if (s.state === "waiting") {
        paintSteps("waiting");
        trackMsg("Not in a ledger yet. Checking again every few seconds…");
        trackTimer = window.setTimeout(tick, 3000);
      } else if (s.state === "paid") {
        paintSteps("paid");
        trackMsg(`Paid ${(Number(s.paid) / 1e7).toLocaleString(undefined, { maximumFractionDigits: 7 })} in ledger ${s.ledger}.`, "ok");
        localStorage.setItem("bp.claimTx", h);
        refreshList();
      } else if (s.state === "failed") {
        paintSteps("failed");
        trackMsg(`The network rejected this claim in ledger ${s.ledger}. Nothing was paid; the bounty is still open.`, "err");
      } else {
        paintSteps("idle");
        trackMsg(`Not a claim: ${s.reason}.`, "err");
      }
    } catch (e) {
      paintSteps("idle");
      trackMsg((e as Error).message, "err");
    }
  };
  localStorage.setItem("bp.claimTx", h);
  await tick();
}

function detailView(b: BountyView, onPill: (text: string, fixed: boolean) => void): HTMLElement {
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
    ["Protects", b.targetContract],
    ["Code", b.targetWasmHash],
    ["Posted by", b.owner],
    ["Rule token", b.ruleToken],
    ["Prover image", b.imageId],
    ["Patch window", `${b.patchWindow.toLocaleString()} ledgers (about ${Math.round((b.patchWindow * 5) / 3600)} h)`],
    ["On claim", b.pauseOnClaim ? "Pauses the target" : "Target keeps running"],
    ["Live check", b.anchorToleranceBps === null ? "None (first contract version)" : b.anchorToleranceBps >= 10_000 ? "Off" : `Snapshot within ${b.anchorToleranceBps / 100}% of the live target`],
  ]) {
    const a = document.createElement("span");
    a.textContent = k;
    const c = document.createElement("span");
    c.textContent = v;
    kv.append(a, c);
  }
  div.append(top, kv);
  const rule = RULES[b.ruleId];
  if (rule) {
    const p = document.createElement("p");
    p.className = "rule";
    p.textContent = `Rule: ${rule.name}. ${rule.plain}`;
    div.append(p);
  }
  const ol = document.createElement("ol");
  ol.className = "timeline";
  div.append(ol);
  const paint = (steps: TimelineStep[]) =>
    ol.replaceChildren(
      ...steps.map((st) => {
        const li = document.createElement("li");
        li.className = st.state;
        const h = document.createElement("b");
        h.textContent = st.label;
        const d = document.createElement("span");
        d.textContent = st.detail;
        li.append(h, d);
        return li;
      }),
    );
  const base = { status: b.status, rewardText: amount, pauseOnClaim: b.pauseOnClaim, patchWindow: b.patchWindow, claim: null, fix: null, disclosure: null, now: 0 };
  paint(buildTimeline(base));
  if (b.status === "Paid") {
    Promise.all([getClaim(b.id), getFix(b.id), getDisclosure(b.id), latestLedger()]).then(([claim, fix, disclosure, now]) => {
      paint(buildTimeline({ ...base, claim, fix, disclosure, now }));
      const text = fix ? "Paid · fix verified" : "Paid · awaiting fix";
      pill.textContent = text;
      pill.classList.toggle("fixed", !!fix);
      onPill(text, !!fix);
      const addLink = (prefix: string, hash: string | null) => {
        if (!hash) return;
        const li = Array.from(ol.children).find((x) => x.querySelector("b")?.textContent?.startsWith(prefix));
        if (!li) return;
        const a = document.createElement("a");
        a.href = EXPLORER_TX + hash;
        a.target = "_blank";
        a.rel = "noopener";
        a.className = "txlink";
        a.textContent = `Transaction ${hash.slice(0, 8)}…${hash.slice(-6)}`;
        li.append(a);
      };
      if (claim) findTx(claim.claimedAt, "claim").then((h) => addLink("Proof verified", h));
      if (fix) findTx(fix.verifiedAt, "verify_fix").then((h) => addLink("Fix verified", h));
      if (!claim) return;
      for (const [k, v] of [["Paid to", claim.hunter], ["Report hash", claim.reportHash]]) {
        const a = document.createElement("span");
        a.textContent = k;
        const d = document.createElement("span");
        d.textContent = v;
        kv.append(a, d);
      }
    });
  }
  return div;
}

function rewardText(b: BountyView): string {
  return b.rewardToken === NATIVE_XLM_CONTRACT ? `${(Number(b.reward) / 1e7).toLocaleString(undefined, { maximumFractionDigits: 7 })} XLM` : `${b.reward} units`;
}

const modal = $<HTMLDialogElement>("modal");
$("modalclose").addEventListener("click", () => modal.close());
modal.addEventListener("click", (ev) => { if (ev.target === modal) modal.close(); });

function card(b: BountyView): HTMLElement {
  const div = document.createElement("div");
  div.className = "card mini";
  div.tabIndex = 0;
  div.setAttribute("role", "button");
  const top = document.createElement("div");
  top.className = "top";
  const r = document.createElement("span");
  r.className = "reward";
  r.textContent = rewardText(b);
  const pill = document.createElement("span");
  pill.className = `pill ${b.status === "Open" ? "open" : ""}`;
  pill.textContent = b.status;
  top.append(r, pill);
  const meta = document.createElement("p");
  meta.className = "rule";
  const rule = RULES[b.ruleId];
  meta.textContent = `Bounty #${b.id} · ${rule ? rule.name : `Rule ${b.ruleId}`} · protects ${short(b.targetContract)}`;
  const more = document.createElement("span");
  more.className = "more";
  more.textContent = "View details";
  div.append(top, meta, more);
  const detail = detailView(b, (text, fixed) => {
    pill.textContent = text;
    pill.classList.toggle("fixed", fixed);
  });
  const open = () => {
    modal.querySelector("#modalbody")!.replaceChildren(detail);
    modal.showModal();
  };
  div.addEventListener("click", open);
  div.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } });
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
        pauseOnClaim: input("pause").checked,
        patchWindow: Number($<HTMLSelectElement>("window").value),
        anchorToleranceBps: Number($<HTMLSelectElement>("tolerance").value),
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
$("trackform").addEventListener("submit", (ev) => {
  ev.preventDefault();
  startTracking(input("txhash").value);
});
const savedTx = new URLSearchParams(location.search).get("tx") ?? localStorage.getItem("bp.claimTx");
if (savedTx) {
  input("txhash").value = savedTx;
  startTracking(savedTx);
}

getAddress().then((r) => { if (!r.error && r.address) { signer = freighterSigner(r.address); $("connect").textContent = short(r.address); } }).catch(() => {});
async function showHunter(address: string) {
  const out = $("hunterout");
  out.replaceChildren();
  const note = (t: string, cls = "muted") => {
    const p = document.createElement("p");
    p.className = cls;
    p.textContent = t;
    out.append(p);
  };
  try {
    const h = await getHunter(address);
    if (h.findings === 0) return note("No paid findings for this address yet.");
    const card = document.createElement("div");
    card.className = "card";
    const kv = document.createElement("div");
    kv.className = "kv";
    for (const [k, v] of [
      ["Address", short(h.address)],
      ["Findings paid", String(h.findings)],
      ["Fixes proven", `${h.fixes} (${h.fixesInTime} in time)`],
      ...h.bounties.map((b) => [`Bounty #${b.id}`, `${Number(b.paid) / 1e7} paid · ledger ${b.claimedAt} · ${b.fixed ? "fix verified" : "awaiting fix"}`]),
    ]) {
      const a = document.createElement("span");
      a.textContent = k;
      const d = document.createElement("span");
      d.textContent = v;
      kv.append(a, d);
    }
    card.append(kv);
    out.append(card);
  } catch (e) {
    note((e as Error).message, "err");
  }
}
$<HTMLFormElement>("hunterform").addEventListener("submit", (ev) => {
  ev.preventDefault();
  void showHunter(input("hunteraddr").value);
});
const hunterParam = new URLSearchParams(location.search).get("hunter");
if (hunterParam) {
  input("hunteraddr").value = hunterParam;
  void showHunter(hunterParam);
}

refreshList();

// ---- submit a proof (hunters) ----
import { checkAgainstBounty, parseReceipt, readJournal, type JournalFacts } from "./proof.ts";
import { ReportError, decryptReport, publicKeyOf, reportHash } from "./report.ts";
import { submitProof } from "./chain.ts";

function msg(id: string, text: string, kind: "" | "ok" | "err" = "") {
  const m = $(id);
  m.textContent = text;
  m.className = "msg " + kind;
}

function facts(el: HTMLElement, rows: [string, string, ("good" | "warn" | "")?][]) {
  el.hidden = false;
  el.replaceChildren(
    ...rows.flatMap(([k, v, cls]) => {
      const a = document.createElement("span");
      a.className = "k";
      a.textContent = k;
      const b = document.createElement("span");
      b.className = "v " + (cls ?? "");
      b.textContent = v;
      return [a, b];
    }),
  );
}

const readFile = (f: File) => f.arrayBuffer().then((b) => new Uint8Array(b));
const stroops = (n: bigint) => (Number(n) / 1e7).toLocaleString(undefined, { maximumFractionDigits: 7 });

let pending: { kind: "claim" | "fix"; id: number; seal: Uint8Array; journal: Uint8Array } | null = null;

async function inspectProof() {
  pending = null;
  ($("proofsend") as HTMLButtonElement).disabled = true;
  const file = input("receipt").files?.[0];
  if (!file) return void ($("proofinfo").hidden = true);
  try {
    const { seal, journal } = parseReceipt(await file.text());
    const f: JournalFacts = readJournal(journal);
    const id = Number(input("proofid").value);
    if (!Number.isInteger(id) || id < 0) throw new Error("the bounty number must be a whole number");
    const all = await listBounties();
    const b = all[id];
    if (!b) throw new Error(`there is no bounty ${id}`);
    const { kind, checks } = checkAgainstBounty(f, b);
    const rows: [string, string, ("good" | "warn" | "")?][] = [
      ["Proof says", f.broken ? "The rule is broken" : "The rule holds (a fix proof)"],
      ["Rule", RULES[f.ruleId]?.name ?? `rule ${f.ruleId}`],
      ["Hunter", f.hunter],
      ["Snapshot ledger", String(f.ledger)],
    ];
    if (f.broken) rows.push(["Damage proven", `${f.damage} of ${f.damageReference}`]);
    const rep = input("proofreport").files?.[0];
    if (rep) {
      const same = reportHash(await readFile(rep)) === f.reportHash;
      rows.push(["Your report", same ? "Matches the hash in the proof" : "Is NOT the report this proof commits to", same ? "good" : "warn"]);
      if (!same) checks.push({ ok: false, text: "The report file does not match the proof" });
    }
    for (const c of checks) rows.push([c.ok ? "OK" : "Problem", c.text, c.ok ? "good" : "warn"]);
    facts($("proofinfo"), rows);
    const bad = checks.filter((c) => !c.ok);
    if (bad.length) return msg("proofmsg", "The chain would reject this. Fix the problems above first.", "err");
    pending = { kind, id, seal, journal };
    ($("proofsend") as HTMLButtonElement).disabled = false;
    msg("proofmsg", kind === "claim" ? "Ready to claim the reward." : "Ready to verify the fix.");
  } catch (e) {
    $("proofinfo").hidden = true;
    msg("proofmsg", (e as Error).message, "err");
  }
}

input("receipt").addEventListener("change", inspectProof);
input("proofreport").addEventListener("change", inspectProof);
input("proofid").addEventListener("change", inspectProof);

$<HTMLFormElement>("proofform").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!pending) return;
  if (!signer) await connect();
  if (!signer) return msg("proofmsg", "Connect Freighter to sign the transaction.", "err");
  const send = $("proofsend") as HTMLButtonElement;
  send.disabled = true;
  try {
    const r = await submitProof(signer, pending.kind, pending.id, pending.seal, pending.journal, (s) => msg("proofmsg", s));
    const m = $("proofmsg");
    m.className = "msg ok";
    m.textContent = pending.kind === "claim" ? `Paid ${r.paid === null ? "" : stroops(r.paid)}. ` : "Fix verified. ";
    const a = document.createElement("a");
    a.href = EXPLORER_TX + r.hash;
    a.target = "_blank";
    a.rel = "noreferrer";
    a.textContent = "View transaction";
    m.append(a);
    pending = null;
    void refreshList();
  } catch (e) {
    msg("proofmsg", `Not accepted: ${(e as Error).message}`, "err");
    send.disabled = false;
  }
});

// ---- read a report (protocol) ----
$<HTMLFormElement>("reportform").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("reporttext").hidden = true;
  $("reportfacts").hidden = true;
  try {
    const id = Number(input("reportid").value);
    const file = input("reportfile").files?.[0];
    if (!Number.isInteger(id) || id < 0) throw new Error("the bounty number must be a whole number");
    if (!file) throw new Error("choose the encrypted report file");
    const blob = await readFile(file);
    const [b, claim] = await Promise.all([listBounties().then((l) => l[id]), getClaim(id)]);
    if (!b) throw new Error(`there is no bounty ${id}`);
    const secret = input("reportsecret").value.trim();
    const rows: [string, string, ("good" | "warn" | "")?][] = [];
    const mine = publicKeyOf(secret) === b.reportKey;
    rows.push(["Your key", mine ? "Is the key registered on this bounty" : "Is NOT the key registered on this bounty", mine ? "good" : "warn"]);
    if (claim) {
      const same = reportHash(blob) === claim.reportHash;
      rows.push(["Report hash", same ? "Matches the one recorded on-chain with the claim" : "Does NOT match the hash recorded on-chain", same ? "good" : "warn"]);
      rows.push(["Hunter", claim.hunter]);
    } else {
      rows.push(["Claim", "No claim recorded yet, so there is no hash to compare with", "warn"]);
    }
    facts($("reportfacts"), rows);
    const text = new TextDecoder().decode(decryptReport(secret, blob));
    $("reporttext").textContent = text;
    $("reporttext").hidden = false;
    msg("reportmsg", "Decrypted in your browser.", "ok");
  } catch (e) {
    msg("reportmsg", e instanceof ReportError ? e.message : (e as Error).message, "err");
  }
});
