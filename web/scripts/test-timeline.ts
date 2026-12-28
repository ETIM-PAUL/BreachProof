import { buildTimeline, RULES, type TimelineInput } from "../src/chain.ts";
const eq = (a: unknown, b: unknown, m: string) => { if (JSON.stringify(a) !== JSON.stringify(b)) { console.error("FAIL", m, "\n got", JSON.stringify(a), "\n want", JSON.stringify(b)); process.exit(1); } };
const states = (t: TimelineInput) => buildTimeline(t).map((s) => `${s.label}:${s.state}`);
const base: TimelineInput = { status: "Open", rewardText: "20 XLM", pauseOnClaim: true, patchWindow: 17280, claim: null, fix: null, disclosure: null, now: 100 };
const claim = { hunter: "G", paid: 200000000n, reportHash: "ab", claimedAt: 90, patchDeadline: 17370, paused: true };
const d = { deadline: 17370, fixed: false, fixedInTime: false, publishable: false };

eq(states(base), ["Posted and funded:done", "Waiting for a proof:active", "Target paused:todo", "Fix and re-prove:todo", "Hunter may publish:todo"], "open");
eq(states({ ...base, pauseOnClaim: false }).length, 4, "no pause step when not asked");
eq(states({ ...base, status: "Paid", claim, disclosure: d }), ["Posted and funded:done", "Proof verified, hunter paid:done", "Target paused:done", "Waiting for the fix:active", "Hunter may publish:todo"], "paid, awaiting fix");
eq(states({ ...base, status: "Paid", claim: { ...claim, paused: false }, disclosure: d })[2], "Target not paused:fail", "claim did not pause");
eq(states({ ...base, status: "Paid", claim, disclosure: d, now: 20000 })[3], "Waiting for the fix:fail", "deadline passed, no fix");
eq(states({ ...base, status: "Paid", claim, disclosure: d, now: 20000 })[4], "Hunter may publish:done", "may publish after the deadline");
const fixed = { ...d, fixed: true, fixedInTime: true, publishable: true };
eq(states({ ...base, status: "Paid", claim, fix: { fixedWasmHash: "cd", verifiedAt: 500 }, disclosure: fixed }).slice(3), ["Fix verified:done", "Hunter may publish:done"], "fixed in time");
eq(states({ ...base, status: "Paid", claim, fix: { fixedWasmHash: "cd", verifiedAt: 99999 }, disclosure: { ...fixed, fixedInTime: false } })[3], "Fix verified (late):done", "fixed late");
eq(Object.keys(RULES).map(Number), [1, 2, 3, 4, 5], "every rule has a plain description");
console.log("timeline ok");
