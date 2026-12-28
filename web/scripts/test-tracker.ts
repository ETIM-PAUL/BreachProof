// Checks the claim tracker against real testnet data and its decision logic.
import assert from "node:assert/strict";
import { classifyClaim, trackClaim, type TxFacts } from "../src/chain.ts";
import { BOUNTY_CONTRACT } from "../src/config.ts";

// Pure logic: every state.
const claim = (o: Partial<TxFacts>): TxFacts => ({ status: "SUCCESS", ledger: 7, invoked: { fn: "claim", contract: BOUNTY_CONTRACT }, returnValue: 500000000n, ...o });
assert.deepEqual(classifyClaim({ status: "NOT_FOUND" }), { state: "waiting" });
assert.deepEqual(classifyClaim(claim({})), { state: "paid", paid: 500000000n, ledger: 7 });
assert.deepEqual(classifyClaim(claim({ status: "FAILED" })), { state: "failed", ledger: 7 });
assert.equal(classifyClaim(claim({ invoked: { fn: "create_bounty", contract: BOUNTY_CONTRACT } })).state, "not-a-claim");
assert.equal(classifyClaim(claim({ invoked: { fn: "claim", contract: "C".padEnd(56, "A") } })).state, "not-a-claim");
assert.equal(classifyClaim(claim({ invoked: undefined })).state, "not-a-claim");
console.log("logic ok");

// Real chain: an unknown hash is "waiting"; a real create_bounty transaction is "not a claim".
assert.deepEqual(await trackClaim("0".repeat(64)), { state: "waiting" });
const s = await trackClaim("4f138b124c3d2b16e8bc3a339dafd4f489c5aa34a60fa108088912f57ff90422");
console.log("create_bounty tx →", s);
assert.equal(s.state, "not-a-claim");
await assert.rejects(trackClaim("nope"), /64 hex/);
console.log("chain ok");
