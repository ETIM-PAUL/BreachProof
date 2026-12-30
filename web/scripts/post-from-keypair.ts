// Posts a bounty on testnet through the same code the page uses, signing with a
// throwaway keypair funded by friendbot instead of Freighter.
import { Keypair } from "@stellar/stellar-sdk";
import { fetchWasmHash, keypairSigner, listBounties, postBounty } from "../src/chain.ts";
import { DEMO, EXPLOIT_IMAGE_ID, NATIVE_XLM_CONTRACT } from "../src/config.ts";

const kp = Keypair.random();
console.log("funding", kp.publicKey());
const f = await fetch(`https://friendbot.stellar.org/?addr=${kp.publicKey()}`);
if (!f.ok) throw new Error("friendbot failed");

const before = (await listBounties()).length;
const wasm = await fetchWasmHash(DEMO.vault);
console.log("target wasm hash", wasm);
const posted = await postBounty(
  keypairSigner(kp),
  {
    rewardToken: NATIVE_XLM_CONTRACT,
    rewardStroops: 100_000_000n, // 10 XLM
    targetContract: DEMO.vault,
    targetWasmHash: wasm,
    ruleId: 1,
    ruleToken: DEMO.token,
    imageId: EXPLOIT_IMAGE_ID,
    reportKey: "683e386721661915c615d4042a63d4f348d50db841fa51c76da421590a0b464e",
    pauseOnClaim: true,
    patchWindow: 241_920,
    anchorToleranceBps: 1000,
  },
  (s) => console.log(" ", s),
);
console.log("posted bounty", posted.bountyId, "tx", posted.hash);
const all = await listBounties();
const mine = all[posted.bountyId];
console.log(JSON.stringify({ count_before: before, count_after: all.length, owner_is_signer: mine.owner === kp.publicKey(), reward: String(mine.reward), status: mine.status, pause: mine.pauseOnClaim, target_ok: mine.targetContract === DEMO.vault }));
