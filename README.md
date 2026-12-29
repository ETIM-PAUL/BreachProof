<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-on-dark.png">
  <img src="assets/logo.png" alt="Breachproof" width="360">
</picture>

# Breachproof

**Prove the break, get paid, then disclose: bug bounties on Stellar without trust on either side.**

A protocol escrows a reward in a Soroban contract and picks a rule its contract must never break. A hunter runs the exploit privately inside the [RISC Zero](https://risczero.com) zkVM against the contract's real on-chain state and gets a Groth16 proof. One transaction verifies the proof through the Nethermind RISC Zero verifier on Soroban, pays the hunter by proven damage, pauses the target, and records the hash of the hunter's encrypted report. The exploit itself is never revealed.

Built for Stellar Hacks: Full Orbit. Testnet only.

## Who it is for

- **Protocols on Stellar** that want a bounty they cannot be accused of dodging: the reward is escrowed on-chain, the payout follows evidence, and a valid claim can stop the bleeding in the same transaction.
- **Security researchers** who today have to reveal a bug before knowing they will be paid, and who have no portable record of their work. Here the proof comes first, and every paid finding and verified fix is a public on-chain record tied to their address.
- **Auditors and judges of severity**: the damage is measured by the proof itself, not argued afterwards.

## Why it is different

Proof-of-exploit exists on Ethereum (zkpoex) and Midnight. Breachproof is the Stellar version, and adds:

- **Live-state proofs.** The exploit runs against a snapshot of real ledger entries, with the target's exact WASM hash committed in the proof.
- **Payout scaled by proven damage.** The guest measures how many tokens the exploit drained. A drain of 50% or more of the target's holdings pays 100% of the reward, 10% pays half, 1% pays a fifth, less pays 5%. The rest returns to the protocol in the same transaction.
- **Automatic pause.** If the target names the bounty contract as its guardian, a paying claim pauses it in the same transaction.
- **Fair exchange.** The proof commits to the hash of the encrypted report. A payout therefore guarantees the protocol can demand the matching report; the hunter never reveals before being paid.
- **Proven fix.** After patching, anyone proves the same exploit now fails on the new code and the bounty shows "fix verified" on-chain.
- **Disclosure clock.** The patch deadline is stored on-chain; the hunter may publish once the fix is proven or the deadline passes.
- **Hunter record.** Each address accumulates paid findings and verified fixes on-chain.
- A library of five rules, duplicate-claim blocking, and an optional AI assistant.

## The loop

```
protocol                         hunter                              chain
--------                         ------                              -----
post bounty + escrow  ---------------------------------------------> create_bounty
register report key
                                 snapshot target state
                                 run exploit natively (1 s)
                                 encrypt report to protocol key
                                 prove in zkVM (Groth16)
                                 submit proof ------------------------> claim:
                                                                         verify proof
                                                                         check every field
                                                                         pay by damage tier
                                                                         refund the rest
                                                                         pause the target
                                                                         record report hash
read report hash from chain
decrypt report, check hash
patch the contract
                                 replay exploit on new code
                                 prove "rule holds" ------------------> verify_fix: "fix verified"
                                 may publish (fixed or deadline)
```

## Rules

| ID | Rule | Breaks when |
|---|---|---|
| 1 | Solvency | A holder who did not sign loses shares, or the value of a share falls |
| 2 | Supply conservation | Balances change by a different amount than the recorded total supply |
| 3 | Fixed admin | The target's admin entry changes |
| 4 | No transfer without auth | A holder's tokens fall and that holder did not sign |
| 5 | No locked funds | The target ends up holding tokens while no shares exist |

The demo target is a share vault with two planted bugs: `withdraw` never calls `require_auth`, and `deposit` rounds shares up.

## Screenshots

The web app (Stellar testnet): [Overview](assets/app-overview.png), [Bounties](assets/app-bounties.png) and [Post a bounty](assets/app-post.png). Each paid or fixed step links to its transaction.

![Overview](assets/app-overview.png)

![Bounties, with the claim and fix transactions linked](assets/app-bounties.png)

![Post a bounty](assets/app-post.png)

## Status: what is real, what is tested only

We would rather you know exactly what runs.

| | State |
|---|---|
| Claim path: real Groth16 proof verified on Soroban, tiered payout, pause, report hash, report decrypted from the chain hash | **Verified live on testnet** (Gate 2, tx above, earlier contract) |
| Final contracts deployed with the official prover image ID | **Verified live on testnet** (29 Dec): real proof from the container build, claim paid and paused, report decrypted, disclosure clock and hunter record read back (claim tx below) |
| Proven fix, disclosure clock, hunter record | **Verified live on testnet** (29 Dec): the vault was upgraded to the patched code, a Groth16 proof showed the same exploit now fails, and `verify_fix` accepted it (fix tx below) |
| Cancel | **Contract tests**; not exercised on testnet |
| Rules 2 to 5 (supply, admin, auth, locked funds) | **Unit tests on hand-built ledger state**; no real exploit replayed against them |
| Duplicate-claim blocking | **Contract tests**; not exercised on testnet |
| AI assistant (`breachproof assist`) | **Tested with stand-in model replies**; never run against the real API. The model only proposes; everything is checked locally. |
| Web app | Builds; the bounty list, timelines and claim tracker were exercised in a headless browser against testnet. The Freighter signing popup was **not** exercised in a real browser; posting was tested with a keypair signer. |
| Contract tests | Use a **mock verifier** to test the claim logic; the real Groth16 verifier is exercised only on testnet. |
| Snapshot authenticity | **Not enforced on-chain** (limit 1 below) |

All work was done during the hackathon (first commit 18 Dec 2026).

## Live on testnet

Web app: https://breachproof-blue.vercel.app (reads the live bounty from testnet).

Final deployment (28 Dec 2026):

| | |
|---|---|
| Groth16 verifier (Nethermind, RISC Zero 3.2.0 parameters) | [`CCJ5EHJ263ORDXIGTSMHJOFFH7YHKE5FDTRZHV3KGUBS7IV7DKID77YJ`](https://stellar.expert/explorer/testnet/contract/CCJ5EHJ263ORDXIGTSMHJOFFH7YHKE5FDTRZHV3KGUBS7IV7DKID77YJ) |
| Bounty contract | [`CCX3DETT6GFB3LETKVGPUJ6HLMLXVLQVEBYMFRWLOAWIR6U7KA6PJUW5`](https://stellar.expert/explorer/testnet/contract/CCX3DETT6GFB3LETKVGPUJ6HLMLXVLQVEBYMFRWLOAWIR6U7KA6PJUW5) |
| Demo vault | [`CAAT3UWS7XFTZ6Q5UQKB6J7TAF6X4D3LVKXURPXHYOJXY7Q6XBOBADOJ`](https://stellar.expert/explorer/testnet/contract/CAAT3UWS7XFTZ6Q5UQKB6J7TAF6X4D3LVKXURPXHYOJXY7Q6XBOBADOJ) |
| Official prover image ID | `c83a67f39dd6823f94560175400c3c28e4672d0c55903625a5572a3346032e5d` |

Verified end to end on the final contracts (28 Dec 2026): bounty 0 on `CCX3DETT...JUW5`, a real Groth16 proof from the official prover image `c83a67f3...2e5d` (8,476 s, 7,995,392 cycles, 260-byte seal). Create tx [`54c50b3b23e0aaad3f0cf7710b40ad4041811b47d44ecaa76b250f742668f439`](https://stellar.expert/explorer/testnet/tx/54c50b3b23e0aaad3f0cf7710b40ad4041811b47d44ecaa76b250f742668f439); **claim tx [`079f8a7c6c7cdb79539663cdf790e256feda3471bc1a1cf6d29cc954e26ef4a0`](https://stellar.expert/explorer/testnet/tx/079f8a7c6c7cdb79539663cdf790e256feda3471bc1a1cf6d29cc954e26ef4a0)**: 20 XLM paid at the 100% tier (61.53% drained), vault paused in the same transaction, report hash recorded and checked, report decrypted from the chain hash, patch deadline set, hunter record shows 1 finding.

Fix verified on the same bounty (29 Dec 2026): the demo vault was upgraded to the patched code (`c896da75...aa21`), the same exploit was replayed on a fresh snapshot and the rule held (the target refused the call), and a Groth16 proof of that (12,989 s, 13,107,200 cycles, 260-byte seal, same official image ID) was accepted by `verify_fix`. **Fix tx [`6a9b7148eb6b63a3c050a5f8d5fcd179ad7681d8aad23111c16eb8b1f93689c3`](https://stellar.expert/explorer/testnet/tx/6a9b7148eb6b63a3c050a5f8d5fcd179ad7681d8aad23111c16eb8b1f93689c3)** (ledger 6507537, before the deadline at 6511514). Read back from the chain: the recorded fix has the patched code hash, `disclosure` shows fixed and publishable, and the hunter record shows 1 finding and 1 fix in time.

Earlier run on the previous contract (Gate 2): a real Groth16 proof of the missing-auth exploit claimed a bounty in one transaction, paid by proven damage (61.53% drained, full tier), paused the vault, recorded the report hash, and the protocol decrypted the report from the on-chain hash. Transaction: [`eebe5f2918efa7ea969161095cf4cd53199d907f0730ed3a5bee0eeabb94e141`](https://stellar.expert/explorer/testnet/tx/eebe5f2918efa7ea969161095cf4cd53199d907f0730ed3a5bee0eeabb94e141) on the earlier bounty contract (`CDR6ONPP...GENR`).

## Benchmarks

Laptop (Apple Silicon, Docker 8 CPUs / 12 GB, emulated x86 prover container, RISC Zero 3.2.0):

| | |
|---|---|
| Prove time, missing-auth exploit | 8,974 s (about 2.5 h) for 7.9M proven cycles |
| Seal / journal | 260 bytes / 302 bytes |
| Native check before proving | about 1 s (5.5M to 11.0M cycles for the demo exploits) |
| Claim transaction | 37.2M CPU instructions, 16 KB read, 18 KB written |
| Claim fee | 1.2705 XLM, of which 99.7% is storage rent; the resource fee is 0.0037 XLM |
| Contract size | bounty 44 KB, vault 15 KB |

Not measured: proving on native x86 or GPU hardware, which should be much faster. Proving needs about 12 GB of memory for these settings.

## How to run

**Fastest check, five minutes, no keys, no Docker, no network:**

```sh
git clone https://github.com/ETIM-PAUL/BreachProof && cd BreachProof
scripts/demo.sh
```

It replays the two planted exploits against a recorded snapshot of the demo vault inside the Soroban host, prints the verdict and the damage the bounty would pay on (`Broken(ForeignShares)`, 61.53% drained), shows that normal use does not break the rule, then runs the contract (including the negative claim suite), journal-format and replay tests. Needs Rust 1.99 (pinned by `rust-toolchain.toml`) and the RISC Zero toolchain (`curl -L https://risczero.com/install | bash && rzup install`).

**The web app** (reads the live testnet contract; no environment variables, no secrets):

```sh
cd web && npm ci && npm run dev      # http://localhost:5173
```

It lists the bounties with their timelines, tracks a claim by transaction hash, and looks up hunter records. Posting a bounty needs the Freighter wallet on testnet.

**Tests:** `cargo test -p bounty -p vault -p public-result -p report -p snapshot -p breachproof-cli` and `cargo test -p replay --features callfile`; web: `cd web && npx tsc --noEmit && npx tsx scripts/test-timeline.ts`. CI runs all of these.

**The full loop** (testnet keys, Docker with 12 GB of memory, and hours of proving on a laptop). Needs the Stellar CLI and funded testnet identities named `breachproof-deployer`, `bp-hunter`, `bp-victim`:

```sh
cargo build --release -p breachproof-cli
scripts/gate2.sh                                  # keys, report, snapshot, proof, bounty, claim, decrypt
scripts/gate2-fix.sh out/gate2/<run> <bounty id>  # patch the vault, prove the fix, verify it on-chain
```

`STOP_BEFORE_PROVE=1 scripts/gate2.sh` runs the cheap steps only. Optional environment variables: `SEGMENT_PO2` (prover segment size; lower uses less memory), `REMOTE=user@host` (prove on a rented x86 server), `RECEIPT=path` (reuse a receipt), `ANTHROPIC_API_KEY` and `BREACHPROOF_MODEL` (only for `breachproof assist`). To deploy your own contracts, `IMAGE_ID=<official image id> scripts/setup-demo.sh`.

Hunter CLI:

```sh
breachproof snapshot --keys demo/vault-keys.json --out out/snapshot.json
breachproof report keygen --secret-out protocol.key          # protocol: keep the secret
breachproof report encrypt --report report.txt --key <public key> --out report.enc
breachproof prove --snapshot out/snapshot.json --calls demo/exploit-missing-auth.json \
                  --rule demo/rule-solvency.json --report report.enc [--dry-run]
breachproof submit --contract <bounty> --id <n> --receipt out/exploit-receipt.json --source <identity>
breachproof prove --fix ... ; breachproof submit --fix ...   # the fix proof
breachproof report decrypt --secret protocol.key --report report.enc --contract <bounty> --id <n> --source <identity>
breachproof assist rule --offline --describe "someone could drain the vault" --target C... --token C...
```

## Layout

| Path | What |
|---|---|
| `contracts/bounty` | Bounty contract: create, claim, verify_fix, cancel, disclosure, hunter record |
| `contracts/vault` | Demo target with two planted bugs, a guardian pause, and a patched build (`--features patched`) |
| `crates/public-result` | The frozen 302-byte journal shared by the guest and the contract |
| `crates/snapshot` | Deterministic ledger snapshots and their hash |
| `crates/report` | Report encryption (X25519, HKDF-SHA256, ChaCha20-Poly1305) |
| `zkvm/replay` | Replay engine (Soroban host in recording mode) and the rule library |
| `zkvm/methods`, `zkvm/host` | The zkVM guest and the prover |
| `zkvm/cli` | The `breachproof` hunter CLI |
| `web` | Post bounties, track claims, bounty timelines, hunter records (Freighter) |
| `docker`, `scripts` | Container prover, deployment and end-to-end scripts |

## Threat model

**What the proof guarantees.** Given a snapshot, the zkVM ran exactly the committed call sequence on exactly the committed WASM, signed by exactly one account, and the rule produced the committed verdict and damage. The contract checks the proof against the bounty's registered image ID, and every journal field against the registration: network, target contract, code hash, rule, token, verdict, snapshot age.

**What an attacker cannot do** (all covered by tests, including the negative suite that runs in CI):
- Take the money by submitting someone else's proof: the payout goes to the hunter inside the proof, and changing it breaks the seal.
- Claim twice, on one bounty or across bounties, with the same proof or the same call sequence on the same code.
- Raise the payout tier or swap the report hash by editing the journal.
- Use a proof from another prover program, for other code, from an old snapshot, from the future, or for another network.
- Claim when the rule holds.
- Pull the escrow back early: a bounty cannot be cancelled for 30 days after posting, so hunters can rely on it.

**Open limits (read these).** None of these is fixed in the deployed version. Fixing 1, 2 and 3 changes the zkVM program or the contract, which means a new image ID, a redeploy and a new proof.
1. **The snapshot is not anchored to the chain.** The contract cannot tell a real snapshot from a fabricated one. A hunter could invent state (for example extra shares) on a correct contract and claim; loss is capped at that bounty's escrow. The fix is to commit key state facts in the journal and check them against the target's view functions at claim time. Not built.
2. **Duplicate blocking keys on the call-sequence hash.** A trivial variation counts as a different exploit, so the same bug could pay twice across two bounties on the same code. Pausing the target on the first claim limits this.
3. **Every rule measures damage as tokens drained from the target.** A rule that breaks without a drain pays the lowest tier.
4. **This is testnet software with a self-review, not an independent audit.**

**Trust assumptions, by design.**
- The owner picks the reward token and the target. A hostile token, or a target whose `pause` burns the budget, can make a claim revert. Hunters should simulate first (the CLI does) and accept only tokens they know.
- The bounty contract is guardian of every vault that names it, so any bounty on that vault with pause-on-claim can pause it on a valid proof of a break.
- The disclosure clock is a norm, not a lock. No chain can stop a hunter publishing early or a protocol ignoring the deadline; the chain makes both visible.

**Operational notes.** Reads do not extend storage lifetime. A non-native reward asset needs a trustline on the hunter's account.

## Credits

RISC Zero (zkVM, Groth16), Nethermind's `stellar-risc0-verifier`, the Soroban host. Prior art: zkpoex (Ethereum) and Midnight proof-of-exploit.

## License

Apache-2.0, see [LICENSE](LICENSE).
