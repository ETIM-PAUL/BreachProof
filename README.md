<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-on-dark.png">
  <img src="assets/logo.png" alt="Breachproof" width="360">
</picture>

# Breachproof

**Prove the break, get paid, then disclose: escrowed bug bounties on Stellar, paid by zero-knowledge proof.**

A protocol escrows a reward in a Soroban contract and picks a rule its contract must never break. A hunter runs the exploit privately inside the [RISC Zero](https://risczero.com) zkVM against a snapshot of the contract's ledger state and gets a Groth16 proof. One transaction verifies the proof through the Nethermind RISC Zero verifier on Soroban, pays the hunter by proven damage, pauses the target, and records the hash of the hunter's encrypted report. The exploit calls are never published.

Built for Stellar Hacks: Full Orbit. Testnet only. Read the [open limits](#threat-model) before trusting it with value.

> **Two generations live in this repo.** The version submitted to the hackathon is the tag [`hackathon-submission`](https://github.com/ETIM-PAUL/BreachProof/tree/hackathon-submission) (the "v1" contracts, proofs and image ID `c83a67f3...` below). `main` now carries **v2**, built after the deadline: it closes or narrows six of v1's seven listed limits and adds a second demo target, a hunter and protocol web flow, and three more live proofs. v2 runs on its own contracts and a different prover image ID. The live web app now reads the v2 contracts; the first transaction links below are v1 and are no longer listed in the app. What changed is in [What v2 changes](#what-v2-changes).

## Check it in five minutes

| | |
|---|---|
| Live app | https://breachproof-blue.vercel.app |
| Real proof verified, hunter paid, vault paused | [claim tx `079f8a7c...`](https://stellar.expert/explorer/testnet/tx/079f8a7c6c7cdb79539663cdf790e256feda3471bc1a1cf6d29cc954e26ef4a0) |
| Same exploit proven to fail on the patched code | [fix tx `6a9b7148...`](https://stellar.expert/explorer/testnet/tx/6a9b7148eb6b63a3c050a5f8d5fcd179ad7681d8aad23111c16eb8b1f93689c3) |
| Bounty contract | [`CCX3DETT...JUW5`](https://stellar.expert/explorer/testnet/contract/CCX3DETT6GFB3LETKVGPUJ6HLMLXVLQVEBYMFRWLOAWIR6U7KA6PJUW5) |
| **v2:** three real proofs verified, one per rule | claims [`f6b68ed6...`](https://stellar.expert/explorer/testnet/tx/f6b68ed68f206a7242f80aa2a57f46dc722dd7de9c24eca988b708baeac3a8ef), [`7757eade...`](https://stellar.expert/explorer/testnet/tx/7757eadeb46c7b73a434556d8d1147103c6461fbdfed356906861512df2e3929), [`8a0443df...`](https://stellar.expert/explorer/testnet/tx/8a0443df14caab7d117c7882ffabf1ae311b706a9080a7b975279c2873d64669) (see [v2 live runs](#v2-live-runs)) |
| Run it locally | `scripts/demo.sh` (Rust only; no keys, no Docker) |

## Who it is for

- **Protocols on Stellar** that want a bounty they cannot be accused of dodging: the reward is escrowed on-chain, the payout follows evidence, and a valid claim can stop the bleeding in the same transaction.
- **Security researchers** who today have to reveal a bug before knowing they will be paid, and who have no portable record of their work. Here the proof comes first, and every paid finding and verified fix is a public on-chain record tied to their address.
- **Auditors and judges of severity**: the damage is measured by the proof itself, not argued afterwards.

## Why it is different

Proof-of-exploit is not a new idea: zkPoEX showed it on Ethereum. What Breachproof does is run it on Stellar against live contract state. The Soroban host executes the target's compiled WASM inside the zkVM, over a multi-entry ledger snapshot, with real auth and token calls. One prover program covers every bounty, so a protocol picks a rule instead of writing a circuit.

On top of that:

- **Payout scaled by proven damage.** The guest measures the damage with a measure that fits the rule (tokens drained, unbacked supply, funds at risk, see [Rules](#rules)). Damage of 50% or more of the reference pays 100% of the reward, 10% pays half, 1% pays a fifth, less pays 5%. The rest returns to the protocol in the same transaction.
- **Automatic pause.** If the target names the bounty contract as its guardian, a paying claim pauses it in the same transaction.
- **Report commitment.** The proof commits to the hash of the encrypted report, so the hunter is paid before revealing and cannot swap the report afterwards. It does not prove the report is useful, or force the hunter to hand it over.
- **Proven fix.** After patching, anyone proves the same exploit now fails on the new code and the bounty shows "fix verified" on-chain.
- **Disclosure clock.** The patch deadline is stored on-chain; the hunter may publish once the fix is proven or the deadline passes.
- **Hunter record.** Each address accumulates paid findings and verified fixes on-chain.
- A library of five rules, duplicate-claim blocking, and an optional AI assistant.
- **A snapshot anchored to the live target (v2).** The proof commits to the target's token holdings and share supply, and the contract compares them with the live target at claim time.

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

| ID | Rule | Breaks when | Damage measured (v2) |
|---|---|---|---|
| 1 | Solvency | A holder who did not sign loses shares, or the value of a share falls | Tokens drained, against the target's holdings |
| 2 | Supply conservation | Balances change by a different amount than the recorded total supply | The unbacked amount, against the supply |
| 3 | Fixed admin | The target's admin entry changes | Everything the target holds or has issued is at risk |
| 4 | No transfer without auth | A holder's tokens fall and that holder did not sign | Tokens lost by unsigned holders, against what they held |
| 5 | No locked funds | The target ends up holding tokens while no shares exist | Assets left locked, against the larger of before and after |

On v1 every rule used the tokens-drained measure, so a break that moved no tokens paid the lowest tier.

Two demo targets:
- **Share vault** (`contracts/vault`), two planted bugs: `withdraw` never calls `require_auth`, and `deposit` rounds shares up.
- **Token** (`contracts/token`, v2), three planted bugs: `transfer` never checks the sender signed, `claim_reward` is open to anyone and does not record the new supply, and `set_admin` has no admin check. One bug per rule 4, 2 and 3. A `patched` build fixes all three.

## Screenshots

The web app (Stellar testnet): [Overview](assets/app-overview.png), [Bounties](assets/app-bounties.png) and [Post a bounty](assets/app-post.png). Each paid or fixed step links to its transaction.

![Overview](assets/app-overview.png)

![Bounties, with the claim and fix transactions linked](assets/app-bounties.png)

![Post a bounty](assets/app-post.png)

## Status: what is real, what is tested only

We would rather you know exactly what runs.

| | State |
|---|---|
| Claim path: real Groth16 proof verified on Soroban, tiered payout, pause, report hash, report decrypted from the chain hash | **Verified live on testnet** (Gate 2 tx below, earlier contract) |
| Final contracts deployed with the official prover image ID | **Verified live on testnet** (28 Dec): real proof from the container build, claim paid and paused, report decrypted, disclosure clock and hunter record read back (claim tx below) |
| Proven fix, disclosure clock, hunter record | **Verified live on testnet** (29 Dec): the vault was upgraded to the patched code, a Groth16 proof showed the same exploit now fails, and `verify_fix` accepted it (fix tx below) |
| Cancel | **Contract tests**; not exercised on testnet |
| Rules 2 to 5 (supply, admin, auth, locked funds) | **Rules 2, 3 and 4: verified live on v2** (three real proofs, below), and replayed against a real testnet snapshot in tests on both the buggy and patched token. **Rule 5 (locked funds): unit tests on hand-built state only.** |
| Duplicate-claim blocking | **Contract tests**; not exercised on testnet |
| AI assistant (`breachproof assist`) | **Tested with stand-in model replies**; never run against the real API. The model only proposes; everything is checked locally. |
| Web app | Builds; the bounty list, timelines and claim tracker were exercised in a headless browser against testnet. The Freighter signing popup was **not** exercised in a real browser; posting and claiming were tested with a keypair signer (one v2 claim went through the page's own submit code). The decrypt-in-browser code is tested against a vector produced by the Rust crate. |
| Contract tests | Use a **mock verifier** to test the claim logic; the real Groth16 verifier is exercised only on testnet. |
| Snapshot and code authenticity | **v2:** the contract compares the snapshot's holdings and share supply with the live target, and the replay checks every code entry against its hash. This narrows the forgery surface; it does not close it (limit 1 below). v1 enforces neither. |
| Fix proof on v2 | **Contract tests only** (the fix must match the live code and the live snapshot facts). No v2 fix proof has been run on testnet. |

All work was done during the hackathon (first commit 18 Dec 2026).

## Live on testnet

Web app: https://breachproof-blue.vercel.app (reads the v2 bounty contract on testnet and lists its three paid bounties; the v1 bounty is no longer listed there, its transactions are linked below).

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

### v2 live runs

The `v2` contracts (30 to 31 Dec 2026, after the hackathon deadline). Three real Groth16 proofs against the demo token, one per rule. Each bounty escrowed 5 XLM and paid it at the full tier; each on-chain report hash matched the encrypted report, which the protocol decrypted from that hash.

| | |
|---|---|
| v2 bounty contract | [`CAFIMSPOBTUOT7XPRSQ2DEEEPXNTVH5FQ6W7M3DML633SYEC6RESP7BJ`](https://stellar.expert/explorer/testnet/contract/CAFIMSPOBTUOT7XPRSQ2DEEEPXNTVH5FQ6W7M3DML633SYEC6RESP7BJ) |
| v2 demo vault | [`CBFQN47QWUM3IRB5MRPPHJOEG3BR5VFU6PQWUEOOCHISCGI7DKERET4D`](https://stellar.expert/explorer/testnet/contract/CBFQN47QWUM3IRB5MRPPHJOEG3BR5VFU6PQWUEOOCHISCGI7DKERET4D) |
| Demo token | [`CB4NA7UDSOLJDQ5T5DIYK4IHQWJJPLDA5X4DDHN4LUMNAFIYBVXGAODU`](https://stellar.expert/explorer/testnet/contract/CB4NA7UDSOLJDQ5T5DIYK4IHQWJJPLDA5X4DDHN4LUMNAFIYBVXGAODU) |
| v2 prover image ID (container build) | `06581282bcce9fad71e13ca3e1e643b7238eda5ce4314152c21af0a1dc2a161d` |
| Same Groth16 verifier as v1 | `CCJ5EHJ2...D77YJ` |

| Bounty | Rule | Proven damage | Create tx | Claim tx |
|---|---|---|---|---|
| 0 | 4, no transfer without auth | 5,000 of 6,000 tokens (83.33%) | [`84a2f5c3...`](https://stellar.expert/explorer/testnet/tx/84a2f5c3b5f215df736346e38e1267d7cd6998da10eef5c657bdaf8b0fe14eaf) | [`f6b68ed6...`](https://stellar.expert/explorer/testnet/tx/f6b68ed68f206a7242f80aa2a57f46dc722dd7de9c24eca988b708baeac3a8ef) |
| 1 | 2, supply conservation | 1,000,000 unbacked against a supply of 7,000 | [`5147d1cf...`](https://stellar.expert/explorer/testnet/tx/5147d1cf70ed28e35123161b3c26e47c7984bcaa40874437f15f1155ba277a20) | [`7757eade...`](https://stellar.expert/explorer/testnet/tx/7757eadeb46c7b73a434556d8d1147103c6461fbdfed356906861512df2e3929) |
| 2 | 3, fixed admin | 7,000 of 7,000 at risk | [`0340c61f...`](https://stellar.expert/explorer/testnet/tx/0340c61ff379d5cc6b7254e8a86fc06a42402563d1207975bbcbd9402fd04561) | [`8a0443df...`](https://stellar.expert/explorer/testnet/tx/8a0443df14caab7d117c7882ffabf1ae311b706a9080a7b975279c2873d64669) |

Caveats, so you can weigh them:
- Bounty 2 was claimed through the web app's own submit code with a keypair signer, not through Freighter. Bounties 0 and 1 used the CLI.
- Bounty 1's proof finished but the script died on a network error before posting the bounty; the bounty and claim were then sent by hand from the saved receipt, with the same commands the script uses. The chain state is the same.
- The token has no pause function, so these bounties did not pause anything. The pause-on-claim path was verified live on v1 only.
- No fix proof was run on v2. The `verify_fix` code-hash check is covered by contract tests only.
- Prove times were 10,692 s, 17,899 s and 45,845 s. Only the first is a clean measurement; the laptop slept during parts of the others.
- Reproduce with `scripts/live-token.sh` (needs the testnet identities and Docker).

## Benchmarks

Laptop (Apple Silicon, Docker 8 CPUs / 12 GB, emulated x86 prover container, RISC Zero 3.2.0):

| | |
|---|---|
| Prove time, missing-auth exploit | 8,476 s for 8.0M cycles (final run); 8,974 s for 7.9M (earlier run) |
| Prove time, fix proof | 12,989 s (about 3.6 h) for 13.1M cycles |
| Seal / journal | 260 bytes / 302 bytes |
| Native check before proving | about 1 s (5.5M to 11.0M cycles for the demo exploits) |
| Claim transaction | 37.2M CPU instructions, 16 KB read, 18 KB written |
| Fee charged, final run | 0.4345 XLM for the claim, 0.1187 XLM for the fix proof |
| Fee, earlier benchmark claim | 1.2705 XLM, of which 99.7% was storage rent |
| Contract size | bounty 44 KB, vault 15 KB |

Not measured: proving on native x86 or GPU hardware, which should be much faster. Proving needs about 12 GB of memory for these settings.

**v2 numbers.** Executor cycles (this Mac, no proving): vault missing-auth exploit 6.49M (8.19M before the SHA-256 precompile, 21% fewer), vault rounding exploit 11.47M, vault normal use 16.38M, token steal 2.13M, token mint 1.83M, token takeover 1.65M (`scripts/bench.sh`). The v2 journal is 334 bytes (302 on v1). Cycles did **not** turn into proportionally faster proofs: the first token proof (2.1M cycles) took 10,692 s, about as long as the vault proofs on v1, so fixed Groth16 overhead dominates under emulation. Proving is still hours on this laptop. A `BONSAI_API_URL` and `BONSAI_API_KEY` pair is passed through to the prover container to use a remote prover; this is untested.

## How to run

**Fastest check, about five minutes, no keys, no Docker** (the first build downloads Rust crates):

```sh
git clone https://github.com/ETIM-PAUL/BreachProof && cd BreachProof
scripts/demo.sh
```

It replays the two planted exploits against a recorded snapshot of the demo vault inside the Soroban host, prints the verdict and the damage the bounty would pay on (`Broken(ForeignShares)`, 61.53% drained), shows that normal use does not break the rule, then runs the contract (including the negative claim suite), journal-format and replay tests. Needs Rust 1.99, which `rustup` installs from `rust-toolchain.toml`. The RISC Zero toolchain is not needed for this check.

**The web app** (reads the live testnet contract; no environment variables, no secrets):

```sh
cd web && npm ci && npm run dev      # http://localhost:5173
```

It lists the bounties with their timelines, tracks a claim by transaction hash, and looks up hunter records. Posting a bounty needs the Freighter wallet on testnet.

v2 adds two tabs. **Submit proof**: drop `receipt.json` and the page checks the proof against the bounty (target, rule, code, open or paid), then sends `claim` or `verify_fix`. **Read a report**: the protocol drops `report.enc` and pastes its secret key; the page checks the key and the on-chain report hash, then decrypts in the browser. Nothing is uploaded. The web app's default contract is the v2 one (`web/src/config.ts`); scripts can point at another deployment with `BOUNTY=<id>`.

**Tests:** `cargo test -p bounty -p vault -p public-result -p report -p snapshot -p breachproof-cli` and `cargo test -p replay --features callfile`; web: `cd web && npx tsc --noEmit && npx tsx scripts/test-timeline.ts && npm run test:report`. CI runs all of these on `v2`.

**The full loop** (testnet keys, Docker with 12 GB of memory, and hours of proving on a laptop). Needs the Stellar CLI and funded testnet identities named `breachproof-deployer`, `bp-hunter`, `bp-victim`:

```sh
cargo build --release -p breachproof-cli
scripts/gate2.sh                                  # keys, report, snapshot, proof, bounty, claim, decrypt
scripts/gate2-fix.sh out/gate2/<run> <bounty id>  # patch the vault, prove the fix, verify it on-chain
```

`scripts/gate2.sh` now makes a salt (see below) and posts bounties with a live-snapshot tolerance. `STOP_BEFORE_PROVE=1 scripts/gate2.sh` runs the cheap steps only. `scripts/setup-token-demo.sh` deploys the demo token; `scripts/live-token.sh` runs the three token proofs. Optional environment variables: `SEGMENT_PO2` (prover segment size; lower uses less memory), `REMOTE=user@host` (prove on a rented x86 server), `RECEIPT=path` (reuse a receipt), `ANTHROPIC_API_KEY` and `BREACHPROOF_MODEL` (only for `breachproof assist`). To deploy your own contracts, `IMAGE_ID=<official image id> scripts/setup-demo.sh`.

**The salt.** A new exploit proof makes a secret salt, saved as `<receipt>.salt`, that blinds the call-sequence hash. A fix proof must reuse it (`--salt`), so keep it with the report: only the hunter, or the protocol after reading the report, can make the fix proof.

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
| `contracts/token` | v2 demo target: a token with three planted bugs and a patched build (`--features patched`) |
| `crates/public-result` | The frozen journal shared by the guest and the contract: 302 bytes on v1, 334 bytes (`BPR2`) on v2 |
| `crates/snapshot` | Deterministic ledger snapshots and their hash |
| `crates/report` | Report encryption (X25519, HKDF-SHA256, ChaCha20-Poly1305) |
| `zkvm/replay` | Replay engine (Soroban host in recording mode) and the rule library |
| `zkvm/methods`, `zkvm/host` | The zkVM guest and the prover |
| `zkvm/cli` | The `breachproof` hunter CLI |
| `web` | Post bounties, track claims, bounty timelines, hunter records, submit proofs, decrypt reports (Freighter) |
| `docker`, `scripts` | Container prover, deployment and end-to-end scripts |

## Threat model

**What the proof guarantees.** Given a snapshot, the zkVM ran exactly the committed call sequence on the code in that snapshot, signed by exactly one account, and the rule produced the committed verdict and damage. The contract checks the proof against the bounty's registered image ID, and every journal field against the registration: network, target contract, code hash, rule, token, verdict, snapshot age.

**What an attacker cannot do** (all covered by tests, including the negative suite that runs in CI):
- Take the money by submitting someone else's proof: the payout goes to the hunter inside the proof, and changing it breaks the seal.
- Claim twice, on one bounty or across bounties, with the same proof or the same call sequence on the same code.
- Raise the payout tier or swap the report hash by editing the journal.
- Use a proof from another prover program, or one whose journal names another code hash, an old or future ledger, or another network.
- Claim when the rule holds.
- Pull the escrow back early: a bounty cannot be cancelled for 30 days after posting, so hunters can rely on it.

**Open limits (read these).** The numbers 1 to 7 follow v1's list; v2 closes some in full, some in part. Changing the zkVM program means a new image ID, a redeploy and new proofs, so none of this reaches the v1 deployment.
1. **The snapshot is only partly anchored to the chain (v2: narrowed, not closed).** The proof commits to the target's holdings of the rule token and its share supply, and the contract checks both against the live target within the bounty's tolerance (default 10%; the owner can switch it off). Other state is still taken on trust, so a hunter could forge facts the anchors do not cover (for example one holder's balance). For the demo token the anchors are weak: it has no share supply, and holds none of its own token, so both anchors are zero. The tolerance also cuts both ways: a target that moves more than that between snapshot and claim is rejected, and the hunter has to re-prove. v1 has no live check.
2. **Code bytes are checked against their hash (v2: closed).** The replay refuses any snapshot whose contract code does not hash to its key, and requires the target's own code to be present. v1 trusts the snapshot's code.
3. **A fix proof is checked against the live code (v2: closed on paper, untested live).** `verify_fix` requires the target's executable to be the proven fixed code, and applies the same live snapshot check. Covered by contract tests; no v2 fix proof has been run on testnet.
4. **Duplicate blocking keys on the kind of break (v2: improved, coarse).** A finding is `(target, code, rule, reason)`, so varying the calls no longer makes a new finding. The cost: two genuinely different bugs that break the same rule the same way on the same code count as one, and only the first is paid. v1 keys on the call hash.
5. **The call-sequence hash is salted (v2: closed).** A guess at the exploit cannot be checked against the hash without the salt. Side effect: the fix proof needs the same salt (see above).
6. **Damage is measured per rule (v2: improved).** Rules 2 to 5 no longer fall to the lowest tier when nothing is drained, but the measure is still one number taken inside a snapshot. It is not a value at risk across the protocol, and there are no rules for AMMs, lending, oracles or calls across several contracts.
7. **This is testnet software with a self-review, not an independent audit.** True of both branches.

**Trust assumptions, by design.**
- The owner picks the reward token and the target. A hostile token, or a target whose `pause` burns the budget, can make a claim revert. Hunters should simulate first (the CLI does) and accept only tokens they know.
- The bounty contract is guardian of every vault that names it, so any bounty on that vault with pause-on-claim can pause it on a valid proof of a break.
- The disclosure clock is a norm, not a lock. No chain can stop a hunter publishing early or a protocol ignoring the deadline; the chain makes both visible.

**Operational notes.** Reads do not extend storage lifetime. A non-native reward asset needs a trustline on the hunter's account.

## What v2 changes

Built after the hackathon deadline.
- **Code hash check** in the replay, so forged code cannot run under the real hash.
- **Salted call hash** and **per-kind duplicate blocking**.
- **Anchored snapshot**: journal `BPR2` (334 bytes) adds the target's holdings and share supply; the contract checks them live in `claim` and `verify_fix`, and a fix must be running on-chain.
- **Per-rule damage** for rules 2 to 5.
- **A second demo target**, the token, with real-testnet replay tests for rules 2, 3 and 4 on buggy and patched code.
- **Faster guest**: SHA-256 precompile, 21% fewer cycles on the vault exploit.
- **Web**: submit proofs and read reports in the browser, with a Rust-pinned decryption vector.
- **Deployed and proven**: new contracts, a container-built image ID and three live proofs (above).

Not done: native Apple Silicon proving (the image ID depends on the build environment), a Bonsai run, a fix proof on v2, a Freighter test, a web app pointed at v2, and any independent audit.

## Credits

RISC Zero (zkVM, Groth16), Nethermind's `stellar-risc0-verifier`, the Soroban host. Prior art: zkPoEX (Ethereum) and a Midnight proof-of-exploit.

## License

Apache-2.0, see [LICENSE](LICENSE).
