![Breachproof](assets/logo.png)

# Breachproof

**Prove the break, get paid, then disclose: escrowed bug bounties on Stellar, paid by zero-knowledge proof.**

A protocol escrows a reward in a Soroban contract and picks a rule its contract must never break. A hunter runs the exploit privately inside the [RISC Zero](https://risczero.com) zkVM against a snapshot of the contract's ledger state and gets a Groth16 proof. One transaction verifies the proof through the Nethermind RISC Zero verifier on Soroban, pays the hunter by proven damage, pauses the target, and records the hash of the hunter's encrypted report. The exploit calls are never published.

Built for Stellar Hacks: Full Orbit. Testnet only. Read the [open limits](#threat-model) before trusting it with value.

## Check it in five minutes

| | |
|---|---|
| Live app | https://breachproof-blue.vercel.app |
| Real proofs verified, hunters paid | claims [`f6b68ed6...`](https://stellar.expert/explorer/testnet/tx/f6b68ed68f206a7242f80aa2a57f46dc722dd7de9c24eca988b708baeac3a8ef), [`7757eade...`](https://stellar.expert/explorer/testnet/tx/7757eadeb46c7b73a434556d8d1147103c6461fbdfed356906861512df2e3929), [`8a0443df...`](https://stellar.expert/explorer/testnet/tx/8a0443df14caab7d117c7882ffabf1ae311b706a9080a7b975279c2873d64669) (see [Live on testnet](#live-on-testnet)) |
| Bounty contract | [`CAFIMSPO...P7BJ`](https://stellar.expert/explorer/testnet/contract/CAFIMSPOBTUOT7XPRSQ2DEEEPXNTVH5FQ6W7M3DML633SYEC6RESP7BJ) |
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
- **A snapshot anchored to the live target.** The proof commits to the target's token holdings and share supply, and the contract compares them with the live target at claim time.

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

| ID | Rule | Breaks when | Damage measured |
|---|---|---|---|
| 1 | Solvency | A holder who did not sign loses shares, or the value of a share falls | Tokens drained, against the target's holdings |
| 2 | Supply conservation | Balances change by a different amount than the recorded total supply | The unbacked amount, against the supply |
| 3 | Fixed admin | The target's admin entry changes | Everything the target holds or has issued is at risk |
| 4 | No transfer without auth | A holder's tokens fall and that holder did not sign | Tokens lost by unsigned holders, against what they held |
| 5 | No locked funds | The target ends up holding tokens while no shares exist | Assets left locked, against the larger of before and after |

Each rule has its own measure, so a break that moves no tokens (an admin takeover, say) is still paid by what it puts at risk.

Two demo targets:

- **Share vault** (`contracts/vault`), two planted bugs: `withdraw` never calls `require_auth`, and `deposit` rounds shares up.
- **Token** (`contracts/token`), three planted bugs: `transfer` never checks the sender signed, `claim_reward` is open to anyone and does not record the new supply, and `set_admin` has no admin check. One bug per rule 4, 2 and 3. A `patched` build fixes all three, and the admin can upgrade the token to it.

## Screenshots

The web app (Stellar testnet): [Overview](assets/app-overview.png), [Bounties](assets/app-bounties.png) and [Post a bounty](assets/app-post.png). Each bounty is a card that opens its full details, and each paid or fixed step links to its transaction.

![Overview](assets/app-overview.png)

![Bounties as cards; each opens its full details, with the claim and fix transactions linked](assets/app-bounties.png)

![Post a bounty](assets/app-post.png)

## Status: what is real, what is tested only

We would rather you know exactly what runs.

| | State |
|---|---|
| Claim path: real Groth16 proof verified on Soroban, tiered payout by proven damage, report hash recorded, report decrypted from the chain hash | **Verified live on testnet** for rules 2, 3 and 4 (three bounties, below) |
| Live snapshot check: the contract compares the proof's holdings and share supply with the live target | **Passed in those three live claims.** Contract tests cover the rejections. For the demo token both values are zero, so it is a weak check there (limit 1). |
| Proven fix, disclosure clock | **Verified live on testnet** (bounty 3: exploit proof, claim, token upgraded to the patched code, fix proof accepted, disclosure publishable) |
| Rule 1 (solvency) | **Replay tests on a real testnet snapshot of the demo vault**, both planted exploits and the patched build. No live proof on the current contracts. |
| Rule 5 (locked funds) | **Unit tests on hand-built ledger state only** |
| Pause on claim | **Contract tests** with a guardian vault. The demo token has no pause function, so the live claims did not pause anything. |
| Cancel, duplicate-claim blocking | **Contract tests**; not exercised on testnet |
| AI assistant (`breachproof assist`) | **Tested with stand-in model replies**; never run against the real API. The model only proposes; everything is checked locally. |
| Web app | Builds and runs against testnet: bounty list, timelines, claim tracker, proof submission and report decryption were exercised in a headless browser or with a keypair signer (one live claim went through the page's own submit code). The Freighter signing popup was **not** exercised in a real browser. The decrypt-in-browser code is tested against a vector produced by the Rust crate. |
| Contract tests | Use a **mock verifier** to test the claim logic; the real Groth16 verifier is exercised only on testnet. |

## Live on testnet

Web app: https://breachproof-blue.vercel.app (reads the bounty contract below and lists its bounties).

| | |
|---|---|
| Groth16 verifier (Nethermind, RISC Zero 3.2.0 parameters) | [`CCJ5EHJ263ORDXIGTSMHJOFFH7YHKE5FDTRZHV3KGUBS7IV7DKID77YJ`](https://stellar.expert/explorer/testnet/contract/CCJ5EHJ263ORDXIGTSMHJOFFH7YHKE5FDTRZHV3KGUBS7IV7DKID77YJ) |
| Bounty contract | [`CAFIMSPOBTUOT7XPRSQ2DEEEPXNTVH5FQ6W7M3DML633SYEC6RESP7BJ`](https://stellar.expert/explorer/testnet/contract/CAFIMSPOBTUOT7XPRSQ2DEEEPXNTVH5FQ6W7M3DML633SYEC6RESP7BJ) |
| Demo vault | [`CBFQN47QWUM3IRB5MRPPHJOEG3BR5VFU6PQWUEOOCHISCGI7DKERET4D`](https://stellar.expert/explorer/testnet/contract/CBFQN47QWUM3IRB5MRPPHJOEG3BR5VFU6PQWUEOOCHISCGI7DKERET4D) |
| Demo token (bounties 0 to 2) | [`CB4NA7UDSOLJDQ5T5DIYK4IHQWJJPLDA5X4DDHN4LUMNAFIYBVXGAODU`](https://stellar.expert/explorer/testnet/contract/CB4NA7UDSOLJDQ5T5DIYK4IHQWJJPLDA5X4DDHN4LUMNAFIYBVXGAODU) |
| Upgradable demo token (bounty 3, fix proof) | [`CANZXDGMPSXF5ZRWR5PIXCZ3POY36YTAIFJP76QJ7T7CTXQOH5JOXRCH`](https://stellar.expert/explorer/testnet/contract/CANZXDGMPSXF5ZRWR5PIXCZ3POY36YTAIFJP76QJ7T7CTXQOH5JOXRCH) |
| Official prover image ID (container build) | `06581282bcce9fad71e13ca3e1e643b7238eda5ce4314152c21af0a1dc2a161d` |

Three real Groth16 proofs against the demo token, one per rule (30 and 31 Dec 2026). Each bounty escrowed 5 XLM and paid all of it, the full tier; each on-chain report hash matched the encrypted report, which the protocol decrypted from that hash.

| Bounty | Rule | Proven damage | Create tx | Claim tx |
|---|---|---|---|---|
| 0 | 4, no transfer without auth | 5,000 of 6,000 tokens (83.33%) | [`84a2f5c3...`](https://stellar.expert/explorer/testnet/tx/84a2f5c3b5f215df736346e38e1267d7cd6998da10eef5c657bdaf8b0fe14eaf) | [`f6b68ed6...`](https://stellar.expert/explorer/testnet/tx/f6b68ed68f206a7242f80aa2a57f46dc722dd7de9c24eca988b708baeac3a8ef) |
| 1 | 2, supply conservation | 1,000,000 unbacked against a supply of 7,000 | [`5147d1cf...`](https://stellar.expert/explorer/testnet/tx/5147d1cf70ed28e35123161b3c26e47c7984bcaa40874437f15f1155ba277a20) | [`7757eade...`](https://stellar.expert/explorer/testnet/tx/7757eadeb46c7b73a434556d8d1147103c6461fbdfed356906861512df2e3929) |
| 2 | 3, fixed admin | 7,000 of 7,000 at risk | [`0340c61f...`](https://stellar.expert/explorer/testnet/tx/0340c61ff379d5cc6b7254e8a86fc06a42402563d1207975bbcbd9402fd04561) | [`8a0443df...`](https://stellar.expert/explorer/testnet/tx/8a0443df14caab7d117c7882ffabf1ae311b706a9080a7b975279c2873d64669) |

- The token has no pause function, so these claims did not pause anything.
- Reproduce with `scripts/live-token.sh` and `scripts/live-token-fix.sh` (they need the testnet identities and Docker).

The full loop, with a fix, on the upgradable token (1 Jan 2027): exploit proved and claimed (5 XLM, full tier), the admin upgraded the token to the patched code `23e7f317...0aad7a`, and the same calls were proved to hold on it. `verify_fix` accepted the proof in time and `disclosure` reports the finding as fixed and publishable.

| Step | Transaction |
|---|---|
| Create bounty 3 (rule 4) | [`2976415e...`](https://stellar.expert/explorer/testnet/tx/2976415e1ac541f5add401814a79a8920eee6bf5b282355859ec892e69af93d1) |
| Claim (exploit proof) | [`bc7f6225...`](https://stellar.expert/explorer/testnet/tx/bc7f6225863e77099395c69d30030c8df67048980a1f18ca845a4d5d7a974331) |
| Fix proof (`verify_fix`) | [`190bcbaf...`](https://stellar.expert/explorer/testnet/tx/190bcbafd5174c3710cb352d1e49e8e969383e3f3b89b3a910433a68667be902) |

## Benchmarks

Laptop (Apple Silicon, Docker 8 CPUs / 12 GB, emulated x86 prover container, RISC Zero 3.2.0):

| | |
|---|---|
| Prove time (Groth16) | 8,929 s for the exploit proof and 8,963 s for the fix proof, about 2.5 h each, on a clean run. The three earlier proofs took 10,692 s, 17,899 s and 45,845 s; the last two include the laptop sleeping part of the time, so only the first is a clean measurement. |
| Seal / journal | 260 bytes / 334 bytes |
| Native check before proving | about 1 s |
| Guest cycles, vault missing-auth exploit | 6.49M (8.19M before the SHA-256 precompile, 21% fewer) |
| Guest cycles, other exploits | vault rounding 11.47M, vault normal use 16.38M, token steal 2.13M, token mint 1.83M, token takeover 1.65M (`scripts/bench.sh`) |
| Claim transaction fee | 0.4943 XLM (first live claim) |
| Contract size | bounty about 24 KB, vault about 6 KB, token about 3 KB |

Cycles did not turn into proportionally faster proofs: the first token proof (2.1M cycles) took 10,692 s, about as long as a vault proof, so fixed Groth16 overhead dominates under emulation. The later proof times include stretches where the laptop was asleep or busy, so only the first is a clean measurement. Not measured: proving on native x86 or GPU hardware, which should be much faster. Proving needs about 12 GB of memory for these settings. `BONSAI_API_URL` and `BONSAI_API_KEY` are passed through to the prover container to use a remote prover; this is untested.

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

Two tabs serve the hunter and the protocol. **Submit proof**: drop `receipt.json` and the page checks the proof against the bounty (target, rule, code, open or paid), then sends `claim` or `verify_fix`. **Read a report**: the protocol drops `report.enc` and pastes its secret key; the page checks the key and the on-chain report hash, then decrypts in the browser. Nothing is uploaded. The web app's default contract is set in `web/src/config.ts`; scripts can point at another deployment with `BOUNTY=<id>`.

**Tests:** `cargo test -p bounty -p vault -p public-result -p report -p snapshot -p breachproof-cli` and `cargo test -p replay --features callfile`; web: `cd web && npx tsc --noEmit && npx tsx scripts/test-timeline.ts && npm run test:report`. CI runs all of these.

**The full loop** (testnet keys, Docker with 12 GB of memory, and hours of proving on a laptop). Needs the Stellar CLI and funded testnet identities named `breachproof-deployer`, `bp-hunter`, `bp-victim`:

```sh
cargo build --release -p breachproof-cli
scripts/live-token-fix.sh     # deploy a token, prove the exploit, claim, patch, prove the fix, verify it on-chain
scripts/live-token.sh         # three bounties, one per rule (supply, admin, auth), each proved and claimed
```

`STOP_BEFORE_PROVE=1 scripts/live-token-fix.sh` runs the cheap steps only (deploy, native checks, upgrade). `scripts/setup-demo.sh` deploys a bounty contract and the demo vault (`IMAGE_ID=<official image id>`); `scripts/setup-token-demo.sh` deploys the demo token. Optional environment variables: `SEGMENT_PO2` (prover segment size; lower uses less memory), `REMOTE=user@host` (prove on a rented x86 server), `RECEIPT=path` (reuse a receipt), `ANTHROPIC_API_KEY` and `BREACHPROOF_MODEL` (only for `breachproof assist`).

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
| `contracts/token` | Demo target: a token with three planted bugs and a patched build (`--features patched`) |
| `crates/public-result` | The frozen journal shared by the guest and the contract: 334 bytes, magic `BPR2` |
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
- Claim twice, on one bounty or across bounties, with the same proof or the same kind of break on the same code.
- Raise the payout tier or swap the report hash by editing the journal.
- Use a proof from another prover program, or one whose journal names another code hash, an old or future ledger, or another network.
- Claim when the rule holds.
- Pull the escrow back early: a bounty cannot be cancelled for 30 days after posting, so hunters can rely on it.

**Open limits (read these).** Changing the zkVM program means a new image ID, a redeploy and new proofs.

1. **The snapshot is only partly anchored to the chain.** The proof commits to the target's holdings of the rule token and its share supply, and the contract checks both against the live target within the bounty's tolerance (default 10%; the owner can switch it off). The replay also refuses any snapshot whose contract code does not hash to its key. Other state is still taken on trust, so a hunter could forge facts the anchors do not cover (for example one holder's balance). For the demo token the anchors are weak: it has no share supply and holds none of its own token, so both are zero. The tolerance cuts both ways: a target that moves more than that between snapshot and claim is rejected, and the hunter has to re-prove.
2. **A fix proof is only as good as its snapshot and the live check.** `verify_fix` requires the target to be running the proven fixed code on-chain and applies the same live snapshot check, but the rest of the fix snapshot is still the hunter's. The fix was verified live once, on a token built for it (see Live on testnet), and the token there has zero anchors, so what that run shows is the mechanism, not a strong snapshot.
3. **Duplicate blocking is by kind of break.** A finding is `(target, code, rule, reason)`, so varying the calls does not make a new finding. The cost: two genuinely different bugs that break the same rule the same way on the same code count as one, and only the first is paid.
4. **The fix proof needs the salt.** The call-sequence hash is salted so nobody can confirm a guess at the exploit from the hash. The same salt is needed to prove the fix, so it travels with the report; lose it and the fix proof cannot be made.
5. **Damage is one number per rule, measured inside a snapshot.** It is not a value at risk across the protocol. There are no rules for AMMs, lending, oracles or calls across several contracts.
6. **Proving is slow on consumer hardware.** Hours per proof on a laptop. Faster hardware was not measured.
7. **This is testnet software with a self-review, not an independent audit.**

**Trust assumptions, by design.**

- The owner picks the reward token and the target. A hostile token, or a target whose `pause` burns the budget, can make a claim revert. Hunters should simulate first (the CLI does) and accept only tokens they know.
- The bounty contract is guardian of every vault that names it, so any bounty on that vault with pause-on-claim can pause it on a valid proof of a break.
- The disclosure clock is a norm, not a lock. No chain can stop a hunter publishing early or a protocol ignoring the deadline; the chain makes both visible.

**Operational notes.** Reads do not extend storage lifetime. A non-native reward asset needs a trustline on the hunter's account.

## Credits

RISC Zero (zkVM, Groth16), Nethermind's `stellar-risc0-verifier`, the Soroban host. Prior art: zkPoEX (Ethereum) and a Midnight proof-of-exploit.

## License

Apache-2.0, see [LICENSE](LICENSE).
