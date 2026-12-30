//! Hunter CLI: `snapshot` the target's live state, `prove` an exploit against
//! it, `submit` the proof to claim a bounty.
mod assist;
use anyhow::{bail, ensure, Context, Result};
use clap::{Parser, Subcommand};
use public_result::PublicResult;
use replay::{callfile, replay, ReplayInput, Verdict};
use serde::Deserialize;
use snapshot::{fetch, Snapshot};
use std::process::Command;

const TESTNET_RPC: &str = "https://soroban-testnet.stellar.org";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

#[derive(Parser)]
#[command(name = "breachproof", about = "Prove an exploit privately, claim the bounty")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Fetch the target's live ledger entries into a snapshot file.
    Snapshot {
        /// JSON file listing what to fetch: {"contracts":[..],"data":["C:Name:ADDR"],"trustlines":["ACC:CODE:ISSUER"]}
        #[arg(long)]
        keys: String,
        #[arg(long, default_value = "out/snapshot.json")]
        out: String,
        #[arg(long, default_value = TESTNET_RPC)]
        rpc: String,
        #[arg(long, default_value = TESTNET_PASSPHRASE)]
        passphrase: String,
    },
    /// Check the exploit natively, then prove it in the zkVM (Groth16 receipt).
    Prove {
        #[arg(long, default_value = "out/snapshot.json")]
        snapshot: String,
        #[arg(long)]
        calls: String,
        #[arg(long)]
        rule: String,
        #[arg(long, default_value = "out/exploit-receipt.json")]
        out: String,
        /// Encrypted report (from `report encrypt`). Its sha256 is committed inside the proof.
        #[arg(long)]
        report: Option<String>,
        /// Prove directly on this machine (needs Linux x86_64 and the risc0 toolchain)
        /// instead of in the prover container.
        #[arg(long)]
        local: bool,
        /// Only run the native check; do not prove.
        #[arg(long)]
        dry_run: bool,
        /// Prove the fix: the exploit should now fail on the patched target. Use with `submit --fix`.
        #[arg(long)]
        fix: bool,
        /// The secret salt blinding the committed call hash (64 hex characters, or a file holding them).
        /// A new exploit proof makes one and saves it next to the receipt; a fix proof must reuse it.
        #[arg(long)]
        salt: Option<String>,
        /// Repository root, where docker/prove-exploit.sh lives.
        #[arg(long, default_value = ".")]
        root: String,
    },
    /// Optional AI helpers (need ANTHROPIC_API_KEY). The model only proposes; everything is checked here.
    Assist {
        #[command(subcommand)]
        cmd: AssistCmd,
    },
    /// Encrypt a vulnerability report to the protocol's key (see `prove --report`).
    Report {
        #[command(subcommand)]
        cmd: ReportCmd,
    },
    /// Submit a receipt to claim a bounty.
    Submit {
        /// Bounty contract address.
        #[arg(long)]
        contract: String,
        #[arg(long)]
        id: u32,
        #[arg(long, default_value = "out/exploit-receipt.json")]
        receipt: String,
        /// Stellar CLI identity that pays the fee. The reward goes to the hunter inside the proof.
        #[arg(long)]
        source: String,
        #[arg(long, default_value = "testnet")]
        network: String,
        /// The encrypted report you will hand over; checked against the hash inside the proof.
        #[arg(long)]
        report: Option<String>,
        /// Check the receipt and print what would be sent, without sending.
        #[arg(long)]
        dry_run: bool,
        /// The receipt proves a fix (see `prove --fix`): verify it on the paid bounty instead of claiming.
        #[arg(long)]
        fix: bool,
    },
}

#[derive(Subcommand)]
enum AssistCmd {
    /// Draft a rule file from a one-line description of what must never happen.
    Rule {
        #[arg(long)]
        describe: String,
        /// Contract the rule protects.
        #[arg(long)]
        target: String,
        /// Token contract the target holds.
        #[arg(long)]
        token: String,
        #[arg(long, default_value = "out/rule.json")]
        out: String,
        /// Match by keywords on this machine; nothing is sent anywhere.
        #[arg(long)]
        offline: bool,
    },
    /// Turn a Soroban test (Rust source) into a call file, then check it with `prove --dry-run`.
    Calls {
        /// The Rust test that performs the attack.
        #[arg(long)]
        test: String,
        /// Your G... account; it signs every call.
        #[arg(long)]
        source: String,
        /// Contracts the calls may touch (the target, and usually its token).
        #[arg(long, required = true)]
        contract: Vec<String>,
        #[arg(long, default_value = "out/calls.json")]
        out: String,
    },
}

#[derive(Subcommand)]
enum ReportCmd {
    /// Protocol side: make a report key pair. Prints the public key to register on the bounty.
    Keygen {
        /// Where to write the secret key (hex). Keep it private.
        #[arg(long)]
        secret_out: String,
    },
    /// Hunter side: encrypt a report file to the protocol's public key.
    Encrypt {
        #[arg(long)]
        report: String,
        /// The bounty's report key, 64 hex characters.
        #[arg(long)]
        key: String,
        #[arg(long, default_value = "out/report.enc")]
        out: String,
    },
    /// Protocol side: check an encrypted report against the hash the hunter
    /// committed to, then decrypt it. The hash is checked first; a report that
    /// does not match is never decrypted.
    Decrypt {
        /// Secret key file from `report keygen`.
        #[arg(long)]
        secret: String,
        /// The encrypted report the hunter sent.
        #[arg(long)]
        report: String,
        /// Take the committed hash from a proof receipt file...
        #[arg(long, conflicts_with_all = ["contract", "id"])]
        receipt: Option<String>,
        /// ...or from the paid claim recorded on the bounty contract.
        #[arg(long, requires = "id")]
        contract: Option<String>,
        #[arg(long)]
        id: Option<u32>,
        /// Stellar CLI identity used to read the contract.
        #[arg(long, default_value = "bp-hunter")]
        source: String,
        #[arg(long, default_value = "testnet")]
        network: String,
        /// Write the plaintext here instead of printing it.
        #[arg(long)]
        out: Option<String>,
    },
}

fn hex32(s: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(s.trim()).ok().and_then(|v| v.try_into().ok()).with_context(|| format!("{what} must be 64 hex characters"))
}

#[derive(Deserialize)]
struct Keys {
    #[serde(default)]
    contracts: Vec<String>,
    #[serde(default)]
    data: Vec<String>,
    #[serde(default)]
    trustlines: Vec<String>,
}

#[derive(Deserialize)]
struct Receipt {
    seal: String,
    journal: String,
    #[allow(dead_code)]
    image_id: String,
}

/// 32 random bytes that blind the call hash.
fn new_salt() -> [u8; 32] {
    report::random_bytes()
}

/// A salt given as 64 hex characters, or as a file holding them.
fn parse_salt(arg: &str) -> Result<[u8; 32]> {
    let text = match std::fs::read_to_string(arg) {
        Ok(t) => t,
        Err(_) => arg.to_string(),
    };
    let bytes = hex::decode(text.trim()).context("the salt is not hex")?;
    bytes.try_into().map_err(|_| anyhow::anyhow!("the salt must be 32 bytes (64 hex characters)"))
}

fn load_snapshot(path: &str) -> Result<Snapshot> {
    serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?)
        .with_context(|| format!("{path} is not a snapshot file"))
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Snapshot { keys, out, rpc, passphrase } => {
            let k: Keys = serde_json::from_str(&std::fs::read_to_string(&keys).with_context(|| format!("reading {keys}"))?)
                .context("keys file")?;
            let s = fetch::fetch(&rpc, &passphrase, fetch::keys_from_specs(&k.contracts, &k.data, &k.trustlines)?)?;
            if let Some(dir) = std::path::Path::new(&out).parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&out, serde_json::to_string_pretty(&s)?)?;
            println!("snapshot written to {out}");
            println!("  ledger {}  entries {}  hash {}", s.ledger_seq, s.entries.len(), hex::encode(s.hash()));
        }
        Cmd::Prove { snapshot, calls, rule, out, report, local, dry_run, fix, salt, root } => {
            // Run the exploit natively first: it takes seconds and tells the
            // hunter whether proving (slow) is worth starting.
            let snap = load_snapshot(&snapshot)?;
            let call_list = callfile::parse(&std::fs::read_to_string(&calls).with_context(|| format!("reading {calls}"))?)
                .map_err(anyhow::Error::msg)?;
            let rule_spec = callfile::parse_rule(&std::fs::read_to_string(&rule).with_context(|| format!("reading {rule}"))?)
                .map_err(anyhow::Error::msg)?;
            let hash = snap.hash();
            let report_hash = match &report {
                Some(f) => report::report_hash(&std::fs::read(f).with_context(|| format!("reading {f}"))?),
                None => [0x42; 32], // placeholder: no report committed
            };
            let (salt, fresh_salt) = match salt {
                Some(s) => (parse_salt(&s)?, false),
                None if fix => bail!("a fix proof needs the same --salt as the exploit proof (it is in <receipt>.salt, and belongs in your report)"),
                None => (new_salt(), true),
            };
            let input = ReplayInput { snapshot: snap, expected_snapshot_hash: hash, calls: call_list, rule: rule_spec, report_hash, salt };
            let result = replay(&input).map_err(|e| anyhow::anyhow!("exploit failed to replay: {e}"))?;
            println!("native check: {:?}  (snapshot {})", result.verdict, hex::encode(&hash[..6]));
            if result.damage_reference > 0 {
                let bps = result.damage.saturating_mul(10_000) / result.damage_reference;
                println!(
                    "damage: {} of {} tokens drained ({}.{:02}%); the bounty pays by tier on this",
                    result.damage, result.damage_reference, bps / 100, bps % 100
                );
            }
            if report.is_some() {
                println!("report hash committed in the proof: {}", hex::encode(report_hash));
            } else {
                println!("warning: no --report given; the proof commits to a placeholder, not a report");
            }
            if result.reverted > 0 {
                println!("{} of {} call(s) were refused by the target and changed nothing", result.reverted, result.results.len());
            }
            if fix {
                if result.verdict != Verdict::Holds {
                    bail!("the exploit still breaks the rule on this snapshot; the fix is not done");
                }
            } else if result.verdict == Verdict::Holds {
                bail!("the rule holds for these calls; there is nothing to prove (use --fix to prove a patch)");
            }
            if dry_run {
                return Ok(());
            }
            if fresh_salt {
                let path = format!("{out}.salt");
                if let Some(dir) = std::path::Path::new(&path).parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&path, hex::encode(salt))?;
                println!("salt written to {path}: keep it with your call file and put it in your report, the fix proof needs it");
            }
            let status = if local {
                Command::new("cargo")
                    .args(["run", "-p", "host", "--release", "--features", "prove", "--bin", "prove_exploit", "--", &snapshot, &calls, &rule, &out])
                    .current_dir(&root)
                    .env("REPORT_HASH", hex::encode(report_hash))
                    .env("SALT", hex::encode(salt))
                    .env("VERIFIER_SELECTOR", std::env::var("VERIFIER_SELECTOR").unwrap_or_else(|_| "2f34b762".into()))
                    .status()
            } else {
                Command::new("docker/prove-exploit.sh")
                    .args([&snapshot, &calls, &rule, &out])
                    .env("REPORT_HASH", hex::encode(report_hash))
                    .env("SALT", hex::encode(salt))
                    .current_dir(&root)
                    .status()
            }
            .context("could not start the prover")?;
            ensure!(status.success(), "proving failed");
            println!("receipt written to {out}");
        }
        Cmd::Assist { cmd } => match cmd {
            AssistCmd::Rule { describe, target, token, out, offline } => {
                let (name, file, why) = if offline {
                    let (name, why) = assist::offline_rule(&describe)?;
                    let file = serde_json::json!({ "rule": name, "target": target, "token": token }).to_string();
                    replay::callfile::parse_rule(&file).map_err(anyhow::Error::msg).context("target or token is not a valid contract address")?;
                    (name, file, why)
                } else {
                    println!("sending your description to the Anthropic API (not the contract addresses)");
                    let d = assist::draft_rule(&describe, &target, &token, &assist::anthropic)?;
                    (d.name, d.file, d.why)
                };
                if let Some(dir) = std::path::Path::new(&out).parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&out, &file)?;
                println!("rule: {name}\nwhy: {why}\nwritten to {out}");
            }
            AssistCmd::Calls { test, source, contract, out } => {
                let src = std::fs::read_to_string(&test).with_context(|| format!("reading {test}"))?;
                println!("sending {test} and the contract addresses you listed to the Anthropic API");
                let allowed: Vec<&str> = contract.iter().map(String::as_str).collect();
                let file = assist::calls_from_test(&src, &source, &allowed, &assist::anthropic)?;
                if let Some(dir) = std::path::Path::new(&out).parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&out, &file)?;
                println!("calls written to {out}\nnext: breachproof prove --calls {out} --rule <rule.json> --dry-run   (the drafted calls are only a proposal until they replay)");
            }
        },
        Cmd::Report { cmd } => match cmd {
            ReportCmd::Keygen { secret_out } => {
                let kp = report::generate_keypair();
                std::fs::write(&secret_out, hex::encode(kp.secret))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&secret_out, std::fs::Permissions::from_mode(0o600))?;
                }
                println!("secret key written to {secret_out} (keep it private)");
                println!("report key (register this on the bounty): {}", hex::encode(kp.public));
            }
            ReportCmd::Decrypt { secret, report: file, receipt, contract, id, source, network, out } => {
                let expected: [u8; 32] = match (receipt, contract, id) {
                    (Some(r), None, None) => {
                        let r: Receipt = serde_json::from_str(&std::fs::read_to_string(&r).with_context(|| format!("reading {r}"))?)
                            .context("receipt file")?;
                        let j = hex::decode(&r.journal).context("journal is not hex")?;
                        PublicResult::decode(&j).map_err(|e| anyhow::anyhow!("journal does not decode: {e:?}"))?.report_hash
                    }
                    (None, Some(c), Some(id)) => {
                        let o = Command::new("stellar")
                            .args(["contract", "invoke", "--id", &c, "--source", &source, "--network", &network, "--", "get_claim", "--id", &id.to_string()])
                            .output()
                            .context("could not run the stellar CLI")?;
                        ensure!(o.status.success(), "could not read the claim: {}", String::from_utf8_lossy(&o.stderr));
                        let v: serde_json::Value = serde_json::from_slice(&o.stdout).context("unexpected claim output")?;
                        hex32(v["report_hash"].as_str().context("claim has no report_hash")?, "report_hash")?
                    }
                    _ => bail!("give either --receipt, or --contract with --id"),
                };
                let blob = std::fs::read(&file).with_context(|| format!("reading {file}"))?;
                let got = report::report_hash(&blob);
                ensure!(
                    got == expected,
                    "report does not match the proof: it hashes to {} but the proof commits to {}. Not decrypting.",
                    hex::encode(got),
                    hex::encode(expected)
                );
                println!("hash matches the proof: {}", hex::encode(got));
                let key = hex32(&std::fs::read_to_string(&secret).with_context(|| format!("reading {secret}"))?, "secret key")?;
                let plain = report::decrypt(&key, &blob).map_err(anyhow::Error::from)?;
                match out {
                    Some(o) => {
                        std::fs::write(&o, &plain)?;
                        println!("report written to {o}");
                    }
                    None => println!("---\n{}", String::from_utf8_lossy(&plain)),
                }
            }
            ReportCmd::Encrypt { report: file, key, out } => {
                let blob = report::encrypt(&hex32(&key, "key")?, &std::fs::read(&file).with_context(|| format!("reading {file}"))?);
                if let Some(dir) = std::path::Path::new(&out).parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&out, &blob)?;
                println!("encrypted report written to {out} ({} bytes)", blob.len());
                println!("report hash: {}", hex::encode(report::report_hash(&blob)));
            }
        },
        Cmd::Submit { contract, id, receipt, source, network, report, dry_run, fix } => {
            let r: Receipt = serde_json::from_str(&std::fs::read_to_string(&receipt).with_context(|| format!("reading {receipt}"))?)
                .context("receipt file")?;
            let journal = hex::decode(&r.journal).context("journal is not hex")?;
            let p = PublicResult::decode(&journal).map_err(|e| anyhow::anyhow!("journal does not decode: {e:?}"))?;
            if fix {
                ensure!(!p.broken, "the proof says the rule is still broken; it does not prove a fix");
            } else {
                ensure!(p.broken, "the proof says the rule holds; the vault would reject it (use --fix for a fix proof)");
            }
            let function = if fix { "verify_fix" } else { "claim" };
            if let Some(f) = &report {
                let h = report::report_hash(&std::fs::read(f).with_context(|| format!("reading {f}"))?);
                ensure!(h == p.report_hash, "{f} is not the report this proof commits to");
                println!("report {f} matches the hash in the proof");
            }
            println!("proof: rule {} {}, snapshot ledger {}, hunter key {}", p.rule_id, if p.broken { "broken" } else { "holds" }, p.ledger_seq, hex::encode(&p.hunter[..6]));
            let args = [
                "contract", "invoke", "--id", &contract, "--source", &source, "--network", &network, "--",
                function, "--id", &id.to_string(), "--seal", &r.seal, "--journal", &r.journal,
            ];
            if dry_run {
                println!("would run: stellar contract invoke ... {function} --id {id} (seal {} bytes, journal {} bytes)", r.seal.len() / 2, journal.len());
                return Ok(());
            }
            let status = Command::new("stellar").args(args).status().context("could not run the stellar CLI")?;
            ensure!(status.success(), "{function} was rejected (see the error above)");
        }
    }
    Ok(())
}
