//! Hunter CLI: `snapshot` the target's live state, `prove` an exploit against
//! it, `submit` the proof to claim a bounty.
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
        /// Prove directly on this machine (needs Linux x86_64 and the risc0 toolchain)
        /// instead of in the prover container.
        #[arg(long)]
        local: bool,
        /// Only run the native check; do not prove.
        #[arg(long)]
        dry_run: bool,
        /// Repository root, where docker/prove-exploit.sh lives.
        #[arg(long, default_value = ".")]
        root: String,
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
        /// Check the receipt and print what would be sent, without sending.
        #[arg(long)]
        dry_run: bool,
    },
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
        Cmd::Prove { snapshot, calls, rule, out, local, dry_run, root } => {
            // Run the exploit natively first: it takes seconds and tells the
            // hunter whether proving (slow) is worth starting.
            let snap = load_snapshot(&snapshot)?;
            let call_list = callfile::parse(&std::fs::read_to_string(&calls).with_context(|| format!("reading {calls}"))?)
                .map_err(anyhow::Error::msg)?;
            let rule_spec = callfile::parse_rule(&std::fs::read_to_string(&rule).with_context(|| format!("reading {rule}"))?)
                .map_err(anyhow::Error::msg)?;
            let hash = snap.hash();
            let input = ReplayInput { snapshot: snap, expected_snapshot_hash: hash, calls: call_list, rule: rule_spec, report_hash: [0x42; 32] };
            let result = replay(&input).map_err(|e| anyhow::anyhow!("exploit failed to replay: {e}"))?;
            println!("native check: {:?}  (snapshot {})", result.verdict, hex::encode(&hash[..6]));
            if result.verdict == Verdict::Holds {
                bail!("the rule holds for these calls; there is nothing to prove");
            }
            if dry_run {
                return Ok(());
            }
            let status = if local {
                Command::new("cargo")
                    .args(["run", "-p", "host", "--release", "--features", "prove", "--bin", "prove_exploit", "--", &snapshot, &calls, &rule, &out])
                    .current_dir(&root)
                    .env("VERIFIER_SELECTOR", std::env::var("VERIFIER_SELECTOR").unwrap_or_else(|_| "2f34b762".into()))
                    .status()
            } else {
                Command::new("docker/prove-exploit.sh").args([&snapshot, &calls, &rule, &out]).current_dir(&root).status()
            }
            .context("could not start the prover")?;
            ensure!(status.success(), "proving failed");
            println!("receipt written to {out}");
        }
        Cmd::Submit { contract, id, receipt, source, network, dry_run } => {
            let r: Receipt = serde_json::from_str(&std::fs::read_to_string(&receipt).with_context(|| format!("reading {receipt}"))?)
                .context("receipt file")?;
            let journal = hex::decode(&r.journal).context("journal is not hex")?;
            let p = PublicResult::decode(&journal).map_err(|e| anyhow::anyhow!("journal does not decode: {e:?}"))?;
            ensure!(p.broken, "the proof says the rule holds; the vault would reject it");
            println!("proof: rule {} broken, snapshot ledger {}, hunter key {}", p.rule_id, p.ledger_seq, hex::encode(&p.hunter[..6]));
            let args = [
                "contract", "invoke", "--id", &contract, "--source", &source, "--network", &network, "--",
                "claim", "--id", &id.to_string(), "--seal", &r.seal, "--journal", &r.journal,
            ];
            if dry_run {
                println!("would run: stellar contract invoke ... claim --id {id} (seal {} bytes, journal {} bytes)", r.seal.len() / 2, journal.len());
                return Ok(());
            }
            let status = Command::new("stellar").args(args).status().context("could not run the stellar CLI")?;
            ensure!(status.success(), "claim was rejected (see the error above)");
        }
    }
    Ok(())
}
