use anyhow::Result;
use clap::{Parser, Subcommand};
use snapshot::{fetch, Snapshot};

const TESTNET_RPC: &str = "https://soroban-testnet.stellar.org";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Fetch entries and write a snapshot file.
    Fetch {
        #[arg(long, default_value = TESTNET_RPC)]
        rpc: String,
        #[arg(long, default_value = TESTNET_PASSPHRASE)]
        passphrase: String,
        /// Contract whose instance (and wasm code) to include. Repeatable.
        #[arg(long)]
        contract: Vec<String>,
        /// `CONTRACT:Name:ADDRESS` persistent entry such as Shares or Balance. Repeatable.
        #[arg(long)]
        data: Vec<String>,
        /// `ACCOUNT:CODE:ISSUER` trustline of a classic account. Repeatable.
        #[arg(long)]
        trustline: Vec<String>,
        #[arg(long)]
        out: String,
    },
    /// Print the hash of a snapshot file.
    Hash { file: String },
    /// Re-fetch the same keys and report whether on-chain state still matches the file.
    Check {
        file: String,
        #[arg(long, default_value = TESTNET_RPC)]
        rpc: String,
        #[arg(long)]
        contract: Vec<String>,
        #[arg(long)]
        data: Vec<String>,
        #[arg(long)]
        trustline: Vec<String>,
    },
}

fn keys(contracts: &[String], data: &[String], trustlines: &[String]) -> Result<Vec<stellar_xdr::curr::LedgerKey>> {
    let mut k = Vec::new();
    for c in contracts {
        k.push(fetch::instance_key(c)?);
    }
    for d in data {
        let p: Vec<&str> = d.split(':').collect();
        anyhow::ensure!(p.len() == 3, "--data expects CONTRACT:Name:ADDRESS, got {d}");
        k.push(fetch::named_address_key(p[0], p[1], p[2])?);
    }
    for t in trustlines {
        let p: Vec<&str> = t.split(':').collect();
        anyhow::ensure!(p.len() == 3, "--trustline expects ACCOUNT:CODE:ISSUER, got {t}");
        k.push(fetch::trustline_key(p[0], p[1], p[2])?);
    }
    Ok(k)
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Fetch { rpc, passphrase, contract, data, trustline, out } => {
            let s = fetch::fetch(&rpc, &passphrase, keys(&contract, &data, &trustline)?)?;
            std::fs::write(&out, serde_json::to_string_pretty(&s)?)?;
            println!("ledger {} entries {} hash {}", s.ledger_seq, s.entries.len(), hex::encode(s.hash()));
        }
        Cmd::Hash { file } => {
            let s: Snapshot = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            println!("{}", hex::encode(s.hash()));
        }
        Cmd::Check { file, rpc, contract, data, trustline } => {
            let old: Snapshot = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            let new = fetch::fetch(&rpc, TESTNET_PASSPHRASE, keys(&contract, &data, &trustline)?)?;
            println!("{}", if old.same_state(&new) { "same state" } else { "STATE CHANGED" });
        }
    }
    Ok(())
}
