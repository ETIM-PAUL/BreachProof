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

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Fetch { rpc, passphrase, contract, data, trustline, out } => {
            let s = fetch::fetch(&rpc, &passphrase, fetch::keys_from_specs(&contract, &data, &trustline)?)?;
            std::fs::write(&out, serde_json::to_string_pretty(&s)?)?;
            println!("ledger {} entries {} hash {}", s.ledger_seq, s.entries.len(), hex::encode(s.hash()));
        }
        Cmd::Hash { file } => {
            let s: Snapshot = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            println!("{}", hex::encode(s.hash()));
        }
        Cmd::Check { file, rpc, contract, data, trustline } => {
            let old: Snapshot = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            let new = fetch::fetch(&rpc, TESTNET_PASSPHRASE, fetch::keys_from_specs(&contract, &data, &trustline)?)?;
            println!("{}", if old.same_state(&new) { "same state" } else { "STATE CHANGED" });
        }
    }
    Ok(())
}
