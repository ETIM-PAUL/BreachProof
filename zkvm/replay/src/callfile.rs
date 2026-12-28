//! Call files: the hunter's exploit as readable JSON.
//!
//! ```json
//! { "source": "G...", "calls": [
//!   { "contract": "C...", "function": "withdraw",
//!     "args": ["address:G...", "i128:80000", "address:G..."] } ] }
//! ```
//! Argument forms: `address:`, `i128:`, `u128:`, `u64:`, `i64:`, `u32:`, `i32:`,
//! `bool:`, `symbol:`, `string:`, `bytes:` (hex).
use crate::Call;
use serde::Deserialize;
use soroban_env_host::xdr::*;

#[derive(Deserialize)]
pub struct CallFile {
    pub source: String,
    pub calls: Vec<CallSpec>,
}

#[derive(Deserialize)]
pub struct CallSpec {
    pub contract: String,
    pub function: String,
    #[serde(default)]
    pub args: Vec<String>,
}

fn address(s: &str) -> Result<ScAddress, String> {
    if s.starts_with('C') {
        let c = stellar_strkey::Contract::from_string(s).map_err(|e| format!("{s}: {e}"))?;
        Ok(ScAddress::Contract(ContractId(Hash(c.0))))
    } else {
        let k = stellar_strkey::ed25519::PublicKey::from_string(s).map_err(|e| format!("{s}: {e}"))?;
        Ok(ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(k.0)))))
    }
}

fn arg(s: &str) -> Result<ScVal, String> {
    let (kind, v) = s.split_once(':').ok_or_else(|| format!("argument needs a type prefix: {s}"))?;
    let e = |e: std::num::ParseIntError| format!("{s}: {e}");
    Ok(match kind {
        "address" => ScVal::Address(address(v)?),
        "i128" => {
            let n: i128 = v.parse().map_err(e)?;
            ScVal::I128(Int128Parts { hi: (n >> 64) as i64, lo: n as u64 })
        }
        "u128" => {
            let n: u128 = v.parse().map_err(e)?;
            ScVal::U128(UInt128Parts { hi: (n >> 64) as u64, lo: n as u64 })
        }
        "u64" => ScVal::U64(v.parse().map_err(e)?),
        "i64" => ScVal::I64(v.parse().map_err(e)?),
        "u32" => ScVal::U32(v.parse().map_err(e)?),
        "i32" => ScVal::I32(v.parse().map_err(e)?),
        "bool" => ScVal::Bool(v == "true"),
        "symbol" => ScVal::Symbol(ScSymbol(v.try_into().map_err(|_| format!("bad symbol {v}"))?)),
        "string" => ScVal::String(ScString(v.try_into().map_err(|_| format!("bad string {v}"))?)),
        "bytes" => ScVal::Bytes(ScBytes(hex::decode(v).map_err(|e| e.to_string())?.try_into().map_err(|_| "bytes too long")?)),
        other => return Err(format!("unknown argument type {other}")),
    })
}

pub fn parse(json: &str) -> Result<Vec<Call>, String> {
    let f: CallFile = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let ScAddress::Account(source) = address(&f.source)? else {
        return Err("source must be a G... account".into());
    };
    let source_xdr = source.to_xdr(Limits::none()).map_err(|e| e.to_string())?;
    f.calls
        .iter()
        .map(|c| {
            let args: Vec<ScVal> = c.args.iter().map(|a| arg(a)).collect::<Result<_, _>>()?;
            let host_fn = HostFunction::InvokeContract(InvokeContractArgs {
                contract_address: address(&c.contract)?,
                function_name: ScSymbol(c.function.as_str().try_into().map_err(|_| format!("bad function {}", c.function))?),
                args: args.try_into().map_err(|_| "too many args")?,
            });
            Ok(Call { host_fn: host_fn.to_xdr(Limits::none()).map_err(|e| e.to_string())?, source_account: source_xdr.clone() })
        })
        .collect()
}

#[derive(Deserialize)]
struct RuleFile {
    rule: String,
    target: String,
    token: String,
}

fn contract_id(s: &str) -> Result<[u8; 32], String> {
    stellar_strkey::Contract::from_string(s).map(|c| c.0).map_err(|e| format!("{s}: {e}"))
}

/// `{ "rule": "solvency", "target": "C...", "token": "C..." }`
pub fn parse_rule(json: &str) -> Result<crate::RuleSpec, String> {
    let f: RuleFile = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let id = match f.rule.as_str() {
        "solvency" => crate::RuleId::Solvency,
        "supply-conservation" => crate::RuleId::SupplyConservation,
        "fixed-admin" => crate::RuleId::FixedAdmin,
        "no-transfer-without-auth" => crate::RuleId::NoTransferWithoutAuth,
        "no-locked-funds" => crate::RuleId::NoLockedFunds,
        other => return Err(format!("unknown rule {other}")),
    };
    Ok(crate::RuleSpec { id, target: contract_id(&f.target)?, token: contract_id(&f.token)? })
}
