//! Fetch ledger entries over Stellar RPC and build a `Snapshot`.
use crate::{Entry, Snapshot};
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use stellar_xdr::*;

pub fn network_id(passphrase: &str) -> [u8; 32] {
    Sha256::digest(passphrase.as_bytes()).into()
}

pub fn contract_address(c: &str) -> Result<ScAddress> {
    let id = stellar_strkey::Contract::from_string(c).map_err(|e| anyhow!("{c}: {e}"))?;
    Ok(ScAddress::Contract(ContractId(Hash(id.0))))
}

pub fn account_address(a: &str) -> Result<ScAddress> {
    let k = stellar_strkey::ed25519::PublicKey::from_string(a).map_err(|e| anyhow!("{a}: {e}"))?;
    Ok(ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(k.0)))))
}

pub fn any_address(a: &str) -> Result<ScAddress> {
    if a.starts_with('C') { contract_address(a) } else { account_address(a) }
}

pub fn instance_key(contract: &str) -> Result<LedgerKey> {
    Ok(LedgerKey::ContractData(LedgerKeyContractData {
        contract: contract_address(contract)?,
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    }))
}

/// `Name(Address)` persistent entries, e.g. `Shares(user)` or `Balance(user)`.
pub fn named_address_key(contract: &str, name: &str, addr: &str) -> Result<LedgerKey> {
    let key = ScVal::Vec(Some(ScVec(
        vec![ScVal::Symbol(ScSymbol(name.try_into()?)), ScVal::Address(any_address(addr)?)].try_into()?,
    )));
    Ok(LedgerKey::ContractData(LedgerKeyContractData {
        contract: contract_address(contract)?,
        key,
        durability: ContractDataDurability::Persistent,
    }))
}

/// Classic-account balance of an issued asset (what a token contract reads for a G... holder).
pub fn trustline_key(account: &str, code: &str, issuer: &str) -> Result<LedgerKey> {
    let ScAddress::Account(account_id) = account_address(account)? else { unreachable!() };
    let ScAddress::Account(issuer_id) = account_address(issuer)? else { unreachable!() };
    let mut c = [0u8; 4];
    anyhow::ensure!(!code.is_empty() && code.len() <= 4, "only 1-4 character asset codes are supported");
    c[..code.len()].copy_from_slice(code.as_bytes());
    Ok(LedgerKey::Trustline(LedgerKeyTrustLine {
        account_id,
        asset: TrustLineAsset::CreditAlphanum4(AlphaNum4 { asset_code: AssetCode4(c), issuer: issuer_id }),
    }))
}

struct Raw {
    key: Vec<u8>,
    data: LedgerEntryData,
    last_modified: u32,
    live_until: Option<u32>,
}

/// POST a JSON-RPC request, retrying dropped connections (public RPC nodes drop some).
fn post(url: &str, body: serde_json::Value) -> Result<serde_json::Value> {
    let mut last = None;
    for attempt in 0..4 {
        match ureq::post(url).send_json(body.clone()) {
            Ok(r) => return Ok(r.into_json()?),
            Err(e @ ureq::Error::Status(..)) => return Err(e.into()),
            Err(e) => {
                last = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(500 * (attempt + 1)));
            }
        }
    }
    Err(last.expect("at least one attempt").into())
}

fn rpc(url: &str, keys: &[LedgerKey]) -> Result<(u32, Vec<Raw>)> {
    let b64: Vec<String> = keys.iter().map(|k| k.to_xdr_base64(Limits::none())).collect::<Result<_, _>>()?;
    let resp = post(url, serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "getLedgerEntries", "params": { "keys": b64 }
    }))?;
    if let Some(e) = resp.get("error") {
        bail!("rpc error: {e}");
    }
    let result = &resp["result"];
    let latest = result["latestLedger"].as_u64().context("latestLedger")? as u32;
    let mut out = Vec::new();
    for e in result["entries"].as_array().map(|v| v.as_slice()).unwrap_or(&[]) {
        let key = LedgerKey::from_xdr_base64(e["key"].as_str().context("key")?, Limits::none())?;
        out.push(Raw {
            key: key.to_xdr(Limits::none())?,
            data: LedgerEntryData::from_xdr_base64(e["xdr"].as_str().context("xdr")?, Limits::none())?,
            last_modified: e["lastModifiedLedgerSeq"].as_u64().context("lastModified")? as u32,
            live_until: e["liveUntilLedgerSeq"].as_u64().map(|v| v as u32),
        });
    }
    if out.len() != keys.len() {
        let got: std::collections::HashSet<_> = out.iter().map(|r| r.key.clone()).collect();
        let missing: Vec<String> = keys
            .iter()
            .filter(|k| !got.contains(&k.to_xdr(Limits::none()).unwrap_or_default()))
            .map(|k| format!("{k:?}"))
            .collect();
        bail!("rpc returned {} of {} entries; missing or archived: {}", out.len(), keys.len(), missing.join("; "));
    }
    Ok((latest, out))
}

fn latest_ledger_info(url: &str) -> Result<(u32, u64)> {
    let r = post(url, serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getLatestLedger"}))?;
    let r = &r["result"];
    Ok((
        r["protocolVersion"].as_u64().context("protocolVersion")? as u32,
        r["closeTime"].as_str().context("closeTime")?.parse()?,
    ))
}

/// Fetch `keys`, plus the wasm code of every contract instance among them.
pub fn fetch(rpc_url: &str, passphrase: &str, keys: Vec<LedgerKey>) -> Result<Snapshot> {
    let (latest, mut raws) = rpc(rpc_url, &keys)?;
    let mut code_keys = Vec::new();
    for r in &raws {
        if let LedgerEntryData::ContractData(cd) = &r.data {
            if let ScVal::ContractInstance(i) = &cd.val {
                if let ContractExecutable::Wasm(h) = &i.executable {
                    code_keys.push(LedgerKey::ContractCode(LedgerKeyContractCode { hash: h.clone() }));
                }
            }
        }
    }
    if !code_keys.is_empty() {
        raws.extend(rpc(rpc_url, &code_keys)?.1);
    }
    let mut seen = std::collections::HashSet::new();
    let entries = raws
        .into_iter()
        .filter(|r| seen.insert(r.key.clone()))
        .map(|r| Ok(Entry {
            key: r.key,
            data: r.data.to_xdr(Limits::none())?,
            last_modified: r.last_modified,
            live_until: r.live_until,
        }))
        .collect::<Result<Vec<_>>>()?;
    let (protocol_version, close_time) = latest_ledger_info(rpc_url)?;
    Ok(Snapshot { network_id: network_id(passphrase), ledger_seq: latest, protocol_version, close_time, entries })
}

/// Ledger keys from the textual forms the CLIs accept: contract IDs,
/// `CONTRACT:Name:ADDRESS` and `ACCOUNT:CODE:ISSUER`.
pub fn keys_from_specs(contracts: &[String], data: &[String], trustlines: &[String]) -> Result<Vec<LedgerKey>> {
    let mut k = Vec::new();
    for c in contracts {
        k.push(instance_key(c)?);
    }
    for d in data {
        let p: Vec<&str> = d.split(':').collect();
        anyhow::ensure!(p.len() == 3, "--data expects CONTRACT:Name:ADDRESS, got {d}");
        k.push(named_address_key(p[0], p[1], p[2])?);
    }
    for t in trustlines {
        let p: Vec<&str> = t.split(':').collect();
        anyhow::ensure!(p.len() == 3, "--trustline expects ACCOUNT:CODE:ISSUER, got {t}");
        k.push(trustline_key(p[0], p[1], p[2])?);
    }
    Ok(k)
}
