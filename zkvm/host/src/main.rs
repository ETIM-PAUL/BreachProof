//! Replays an exploit call file against a snapshot twice, natively and inside
//! the zkVM guest, and checks both agree.
//! Usage: host <snapshot.json> <calls.json> <rule.json>
use methods::EXPLOIT_GUEST_ELF;
use public_result::PublicResult;
use replay::{callfile, replay, ReplayInput};
use risc0_zkvm::{default_executor, ExecutorEnv};
use snapshot::Snapshot;
use stellar_xdr::{LedgerEntryData, Limits, ReadXdr};

fn balance(data: &[u8]) -> Option<i64> {
    match LedgerEntryData::from_xdr(data, Limits::none()).ok()? {
        LedgerEntryData::Trustline(t) => Some(t.balance),
        _ => None,
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let snap_path = args.next().expect("snapshot.json");
    let calls_path = args.next().expect("calls.json");
    let rule_path = args.next().expect("rule.json");
    let snapshot: Snapshot = serde_json::from_str(&std::fs::read_to_string(snap_path).unwrap()).unwrap();
    let calls = callfile::parse(&std::fs::read_to_string(calls_path).unwrap()).unwrap();
    let expected_snapshot_hash = snapshot.hash();
    let rule = callfile::parse_rule(&std::fs::read_to_string(rule_path).unwrap()).unwrap();
    let report_hash: [u8; 32] = std::env::var("REPORT_HASH").map(|h| hex::decode(h).unwrap().try_into().unwrap()).unwrap_or([0x42; 32]);
    let salt: [u8; 32] = std::env::var("SALT").map(|h| hex::decode(h).unwrap().try_into().unwrap()).unwrap_or([0; 32]);
    let input = ReplayInput { snapshot, expected_snapshot_hash, calls, rule, report_hash, salt };

    let native = replay(&input).expect("native replay failed");

    let env = ExecutorEnv::builder().write(&input).unwrap().build().unwrap();
    let session = default_executor().execute(env, EXPLOIT_GUEST_ELF).unwrap();
    // The journal is the raw 302-byte public result.
    let journal = session.journal.bytes.clone();
    assert_eq!(journal, native.public().encode().to_vec(), "guest journal differs from native replay");
    let public = PublicResult::decode(&journal).expect("journal does not decode");
    if let Ok(path) = std::env::var("WRITE_SAMPLE") {
        std::fs::write(format!("{path}.hex"), hex::encode(&journal)).unwrap();
    }
    let guest = native.clone();
    println!("snapshot hash {}", hex::encode(guest.snapshot_hash));
    println!("calls hash    {}", hex::encode(guest.calls_hash));
    println!("rule verdict  {:?} (journal: broken={} reason={})", guest.verdict, public.broken, public.reason);
    println!("{} cycles, {} changed entries", session.cycles(), guest.changes.len());
    for c in &guest.changes {
        if let (Some(b), Some(a)) = (c.before.as_deref().and_then(balance), c.after.as_deref().and_then(balance)) {
            println!("trustline balance {b} -> {a} ({:+})", a - b);
        }
    }
}
