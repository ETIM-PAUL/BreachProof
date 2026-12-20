//! Replays an exploit call file against a snapshot twice, natively and inside
//! the zkVM guest, and checks both agree.
//! Usage: host <snapshot.json> <calls.json>
use methods::EXPLOIT_GUEST_ELF;
use replay::{callfile, replay, ReplayInput, ReplayOutput};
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
    let snapshot: Snapshot = serde_json::from_str(&std::fs::read_to_string(snap_path).unwrap()).unwrap();
    let calls = callfile::parse(&std::fs::read_to_string(calls_path).unwrap()).unwrap();
    let expected_snapshot_hash = snapshot.hash();
    let input = ReplayInput { snapshot, expected_snapshot_hash, calls };

    let native = replay(&input).expect("native replay failed");

    let env = ExecutorEnv::builder().write(&input).unwrap().build().unwrap();
    let session = default_executor().execute(env, EXPLOIT_GUEST_ELF).unwrap();
    let guest: Result<ReplayOutput, String> = session.journal.decode().unwrap();
    let guest = guest.expect("guest replay failed");

    assert_eq!(guest, native, "guest and native replay disagree");
    println!("snapshot hash {}", hex::encode(guest.snapshot_hash));
    println!("calls hash    {}", hex::encode(guest.calls_hash));
    println!("{} cycles, {} changed entries", session.cycles(), guest.changes.len());
    for c in &guest.changes {
        if let (Some(b), Some(a)) = (c.before.as_deref().and_then(balance), c.after.as_deref().and_then(balance)) {
            println!("trustline balance {b} -> {a} ({:+})", a - b);
        }
    }
}
