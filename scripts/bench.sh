#!/usr/bin/env bash
# Benchmarks that need no proving: cycles for each demo exploit (zkVM executor) and
# the fee breakdown of a claim transaction on testnet.
# Usage: scripts/bench.sh [vault-snapshot.json] [claim-tx-hash]
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.risc0/bin:$PATH" RISC0_SKIP_BUILD_KERNELS=1
SNAP=${1:-}; TX=${2:-}
cargo build -q -p host --release --bin exec_exploit
run() {
  printf '%-22s ' "$1"
  ./target/release/exec_exploit "$2" "$3" "$4" | tail -1 \
    | python3 -c "import json,sys;r=json.load(sys.stdin);print(f\"{r['cycles']:>10,} cycles  {r['segments']:>2} segments  {r['execute_seconds']:.2f}s  broken={r['broken']}  damage={r['damage']}/{r['damage_reference']}\")"
}
F=fixtures
for x in exploit-missing-auth exploit-rounding normal-use; do run "vault $x" "${SNAP:-$F/vault-snapshot.json}" $F/$x.json $F/rule-solvency.json; done
run "token steal" $F/token-snapshot.json $F/token-steal.json $F/token-rule-no-transfer-without-auth.json
run "token mint" $F/token-snapshot.json $F/token-mint.json $F/token-rule-supply-conservation.json
run "token takeover" $F/token-snapshot.json $F/token-takeover.json $F/token-rule-fixed-admin.json
[ -n "$TX" ] || exit 0
RPC=https://soroban-testnet.stellar.org
curl -s -X POST $RPC -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getTransaction\",\"params\":{\"hash\":\"$TX\"}}" > /tmp/bp-bench-tx.json
python3 - <<'PY'
import json,subprocess
r=json.load(open('/tmp/bp-bench-tx.json'))['result']
def dec(t,x): return json.loads(subprocess.run(['stellar','xdr','decode','--type',t,'--input','stream-base64','--output','json'],input=x,capture_output=True,text=True).stdout)
res=dec('TransactionEnvelope',r['envelopeXdr'])['tx']['tx']['ext']['v1']['resources']
m=dec('TransactionMeta',r['resultMetaXdr']); v=m.get('v4') or m['v3']
e=v['soroban_meta']['ext']['v1']
print(f"cpu instructions {res['instructions']:,}  read {res['disk_read_bytes']:,} B  write {res['write_bytes']:,} B")
print(f"non-refundable fee {e['total_non_refundable_resource_fee_charged']} stroops; refundable {e['total_refundable_resource_fee_charged']} (rent {e['rent_fee_charged']})")
PY
