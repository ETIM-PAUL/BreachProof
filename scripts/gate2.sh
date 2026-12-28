#!/usr/bin/env bash
# Gate 2: the whole loop on testnet, from a bounty to a decrypted report.
#   report key -> encrypted report -> snapshot -> proof -> bounty -> claim -> paid -> decrypt
# Run it twice in a row; each run uses fresh keys, a fresh snapshot and a fresh bounty.
#
# Env:
#   REMOTE=user@host   prove on a rented x86 server (scripts/remote-prove.sh); default is the local container
#   RECEIPT=path.json  reuse an existing receipt instead of proving (it must match this run's report)
#   STOP_BEFORE_PROVE=1  do the cheap steps only and stop
#   HUNTER=bp-hunter OWNER=breachproof-deployer  Stellar CLI identities
set -euo pipefail
cd "$(dirname "$0")/.."
HUNTER=${HUNTER:-bp-hunter}; OWNER=${OWNER:-breachproof-deployer}; NET=testnet
B=target/release/breachproof
[ -x "$B" ] || cargo build --release -p breachproof-cli
BOUNTY=$(awk '/^\[bounty-v2\]/{f=1} f&&/^contract/{print;exit}' deployments/testnet.toml | cut -d'"' -f2)
XLM=CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC
VAULT=CDSMSJSUWFT3F45VPPAIF3RPKGGG7UWDB7IGLW5LH4PKKE2GGMKANH7Q
TOKEN=CC36I4F5O7XRTYHRFCV3AVWHU5XUF74M553Z6KQRVN6LNIFHKL2QBONO
W=out/gate2/$(date +%Y%m%d-%H%M%S); mkdir -p "$W"
step() { printf '\n== %s\n' "$*"; }
hex32() { python3 -c "import base64,sys;s=sys.argv[1];print(base64.b32decode(s+'='*((8-len(s)%8)%8))[1:33].hex())" "$1"; }
inv() { stellar contract invoke --id "$BOUNTY" --network $NET "$@" 2> >(grep -v dotenv >&2); }
echo "bounty contract $BOUNTY"; echo "workdir $W"

step "1. protocol makes a report key"
$B report keygen --secret-out "$W/protocol.key" | tee "$W/keygen.txt"
KEY=$(sed -n 's/.*: //p' "$W/keygen.txt" | tail -1)

step "2. hunter encrypts the report"
printf 'Gate 2 report %s\nwithdraw() never calls user.require_auth(): anyone can redeem another holder shares.\n' "$(date -u +%FT%TZ)" > "$W/report.txt"
$B report encrypt --report "$W/report.txt" --key "$KEY" --out "$W/report.enc" | tee "$W/enc.txt"
REPORT_HASH=$(sed -n 's/^report hash: //p' "$W/enc.txt"); export REPORT_HASH

step "3. hunter snapshots the live vault and checks the exploit natively"
$B snapshot --keys fixtures/vault-keys.json --out "$W/snapshot.json"
$B prove --snapshot "$W/snapshot.json" --calls fixtures/exploit-missing-auth.json --rule fixtures/rule-solvency.json --report "$W/report.enc" --dry-run
[ -z "${STOP_BEFORE_PROVE:-}" ] || { echo; echo "stopped before proving (STOP_BEFORE_PROVE)"; exit 0; }

step "4. hunter proves the exploit (Groth16)"
if [ -n "${RECEIPT:-}" ]; then cp "$RECEIPT" "$W/receipt.json"
elif [ -n "${REMOTE:-}" ]; then scripts/remote-prove.sh "$REMOTE" "$W/snapshot.json" fixtures/exploit-missing-auth.json fixtures/rule-solvency.json "$W/receipt.json"
else docker/prove-exploit.sh "$W/snapshot.json" fixtures/exploit-missing-auth.json fixtures/rule-solvency.json "$W/receipt.json"; fi
IMAGE=$(python3 -c "import json;print(json.load(open('$W/receipt.json'))['image_id'])")
echo "proof made by program $IMAGE"

step "5. protocol posts a bounty that accepts that program"
stellar contract fetch --id $VAULT --network $NET --out-file "$W/vault.wasm" 2>/dev/null
WASM=$(shasum -a 256 "$W/vault.wasm" | cut -d' ' -f1)
ID=$(inv --source "$OWNER" -- create_bounty --owner "$OWNER" --reward_token $XLM --reward 200000000 \
  --target_contract "$(hex32 $VAULT)" --target_wasm_hash "$WASM" --rule_id 1 --rule_token "$(hex32 $TOKEN)" \
  --image_id "$IMAGE" --report_key "$KEY" | tail -1 | tr -d '"')
echo "bounty id $ID"

step "6. hunter claims"
$B submit --contract "$BOUNTY" --id "$ID" --source "$HUNTER" --report "$W/report.enc" --receipt "$W/receipt.json" | tee "$W/claim.txt"

step "7. check the chain"
inv --source "$HUNTER" -- get_bounty --id "$ID" > "$W/bounty.json"
grep -q '"status":"Paid"' "$W/bounty.json" || { echo "FAIL: bounty is not Paid: $(cat "$W/bounty.json")"; exit 1; }
echo "bounty status: Paid"
inv --source "$HUNTER" -- get_claim --id "$ID" | tee "$W/claim.json"
ONCHAIN=$(python3 -c "import json;print(json.load(open('$W/claim.json'))['report_hash'])")
[ "$ONCHAIN" = "$REPORT_HASH" ] || { echo "FAIL: on-chain report hash $ONCHAIN differs from $REPORT_HASH"; exit 1; }
echo "report hash on-chain matches the encrypted report"

step "8. protocol reads the report using the hash from the chain"
$B report decrypt --secret "$W/protocol.key" --report "$W/report.enc" --contract "$BOUNTY" --id "$ID" --source "$HUNTER" --out "$W/report.out"
diff "$W/report.txt" "$W/report.out" && echo "decrypted report is identical to the original"
printf '\nGATE 2 RUN PASSED  (bounty %s, %s)\n' "$ID" "$W"
