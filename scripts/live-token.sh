#!/usr/bin/env bash
# Three live proofs on the v2 contracts, one per rule, against the demo token (contracts/token):
#   2 supply conservation (claim_reward mints without recording supply)
#   3 fixed admin         (set_admin has no auth check)
#   4 no transfer w/o auth (transfer never checks the sender signed)
# Each round: fresh report key and salt, fresh snapshot, Groth16 proof in the container,
# a bounty posted for that rule, the claim, then checks on the chain and the report.
# Env: ROUNDS="steal mint takeover" (default all), STOP_BEFORE_PROVE=1, WEB_CLAIM=takeover
#      (claim that round through the web code with a keypair signer instead of the CLI).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:$PATH" RISC0_SKIP_BUILD_KERNELS=1
HUNTER=${HUNTER:-bp-hunter}; OWNER=${OWNER:-breachproof-deployer}; NET=testnet
B=target/release/breachproof; [ -x "$B" ] || cargo build --release -p breachproof-cli
sec() { awk -v s="[$1]" '$0==s{f=1;next} /^\[/{f=0} f&&$1==k{print $3;exit}' k="$2" deployments/testnet.toml | tr -d '"'; }
BOUNTY=$(sec bounty-v2-final contract); IMAGE=$(sec bounty-v2-final image_id); TOKEN=$(sec demo-token token)
XLM=CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC
inv() { stellar contract invoke --id "$BOUNTY" --network $NET "$@" 2> >(grep -v dotenv >&2); }
hex32() { python3 -c "import base64,sys;s=sys.argv[1];print(base64.b32decode(s+'='*((8-len(s)%8)%8))[1:33].hex())" "$1"; }
RUN=out/live-token/$(date +%Y%m%d-%H%M%S); mkdir -p "$RUN"
echo "bounty $BOUNTY  image $IMAGE  token $TOKEN  workdir $RUN"
[ "$(inv --source "$HUNTER" -- image_id | tr -d '"')" = "$IMAGE" ] || { echo "FAIL: the deployed bounty does not hold this image id"; exit 1; }
stellar contract fetch --id $TOKEN --network $NET --out-file "$RUN/token.wasm" 2>/dev/null
WASM=$(shasum -a 256 "$RUN/token.wasm" | cut -d' ' -f1)

round() { # name rule_id calls rule-file reason-text
  local name=$1 rule=$2 calls=$3 rulef=$4 W="$RUN/$1"; mkdir -p "$W"
  printf '\n######## %s (rule %s)\n' "$name" "$rule"
  $B report keygen --secret-out "$W/protocol.key" > "$W/keygen.txt"
  local KEY; KEY=$(sed -n 's/.*: //p' "$W/keygen.txt" | tail -1)
  printf 'Live v2 report: %s\n%s\n' "$name" "$5" > "$W/report.txt"
  $B report encrypt --report "$W/report.txt" --key "$KEY" --out "$W/report.enc" > "$W/enc.txt"
  REPORT_HASH=$(sed -n 's/^report hash: //p' "$W/enc.txt"); export REPORT_HASH
  SALT=$(openssl rand -hex 32); export SALT; printf %s "$SALT" > "$W/salt.txt"
  $B snapshot --keys demo/token-keys.json --out "$W/snapshot.json"
  $B prove --snapshot "$W/snapshot.json" --calls "$calls" --rule "$rulef" --report "$W/report.enc" --salt "$W/salt.txt" --dry-run
  [ -z "${STOP_BEFORE_PROVE:-}" ] || return 0
  local t0=$SECONDS
  docker/prove-exploit.sh "$W/snapshot.json" "$calls" "$rulef" "$W/receipt.json"
  echo "proved in $((SECONDS-t0)) s"
  [ "$(python3 -c "import json;print(json.load(open('$W/receipt.json'))['image_id'])")" = "$IMAGE" ] || { echo "FAIL: wrong program"; exit 1; }
  local ID
  ID=$(inv --source "$OWNER" -- create_bounty --owner "$OWNER" --reward_token $XLM --reward 50000000 \
    --target_contract "$(hex32 $TOKEN)" --target_wasm_hash "$WASM" --rule_id "$rule" --rule_token "$(hex32 $TOKEN)" \
    --image_id "$IMAGE" --report_key "$KEY" --pause_on_claim false --patch_window 17280 --anchor_tolerance_bps 1000 | tail -1 | tr -d '"')
  echo "bounty id $ID" | tee "$W/bounty-id.txt"
  if [ "${WEB_CLAIM:-}" = "$name" ]; then
    echo "claiming through the web code (keypair signer)"
    ( cd web && HUNTER_SECRET=$(stellar keys show "$HUNTER" 2>/dev/null) BOUNTY=$BOUNTY \
        node --experimental-strip-types scripts/claim-from-receipt.ts "$ID" claim "../$W/receipt.json" ) | tee "$W/claim.txt"
  else
    $B submit --contract "$BOUNTY" --id "$ID" --source "$HUNTER" --report "$W/report.enc" --receipt "$W/receipt.json" | tee "$W/claim.txt"
  fi
  inv --source "$HUNTER" -- get_bounty --id "$ID" > "$W/bounty.json"
  grep -q '"status":"Paid"' "$W/bounty.json" || { echo "FAIL: not Paid: $(cat "$W/bounty.json")"; exit 1; }
  inv --source "$HUNTER" -- get_claim --id "$ID" | tee "$W/claim.json"
  [ "$(python3 -c "import json;print(json.load(open('$W/claim.json'))['report_hash'])")" = "$REPORT_HASH" ] || { echo "FAIL: report hash"; exit 1; }
  $B report decrypt --secret "$W/protocol.key" --report "$W/report.enc" --contract "$BOUNTY" --id "$ID" --source "$HUNTER" --out "$W/report.out"
  diff "$W/report.txt" "$W/report.out" && echo "ROUND $name PASSED (bounty $ID)"
}

for r in ${ROUNDS:-steal mint takeover}; do
  case $r in
    steal)    round steal 4 fixtures/token-steal.json fixtures/token-rule-no-transfer-without-auth.json "transfer() never checks that the sender signed: anyone can move another holder's tokens." ;;
    mint)     round mint 2 fixtures/token-mint.json fixtures/token-rule-supply-conservation.json "claim_reward() is open to anyone and does not record the new supply." ;;
    takeover) round takeover 3 fixtures/token-takeover.json fixtures/token-rule-fixed-admin.json "set_admin() has no admin check: anyone can become the admin." ;;
  esac
done
printf '\nALL ROUNDS PASSED (%s)\n' "$RUN"
