#!/usr/bin/env bash
# Make the Groth16 proof on a rented x86-64 Linux server (Ubuntu/Debian, 8+ cores, 32 GB RAM),
# where it runs natively instead of under emulation.
# Usage: scripts/remote-prove.sh user@host <snapshot.json> <calls.json> <rule.json> [out.json]
# Needs: ssh access with a key. Docker is installed on the server if missing.
# Env:   REPORT_HASH (hex, committed in the proof), SEGMENT_PO2 (default 20 here).
set -euo pipefail
cd "$(dirname "$0")/.."
HOST=${1:?user@host}; SNAP=${2:?snapshot.json}; CALLS=${3:?calls.json}; RULE=${4:?rule.json}; OUT=${5:-out/exploit-receipt.json}
SSH="ssh -o StrictHostKeyChecking=accept-new $HOST"
RDIR=breachproof

echo "== server check"
$SSH 'uname -m; nproc; free -g | awk "/Mem/{print \$2\" GB RAM\"}"'
[ "$($SSH uname -m)" = x86_64 ] || { echo "the server must be x86_64" >&2; exit 1; }

echo "== docker"
$SSH 'command -v docker >/dev/null || (curl -fsSL https://get.docker.com | sudo sh); sudo docker version --format "{{.Server.Version}}"'

echo "== upload source and inputs"
$SSH "rm -rf $RDIR && mkdir -p $RDIR/in"
COPYFILE_DISABLE=1 tar c --no-xattrs --exclude=./target --exclude=./.git --exclude=./out --exclude=./web/node_modules . | $SSH "tar x -C $RDIR"
scp -q "$SNAP" "$HOST:$RDIR/in/snapshot.json"; scp -q "$CALLS" "$HOST:$RDIR/in/calls.json"; scp -q "$RULE" "$HOST:$RDIR/in/rule.json"

echo "== prove (native; the first run also builds the prover image)"
$SSH "cd $RDIR && sudo -E env SALT='${SALT:-}' REPORT_HASH='${REPORT_HASH:-}' SEGMENT_PO2='${SEGMENT_PO2:-20}' docker/prove-exploit.sh in/snapshot.json in/calls.json in/rule.json out/receipt.json"

echo "== download receipt"
mkdir -p "$(dirname "$OUT")"
scp -q "$HOST:$RDIR/out/receipt.json" "$OUT"
python3 -c "import json;d=json.load(open('$OUT'));print('image_id',d['image_id']);print('prove_seconds',round(d['prove_seconds']));print('seal_bytes',d['seal_bytes'])"
