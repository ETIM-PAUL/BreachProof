#!/usr/bin/env bash
# Hash a snapshot file on a different OS/architecture (linux/amd64 container)
# to check the result matches the local one. Usage: docker/hash-snapshot.sh out/snap1.json
set -euo pipefail
cd "$(dirname "$0")/.."
FILE="${1:?snapshot file}"
C=$(docker create --platform linux/amd64 -v breachproof-cargo:/opt/cargo/registry -v breachproof-target:/target \
  -e CARGO_TARGET_DIR=/target breachproof-prover \
  bash -c 'cargo run -q -p snapshot --release --bin snapshot -- hash snap.json')
trap 'docker rm -f "$C" >/dev/null' EXIT
COPYFILE_DISABLE=1 tar c --no-xattrs --exclude=./target --exclude=./.git --exclude=./out --exclude=./zkvm/vendor . | docker cp - "$C":/work
docker cp "$FILE" "$C":/work/snap.json
docker start -a "$C" 2>&1 | tail -1
