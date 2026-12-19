#!/usr/bin/env bash
# Generate a Groth16 receipt for the hello guest inside a linux/amd64 container.
# Output: out/receipt.json. Source is copied in (no bind mount), so it works
# even where Docker is not allowed to read the project folder.
set -euo pipefail
cd "$(dirname "$0")/.."
SELECTOR=$(grep '^selector' deployments/testnet.toml | cut -d'"' -f2)
docker build -q --platform linux/amd64 -t breachproof-prover -f docker/prover.Dockerfile docker >/dev/null
SHARED=/tmp/breachproof-r0   # same path on host and in container: sibling containers mount it
mkdir -p "$SHARED"
docker pull -q --platform linux/amd64 risczero/risc0-groth16-prover:v2026-12-01.1 >/dev/null
C=$(docker create --platform linux/amd64 \
  -v /var/run/docker.sock:/var/run/docker.sock -v "$SHARED":"$SHARED" -e RISC0_WORK_DIR="$SHARED" \
  -v breachproof-cargo:/opt/cargo/registry -v breachproof-target:/target \
  -e CARGO_TARGET_DIR=/target -e VERIFIER_SELECTOR="$SELECTOR" \
  breachproof-prover bash -c 'cargo run -p host --release --features prove --bin prove -- out/receipt.json')
trap 'docker rm -f "$C" >/dev/null' EXIT
COPYFILE_DISABLE=1 tar c --no-xattrs --exclude=./target --exclude=./.git --exclude=./out . | docker cp - "$C":/work
docker start -a "$C"
mkdir -p out && docker cp "$C":/work/out/receipt.json out/receipt.json
