#!/usr/bin/env bash
# Image ID of the exploit guest as built in the prover container.
set -euo pipefail
cd "$(dirname "$0")/.."
C=$(docker create --platform linux/amd64 -v breachproof-cargo:/opt/cargo/registry -v breachproof-target:/target \
  -e CARGO_TARGET_DIR=/target breachproof-prover bash -c 'cargo run -q -p host --release --bin image-id')
trap 'docker rm -f "$C" >/dev/null' EXIT
COPYFILE_DISABLE=1 tar c --no-xattrs --exclude=./target --exclude=./.git --exclude=./out . | docker cp - "$C":/work
docker start -a "$C" 2>&1 | tail -1
