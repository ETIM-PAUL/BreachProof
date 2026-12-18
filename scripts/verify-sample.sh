#!/usr/bin/env bash
# Verify the official 3.2.0 sample receipt on the deployed testnet verifier.
# Usage: scripts/verify-sample.sh <stellar-identity>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONTRACT=$(python3 -c "import tomllib;print(tomllib.load(open('$ROOT/deployments/testnet.toml','rb'))['groth16-verifier']['contract'])")
R="$ROOT/verifier/sample-receipt.json"
j() { python3 -c "import json;print(json.load(open('$R'))['$1'])"; }
stellar contract invoke --id "$CONTRACT" --source "${1:?stellar identity}" --network testnet --cost -- \
  verify --seal "$(j seal)" --image_id "$(j image_id)" --journal "$(j journal_sha256)"
