#!/usr/bin/env bash
# Check the contract name and compiled runtime hash recorded for each verifier.
set -euo pipefail
cd "$(dirname "$0")"
source ../contracts.sh
contracts="$(wallet_contracts)"
for pin in CONTRACT CONTRACT.v2; do
  contract="$(sed -n 1p "$pin")"
  expected="$(sed -n 2p "$pin")"
  actual="$(cast keccak "$(cd "$contracts" && forge inspect "$contract" deployedBytecode | tr -d '\n')")"
  if [[ "$actual" != "$expected" ]]; then
    echo "$contract compiles to $actual, expected $expected from $pin" >&2
    exit 1
  fi
  echo "$contract: matched $pin ($expected)"
done
