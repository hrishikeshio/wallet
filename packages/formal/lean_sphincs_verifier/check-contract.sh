#!/usr/bin/env bash
# Fails when the wallet contracts' LeanSphincsVerifier no longer compiles to the runtime bytecode
# the model was transcribed from (`CONTRACT`: the contract, then its runtime bytecode's keccak).
# A comment changes nothing (the build keeps no metadata hash); a change to the code fails here
# until the model, its proofs and `CONTRACT` follow it.
set -euo pipefail
cd "$(dirname "$0")"
source ../contracts.sh
contracts="$(wallet_contracts)"
contract="$(sed -n 1p CONTRACT)"
expected="$(sed -n 2p CONTRACT)"
actual="$(cast keccak "$(cd "$contracts" && forge inspect "$contract" deployedBytecode | tr -d '\n')")"
if [[ "$actual" != "$expected" ]]; then
  echo "$contract compiles to $actual, not the $expected the model was transcribed from" >&2
  exit 1
fi
echo "$contract: the model's bytecode ($expected)"
