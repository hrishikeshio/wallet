#!/usr/bin/env bash
# Live-state account alignment and recovery on two Anvil chains seeded with
# Slice's Kernel v4 contracts: bounded signed-candidate replay, deployment
# where an account is missing, and recovery by a key and by two wallets.
#
# Two chains with different ids, because the subject is one signature that
# more than one chain accepts and one chain catching up with another. The run
# starts both on ports the system assigns, keeps everything it writes in its
# own temporary directory and stops both when it ends (lib/local-chain-run.sh).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${script_dir}/lib/local-chain-run.sh"

load_env_files
require_tools anvil bun forge jq
require_seed_source
start_run

# Both chains are rollups (Optimism's and Base's ids): one operation serves
# both. Neither starts with the account.
start_chain rpc_url_a chain-a --chain-id 10
start_chain rpc_url_b chain-b --chain-id 8453

seed_chain "${rpc_url_a}"
seed_chain "${rpc_url_b}"

cd "${sdk_wallet_dir}"
run_step bun --conditions=development scripts/rotation-two-chain-e2e.ts \
  "${rpc_url_a}" "${rpc_url_b}"
run_step bun --conditions=development scripts/recovery-two-chain-e2e.ts \
  "${rpc_url_a}" "${rpc_url_b}"
