#!/usr/bin/env bash
# The wallet end to end on two Anvil chains seeded with Slice's Kernel v4
# contracts, each with its own Alto bundler: one account at the same address
# on both, an app grant's UserOperation on each, device passkeys that install
# themselves on each from one approval of the main passkey, and the Slice
# relayer's transactions for an account that holds no ETH on either.
#
# Two chains with different ids, because the account's address must not depend
# on the chain and a chain without Slice's Staker behaves differently from one
# with it. The run starts both chains and both bundlers on ports the system
# assigns, keeps everything it writes in its own temporary directory and stops
# all four when it ends (lib/local-chain-run.sh).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${script_dir}/lib/local-chain-run.sh"

load_env_files
require_tools anvil bun forge jq
require_bundler
require_seed_source
start_run

# Chain A is local development, with Slice's Staker. Chain B stands for a chain
# whose manifest has no Slice Staker (chain 10, until Slice's multisig owns one):
# accounts there verify signatures and recover, but no UserOperation deploys
# them.
start_chain rpc_url_a chain-a --chain-id 31337
start_chain rpc_url_b chain-b --chain-id 10

seed_chain "${rpc_url_a}"
seed_chain "${rpc_url_b}"

start_bundler() {
  local url_variable="$1" label="$2" rpc_url="$3"
  local log="${run_dir}/${label}.log"
  "${alto_bin}" \
    --entrypoints 0x433709009B8330FDa32311DF1C2AFA402eD8D009 \
    --rpc-url "${rpc_url}" \
    --executor-private-keys 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d \
    --utility-private-key 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a \
    --safe-mode false --port 0 >"${log}" 2>&1 </dev/null &
  await_bundler "${url_variable}" "${label}" "$!" "${log}"
}

start_bundler bundler_url_a bundler-a "${rpc_url_a}"
start_bundler bundler_url_b bundler-b "${rpc_url_b}"

cd "${sdk_wallet_dir}"
# Each script creates an account of its own on the same two chains. The
# relay's script sends its own transactions: it reads the two RPC URLs alone.
for script in two-chain-e2e.ts device-approval-two-chain-e2e.ts \
  relay-two-chain-e2e.ts; do
  if ! run_step bun --conditions=development "scripts/${script}" \
    "${rpc_url_a}" "${rpc_url_b}" "${bundler_url_a}" "${bundler_url_b}"; then
    echo "Two-chain wallet test failed (${script}). Bundler logs:" >&2
    tail -n 100 "${run_dir}/bundler-a.log" "${run_dir}/bundler-b.log" >&2
    exit 1
  fi
done
