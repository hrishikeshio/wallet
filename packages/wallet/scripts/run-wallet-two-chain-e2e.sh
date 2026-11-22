#!/usr/bin/env bash
# The wallet end to end on two Anvil chains seeded with Slice's Kernel v4
# contracts, each with its own Alto bundler: one account at the same address
# on both, an app grant's UserOperation on each, a second passkey added as an
# owner on both and the first removed, each with one approval for both
# chains, the Slice relayer's transactions for the account changes, and a
# chain's catch-up a paymaster pays for through the change behind it.
#
# Two chains with different ids, because the account's address must not depend
# on the chain. The run starts both chains and both bundlers on ports the system
# assigns, keeps everything it writes in its own temporary directory and stops
# all four when it ends (lib/local-chain-run.sh).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${script_dir}/lib/local-chain-run.sh"

load_env_files
require_tools anvil bun cast forge jq
require_bundler
require_seed_source
start_run

# Chain A is local development, with its local Slice Staker. Chain B is chain
# 10 as its manifest records it, with the Staker Slice's Safe owns and staked.
start_chain rpc_url_a chain-a --chain-id 31337
start_chain rpc_url_b chain-b --chain-id 10

seed_chain "${rpc_url_a}"
seed_chain "${rpc_url_b}"

# seed_recorded_staker <rpc url> <chain id> deploys and stakes the chain's
# recorded Slice Staker, acting as its owner, the Safe, which Anvil lets the
# script impersonate.
seed_recorded_staker() {
  local rpc_url="$1" chain_id="$2" deployments owner stake delay
  deployments="${contracts_wallet_dir}/deployments/addresses.json"
  owner="$(jq -er '.contracts.sliceStaker.owner' "${deployments}")"
  stake="$(jq -er --arg chain "${chain_id}" \
    '.chains[$chain].sliceStaker.stakeWei' "${deployments}")"
  delay="$(jq -er --arg chain "${chain_id}" \
    '.chains[$chain].sliceStaker.unstakeDelaySec' "${deployments}")"
  cast rpc --rpc-url "${rpc_url}" anvil_setBalance "${owner}" \
    0xde0b6b3a7640000 >/dev/null
  cast rpc --rpc-url "${rpc_url}" anvil_impersonateAccount "${owner}" >/dev/null
  (
    cd "${contracts_wallet_dir}"
    export SLICE_STAKER_OWNER="${owner}" SLICE_STAKER_STAKE_WEI="${stake}" \
      SLICE_STAKER_UNSTAKE_DELAY_SEC="${delay}"
    exec forge script ./script/DeploySliceStaker.s.sol:DeploySliceStakerScript \
      --rpc-url "${rpc_url}" --broadcast --unlocked --sender "${owner}" \
      --no-storage-caching --slow -vv
  ) &
  wait_for_step "forge script"
}

seed_recorded_staker "${rpc_url_b}" 10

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
for script in two-chain-e2e.ts passkey-two-chain-e2e.ts \
  relay-two-chain-e2e.ts relay-catch-up-two-chain-e2e.ts; do
  if ! run_step bun --conditions=development "scripts/${script}" \
    "${rpc_url_a}" "${rpc_url_b}" "${bundler_url_a}" "${bundler_url_b}"; then
    echo "Two-chain wallet test failed (${script}). Bundler logs:" >&2
    tail -n 100 "${run_dir}/bundler-a.log" "${run_dir}/bundler-b.log" >&2
    exit 1
  fi
done
