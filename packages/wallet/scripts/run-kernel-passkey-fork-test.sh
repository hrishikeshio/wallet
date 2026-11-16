#!/usr/bin/env bash
# The Kernel passkey suite against Base's state: an Anvil fork of Base seeded
# with Slice's Kernel v4 contracts, and an Alto bundler.
#
# The run starts the fork and the bundler on ports the system assigns, builds
# and keeps everything it writes in its own temporary directory and stops both
# when it ends (lib/local-chain-run.sh).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${script_dir}/lib/local-chain-run.sh"

load_env_files
require_tools anvil bun cast forge jq openssl
require_bundler
if [[ -z "${SLICEGLOBAL_INTERNAL_ALCHEMY_ID:-}" ]]; then
  echo "SLICEGLOBAL_INTERNAL_ALCHEMY_ID is required: the suite forks Base through Alchemy. Set it in the repository's .env." >&2
  exit 1
fi
base_rpc_url="https://base-mainnet.g.alchemy.com/v2/${SLICEGLOBAL_INTERNAL_ALCHEMY_ID}"

fork_submitter_private_key="0x01$(openssl rand -hex 31)"
fork_submitter_address="$(cast wallet address --private-key "${fork_submitter_private_key}")"
fork_executor_private_key="0x02$(openssl rand -hex 31)"
fork_utility_private_key="0x03$(openssl rand -hex 31)"
start_run

# The suite installs the policy probe from this run's build of it.
(
  cd "${contracts_wallet_dir}"
  exec forge build \
    src/signers/CosignedCheckoutSigner.sol \
    src/policies/TimelockPolicy.sol \
    src/policies/SlicerRegistryPolicy.sol \
    test/KernelPolicyProbe.sol
) &
wait_for_step "forge build"

# Base's state as Anvil's chain, like the staging fork: seeding deploys the
# local Slice Staker the development manifest names (Base's own has another
# owner).
start_chain fork_url fork \
  --fork-url "${base_rpc_url}" --chain-id 31337 --no-storage-caching

# The randomized submitter is not one of Anvil's pre-funded accounts.
cast rpc \
  --rpc-url "${fork_url}" \
  anvil_setBalance \
  "${fork_submitter_address}" \
  0x56bc75e2d63100000 >/dev/null

# This node already contains Base state; avoid creating a nested Foundry fork
# whose selected-fork and broadcast contexts can diverge under concurrency.
seed_chain "${fork_url}" SEED_KERNEL_FROM_ACTIVE_FORK=true

# Use fresh accounts because public Anvil accounts can have EIP-7702 code in
# forked state. EntryPoint v0.9 rejects a code-bearing bundler executor.
SLICE_LOCAL_BUNDLER_RPC_URL="${fork_url}" \
  SLICE_LOCAL_BUNDLER_PORT=0 \
  SLICE_LOCAL_BUNDLER_EXECUTOR_PRIVATE_KEY="${fork_executor_private_key}" \
  SLICE_LOCAL_BUNDLER_UTILITY_PRIVATE_KEY="${fork_utility_private_key}" \
  bash "${contracts_dir}/scripts/start-local-bundler.sh" \
  >"${run_dir}/bundler.log" 2>&1 </dev/null &
await_bundler bundler_url bundler "$!" "${run_dir}/bundler.log"

cd "${sdk_wallet_dir}"
export KERNEL_PASSKEY_FORK_RPC_URL="${fork_url}"
export KERNEL_PASSKEY_FORK_BUNDLER_URL="${bundler_url}"
export KERNEL_PASSKEY_FORK_SUBMITTER_PRIVATE_KEY="${fork_submitter_private_key}"
export KERNEL_PASSKEY_FORK_POLICY_PROBE_ARTIFACT="${FOUNDRY_OUT}/KernelPolicyProbe.sol/KernelPolicyProbe.json"
run_step bun --conditions=development test \
  test/fork/kernelPasskey.fork.test.ts \
  "$@"
