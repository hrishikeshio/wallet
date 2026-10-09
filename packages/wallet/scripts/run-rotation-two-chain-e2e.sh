#!/usr/bin/env bash
# The rotation log and recovery end to end on two Anvil chains seeded with
# Slice's Kernel v4 contracts: one replayable signature for both, a
# deployment where the account is missing, a replay from chain data alone,
# and recovery by a key and by two wallets.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sdk_wallet_dir="$(cd "${script_dir}/.." && pwd)"
repo_root="$(cd "${sdk_wallet_dir}/../.." && pwd)"
contracts_dir="${repo_root}/packages/contracts"
contracts_wallet_dir="${repo_root}/packages/contracts/wallet"

if [[ -f "${repo_root}/.env" ]]; then
  set -a
  source "${repo_root}/.env"
  set +a
fi

rpc_port_a="${ROTATION_E2E_RPC_PORT_A:-8565}"
rpc_port_b="${ROTATION_E2E_RPC_PORT_B:-8566}"
rpc_url_a="http://127.0.0.1:${rpc_port_a}"
rpc_url_b="http://127.0.0.1:${rpc_port_b}"
kernel_release_manifest_json="$(bash \
  "${contracts_dir}/scripts/kernel-release-manifest.sh")"

for port in "${rpc_port_a}" "${rpc_port_b}"; do
  if lsof -nP -iTCP:"${port}" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "Required rotation test port ${port} is already in use." >&2
    exit 1
  fi
done

# Both chains are rollups (Optimism's and Base's ids): one operation serves
# both. Neither starts with the account.
anvil --chain-id 10 --port "${rpc_port_a}" --silent &
anvil_pid_a="$!"
anvil --chain-id 8453 --port "${rpc_port_b}" --silent &
anvil_pid_b="$!"

cleanup() {
  kill "${anvil_pid_a}" >/dev/null 2>&1 || true
  kill "${anvil_pid_b}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for_rpc() {
  local url="$1"
  for _ in {1..200}; do
    if curl -sS -X POST -H "content-type: application/json" \
      --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
      "${url}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "Anvil did not become ready at ${url}." >&2
  return 1
}

wait_for_rpc "${rpc_url_a}"
wait_for_rpc "${rpc_url_b}"

seed_chain() {
  local rpc_url="$1"
  (
    cd "${contracts_wallet_dir}"
    KERNEL_V4_RELEASE_MANIFEST_JSON="${kernel_release_manifest_json}" forge script \
      ./script/SeedKernel.s.sol:SeedKernelScript \
      --rpc-url "${rpc_url}" --broadcast --unlocked \
      --sender 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 \
      --no-cache --no-storage-caching --slow -vv
  )
}

seed_chain "${rpc_url_a}"
seed_chain "${rpc_url_b}"

cd "${sdk_wallet_dir}"
bun --conditions=development scripts/rotation-two-chain-e2e.ts \
  "${rpc_url_a}" "${rpc_url_b}"
bun --conditions=development scripts/recovery-two-chain-e2e.ts \
  "${rpc_url_a}" "${rpc_url_b}"
