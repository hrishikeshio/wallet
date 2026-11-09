#!/usr/bin/env bash

# Sourced by the wallet's chain-backed test runners. A run shares nothing with
# another run, another checkout or the dev stack: its chains and bundlers bind
# ports the system assigns, Foundry builds and broadcasts into the run's own
# temporary directory, and teardown stops exactly the processes the run
# started and removes that directory, however the run ends.

lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sdk_wallet_dir="$(cd "${lib_dir}/../.." && pwd)"
repo_root="$(cd "${sdk_wallet_dir}/../.." && pwd)"
contracts_dir="${repo_root}/packages/contracts"
contracts_wallet_dir="${contracts_dir}/wallet"
alto_bin="${repo_root}/node_modules/.bin/alto"

run_dir=""
run_watcher_pid=""
kernel_release_manifest_json=""

load_env_files() {
  local env_file
  for env_file in "${repo_root}/.env" "${sdk_wallet_dir}/.env"; do
    if [[ -f "${env_file}" ]]; then
      set -a
      # shellcheck disable=SC1090
      source "${env_file}"
      set +a
    fi
  done
}

# Fails with one line naming what to install.
require_tools() {
  local tool
  for tool in "$@"; do
    if command -v "${tool}" >/dev/null 2>&1; then continue; fi
    case "${tool}" in
      anvil | cast | forge)
        echo "${tool} is required: install Foundry with foundryup (https://getfoundry.sh)." >&2
        ;;
      bun)
        echo "bun is required: install Bun (https://bun.sh)." >&2
        ;;
      node)
        echo "node is required by the Alto bundler: install the Node.js version in .nvmrc." >&2
        ;;
      *)
        echo "${tool} is required: install it with your system's package manager." >&2
        ;;
    esac
    exit 1
  done
}

require_bundler() {
  require_tools node
  if [[ ! -x "${alto_bin}" ]]; then
    echo "The Alto bundler is required: run bun install at the repository root." >&2
    exit 1
  fi
}

# SeedKernel copies EntryPoint, Multicall3 and the P-256 verifiers from Base.
require_seed_source() {
  if [[ -n "${SLICEGLOBAL_INTERNAL_ALCHEMY_ID:-}" || -n "${SEED_KERNEL_SOURCE_RPC:-}" ]]; then
    return 0
  fi
  echo "SLICEGLOBAL_INTERNAL_ALCHEMY_ID is required in the repository's .env (or SEED_KERNEL_SOURCE_RPC, a Base RPC URL): seeding copies EntryPoint from Base." >&2
  exit 1
}

# A PID alone can be reused once its process exits; with the start time it
# names one process.
process_start() {
  LC_ALL=C TZ=UTC ps -o lstart= -p "$1" 2>/dev/null |
    sed 's/^ *//;s/ *$//' || true
}

# is_recorded_process <pid> <start time>
is_recorded_process() {
  [[ -n "$2" && "$(process_start "$1")" == "$2" ]]
}

# may_be_running <pid> <start time>: `ps` printing nothing for a PID that still
# answers is `ps` failing, not the process gone.
may_be_running() {
  local started
  [[ -n "$2" ]] || return 1
  started="$(process_start "$1")"
  [[ "${started}" == "$2" ]] ||
    { [[ -z "${started}" ]] && kill -0 "$1" 2>/dev/null; }
}

# Records a process this run started, for teardown.
record_process() {
  local pid="$1" label="$2" started
  started="$(process_start "${pid}")"
  if [[ -n "${started}" ]]; then
    printf '%s\t%s\t%s\n' "${pid}" "${started}" "${label}" \
      >>"${run_dir}/processes"
  fi
}

# Records what a recorded process started in turn: forge runs solc.
record_descendants() {
  local child
  for child in $(pgrep -P "$1" 2>/dev/null || true); do
    record_process "${child}" "$2"
    record_descendants "${child}" "$2"
  done
}

# Stops the processes the run recorded, and no other: each is signalled only
# while it is still the process that was started, same PID and start time.
# TERM first; KILL for what is left after ten seconds.
stop_recorded_processes() {
  local recorded signal pid started label alive
  [[ -f "${run_dir}/processes" ]] || return 0
  recorded="$(cat "${run_dir}/processes")"
  while IFS=$'\t' read -r pid started label; do
    if is_recorded_process "${pid}" "${started}"; then
      record_descendants "${pid}" "${label}"
    fi
  done <<<"${recorded}"
  for signal in TERM KILL; do
    while IFS=$'\t' read -r pid started label; do
      is_recorded_process "${pid}" "${started}" || continue
      # A disowned job is stopped without a "Terminated" notice.
      disown "${pid}" 2>/dev/null || true
      kill "-${signal}" "${pid}" 2>/dev/null || true
    done <"${run_dir}/processes"
    for _ in {1..100}; do
      alive=false
      while IFS=$'\t' read -r pid started label; do
        if may_be_running "${pid}" "${started}"; then
          alive=true
          break
        fi
      done <"${run_dir}/processes"
      [[ "${alive}" == true ]] || return 0
      sleep 0.1
    done
  done
}

finish_run() {
  local code=$? pid
  trap - EXIT
  # Teardown runs to its end: a second signal must not leave a chain behind.
  trap '' HUP INT TERM
  if [[ -n "${run_dir}" ]]; then
    if [[ -n "${run_watcher_pid}" ]]; then
      kill -TERM "${run_watcher_pid}" 2>/dev/null || true
      wait "${run_watcher_pid}" 2>/dev/null || true
    fi
    # A job started just before a signal may not be recorded yet. A job bash
    # still counts as running is this shell's own child.
    for pid in $(jobs -pr); do
      record_process "${pid}" "job"
    done
    stop_recorded_processes
    rm -rf "${run_dir}"
  fi
  exit "${code}"
}

# A runner killed outright (SIGKILL) runs no trap. This watcher has its own
# process group, so it outlives a signal sent to the runner's, and does the
# same teardown once the runner is gone.
watch_runner() {
  local runner_pid="$$" runner_started
  runner_started="$(process_start "$$")"
  set -m
  (
    sleeper=""
    trap '' HUP INT
    # The runner finished its own teardown.
    trap 'kill "${sleeper}" 2>/dev/null; exit 0' TERM
    while may_be_running "${runner_pid}" "${runner_started}"; do
      sleep 1 &
      sleeper="$!"
      wait "${sleeper}" || true
    done
    trap '' TERM
    stop_recorded_processes
    rm -rf "${run_dir}"
  ) >/dev/null 2>&1 </dev/null &
  run_watcher_pid="$!"
  set +m
}

# Creates the run's directory and installs its teardown. From here on Foundry
# reads the contracts' sources and writes only inside the run's directory, so a
# concurrent `forge test` or another run keeps its own out, cache and
# broadcast directories to itself.
start_run() {
  if [[ ! -d "${contracts_wallet_dir}/dependencies" ]]; then
    echo "Solidity dependencies are required: run forge soldeer install in packages/contracts/wallet." >&2
    exit 1
  fi
  if [[ -z "$(process_start "$$")" ]]; then
    echo "ps -o lstart= is required to track the processes a run starts: install procps." >&2
    exit 1
  fi
  trap finish_run EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  # The resolved path: Foundry rebuilds when its cache names another spelling
  # of the same directory.
  run_dir="$(cd "$(mktemp -d "${TMPDIR:-/tmp}/slice-wallet-e2e.XXXXXX")" && pwd -P)"
  : >"${run_dir}/processes"
  watch_runner
  export FOUNDRY_OUT="${run_dir}/forge/out"
  export FOUNDRY_CACHE_PATH="${run_dir}/forge/cache"
  export FOUNDRY_BROADCAST="${run_dir}/forge/broadcast"
  mkdir -p "${FOUNDRY_OUT}" "${FOUNDRY_CACHE_PATH}" "${FOUNDRY_BROADCAST}"
  # Anvil runs under the run's own name: the dev stack restarts with
  # `killall anvil`, which must not take a test chain down.
  ln -s "$(command -v anvil)" "${run_dir}/slice-e2e-anvil"
  kernel_release_manifest_json="$(bash \
    "${contracts_dir}/scripts/kernel-release-manifest.sh")"
}

# The Alchemy key is part of the fork's RPC URL, which Anvil logs.
print_log_tail() {
  local log="$1"
  [[ -f "${log}" ]] || return 0
  if [[ -n "${SLICEGLOBAL_INTERNAL_ALCHEMY_ID:-}" ]]; then
    tail -n 100 "${log}" |
      sed "s/${SLICEGLOBAL_INTERNAL_ALCHEMY_ID}/<redacted>/g" >&2 || true
  else
    tail -n 100 "${log}" >&2 || true
  fi
}

# Waits until a process logs the port the system gave it and leaves
# http://127.0.0.1:<port> in the variable named by $1. No port is chosen
# beforehand, so none can be taken between choosing and binding it.
await_listener() {
  local url_variable="$1" label="$2" pid="$3" log="$4" pattern="$5" port=""
  for _ in {1..600}; do
    port="$(sed -n "${pattern}" "${log}" 2>/dev/null || true)"
    port="${port%%$'\n'*}"
    [[ -z "${port}" ]] || break
    kill -0 "${pid}" 2>/dev/null || break
    sleep 0.1
  done
  if [[ -z "${port}" ]]; then
    echo "${label} did not start." >&2
    print_log_tail "${log}"
    exit 1
  fi
  printf -v "${url_variable}" 'http://127.0.0.1:%s' "${port}"
}

# start_chain <url variable> <label> <anvil arguments...>
start_chain() {
  local url_variable="$1" label="$2" pid
  local log="${run_dir}/${label}.log"
  shift 2
  "${run_dir}/slice-e2e-anvil" --host 127.0.0.1 --port 0 \
    --cache-path "${run_dir}/${label}" "$@" >"${log}" 2>&1 </dev/null &
  pid="$!"
  record_process "${pid}" "${label}"
  await_listener "${url_variable}" "${label}" "${pid}" "${log}" \
    's/^Listening on 127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p'
}

# await_bundler <url variable> <label> <pid> <log>, for Alto started with
# `--port 0`.
await_bundler() {
  record_process "$3" "$2"
  await_listener "$1" "$2" "$3" "$4" \
    's/.*Server listening at http:\/\/[^:]*:\([0-9][0-9]*\).*/\1/p'
}

# Waits for the job just started. Steps run as jobs: bash defers traps while a
# foreground child runs, but handles them at once inside `wait`.
wait_for_step() {
  local pid="$!"
  record_process "${pid}" "$1"
  wait "${pid}"
}

run_step() {
  "$@" &
  wait_for_step "$1"
}

# seed_chain <rpc url> [NAME=value...] deploys SeedKernel's contracts to a
# chain, with the given variables in the script's environment.
seed_chain() {
  local rpc_url="$1"
  shift
  (
    cd "${contracts_wallet_dir}"
    for assignment in "$@"; do
      export "${assignment}"
    done
    export KERNEL_V4_RELEASE_MANIFEST_JSON="${kernel_release_manifest_json}"
    export SEED_KERNEL_LOCAL_RPC="${rpc_url}"
    exec forge script \
      ./script/SeedKernel.s.sol:SeedKernelScript \
      --rpc-url "${rpc_url}" --broadcast --unlocked \
      --sender 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 \
      --no-storage-caching --slow -vv
  ) &
  wait_for_step "forge script"
}
