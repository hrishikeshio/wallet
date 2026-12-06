# Sourced: `wallet_contracts` prints the wallet contracts' folder, beside this area wherever it is
# built: packages/contracts in slice-so/wallet (this folder is its packages/formal/),
# packages/contracts/wallet in the monorepo (this folder is packages/formal/wallet/).
wallet_contracts() {
  local here
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  for candidate in "$here/../contracts" "$here/../../contracts/wallet"; do
    if [[ -f "$candidate/src/verifiers/LeanSphincsVerifier.sol" ]]; then
      (cd "$candidate" && pwd)
      return
    fi
  done
  echo "No wallet contracts beside $here" >&2
  return 1
}
