#!/usr/bin/env bash
# The gate: each project's contract is the one its model transcribes, its proofs build with no
# sorry or stray axiom, and its vectors agree with the model and the statement.
set -euo pipefail
cd "$(dirname "$0")"
source ./contracts.sh
fixtures="$(wallet_contracts)/test/fixtures"
for project in lean_sphincs_verifier; do
  (
    cd "$project"
    if grep -rn --include='*.lean' -E '\b(sorry|admit|native_decide|bv_decide|implemented_by|unsafe)\b|^axiom ' \
      --exclude-dir=.lake .; then
      echo "$project: forbidden term" >&2
      exit 1
    fi
    ./check-contract.sh
    lake build
    lake build vectors
    .lake/build/bin/vectors "$fixtures/leanSphincs.json" "$fixtures/leanSphincsRandom.json"
  )
done
