# Wallet proofs

Lean 4 proofs of the wallet contracts, against Ethereum's own Lean statements. What is not proved
is in [LIMITATIONS.md](./LIMITATIONS.md).

## lean_sphincs_verifier

The opt-in `LeanSphincsVerifierV2` reuses the 80-byte message digest prefix and specializes the FORS, WOTS and Merkle loops. `V2MessageDigest.digest_eq` proves that both 84-byte hash inputs match the original verifier model for every scratch address, initial memory and calldata offset. `ForsCursor.forsKey_digest` proves that reading all 24 FORS openings in order gives the key specified by leanVM. `V2Cursor.wotsFourLeaf_eq` checks each group of four WOTS chains and the final 1,072-byte hash input. `V2Cursor.emittedClimb_eq` checks the order of the two children at every Merkle level. The root file checks the axioms for these source-level results. The runtime pin script checks the compiled verifiers against `CONTRACT` and `CONTRACT.v2`. [Digest proof](lean_sphincs_verifier/LeanSphincsVerifier/Proofs/V2MessageDigest.lean) · [FORS proof](lean_sphincs_verifier/LeanSphincsVerifier/Proofs/V2ForsCursor.lean) · [WOTS proof](lean_sphincs_verifier/LeanSphincsVerifier/Proofs/V2WotsFour.lean) · [Merkle proof](lean_sphincs_verifier/LeanSphincsVerifier/Proofs/V2MerkleCopy.lean)

`LeanSphincsVerifier`, the public leanSPHINCS verifier
(the wallet contracts' `src/verifiers/LeanSphincsVerifier.sol`, runtime bytecode keccak
`0x5d54159fcc198ecf29a3fca698b2cc33735e95d45715e5a7a64c2e2658255521`, at
`0x911A26244ad217f5992b6540c8171560f86c878b` on every chain), is leanSPHINCS's verification as leanVM's statement
defines it (`formal/Statement/LeanSphincs.lean` of
[leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) at `de5d74a5`, the scheme proved
strongly unforgeable there):

- `verify_eq_verify`: for every permutation `π`, every calldata holding a signature, every key and
  every hash, the contract answers ERC-7913's magic value exactly when the key is 32 bytes, the
  signature 7740, and the statement's `Verification.verify` over `π` accepts them, and refuses
  everything else.
- `verify_eq_verifyWithKeccak`: the same over Keccak-f[1600], `Sphincs.verifyWithKeccak`.
- `signatureToBytes_signatureOfBytes` and `signatureOfBytes_signatureToBytes`, with the public key's
  and the message's: the bytes the contract reads are exactly the scheme's layout, so every
  7740-byte string is one signature.

Each rests on Lean's three standard axioms at most, pinned in the root module.

Key file: [Proofs/Verify.lean](./lean_sphincs_verifier/LeanSphincsVerifier/Proofs/Verify.lean).
The contract's model is [Contract.lean](./lean_sphincs_verifier/LeanSphincsVerifier/Contract.lean),
function by function, and the bytes it reads are [Bytes.lean](./lean_sphincs_verifier/LeanSphincsVerifier/Bytes.lean).

```sh
(cd lean_sphincs_verifier && lake exe cache get)   # mathlib's build, once
./check-all.sh   # the contract, the proofs and their axioms, the vectors
```
