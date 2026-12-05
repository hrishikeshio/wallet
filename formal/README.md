# Wallet proofs

Lean 4 proofs of the wallet contracts, against Ethereum's own Lean statements. What is not proved
is in [LIMITATIONS.md](./LIMITATIONS.md).

## lean_sphincs_verifier

The opt-in `LeanSphincsVerifierV2` specializes the WOTS and Merkle loops. The source-level
lemmas `V2Generated.wotsLeaf_eq` and `V2Generated.climb_eq` relate the generator's
two-chain WOTS iteration and fixed-height Merkle levels to the original verifier model.
They track the selected digits, chain steps, calldata offsets, tree addresses, and hash
inputs. The compiled runtime hashes of both verifiers are checked against `CONTRACT`
and `CONTRACT.v2`. [Generated loop proofs](lean_sphincs_verifier/LeanSphincsVerifier/Proofs/V2Generated.lean)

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
