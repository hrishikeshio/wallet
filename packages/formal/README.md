# Wallet Formal Proofs

Lean 4 proofs verifying Slice Wallet contracts against Ethereum's Lean specifications. Scope boundaries and unproved assumptions are documented in [`LIMITATIONS.md`](./LIMITATIONS.md).

## `lean_sphincs_verifier`

Proves that `LeanSphincsVerifier` (`src/verifiers/LeanSphincsVerifier.sol`) implements leanSPHINCS verification exactly as defined in [leanEthereum/leanVM](https://github.com/leanEthereum/leanVM)'s `formal/Statement/LeanSphincs.lean` (proved strongly unforgeable there).

| Property | Value |
| --- | --- |
| **Contract** | `src/verifiers/LeanSphincsVerifier.sol` at `0x911A26244ad217f5992b6540c8171560f86c878b` |
| **Runtime bytecode keccak** | `0x5d54159fcc198ecf29a3fca698b2cc33735e95d45715e5a7a64c2e2658255521` ([`CONTRACT`](./lean_sphincs_verifier/CONTRACT)) |
| **Statement pin** | `leanEthereum/leanVM` `de5d74a5` (`formal/Statement/LeanSphincs.lean`) |
| **Axioms** | Standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`), checked by `#guard_msgs` in [`LeanSphincsVerifier.lean`](./lean_sphincs_verifier/LeanSphincsVerifier.lean) |
| **Trusted model** | [`Contract.lean`](./lean_sphincs_verifier/LeanSphincsVerifier/Contract.lean) (function-by-function transcription) & [`Bytes.lean`](./lean_sphincs_verifier/LeanSphincsVerifier/Bytes.lean) (calldata layout) |
| **Main proof** | [`Proofs/Verify.lean`](./lean_sphincs_verifier/LeanSphincsVerifier/Proofs/Verify.lean) |

### Proved theorems

- **`verify_eq_verify`:** For every permutation `π`, key, hash, and signature calldata, `verify` returns ERC-7913's magic value (`0x024ad318`) if and only if the key is 32 bytes, the signature is 7,740 bytes, and `Verification.verify` over `π` accepts; everything else returns `0xffffffff`.
- **`verify_eq_verifyWithKeccak`:** Instantiates `verify_eq_verify` over Keccak-f[1600] (`Sphincs.verifyWithKeccak`).
- **Byte-layout bijections** (`signatureOfBytes_signatureToBytes`, `signatureToBytes_signatureOfBytes`, `publicKeyOfBytes_toBytes`, `toBytes_publicKeyOfBytes`, `messageOfWord_injective`): The bytes the contract reads invert the scheme's canonical layout, so every 7,740-byte string encodes exactly one signature.

## Running Checks

Requires Lean ([elan](https://github.com/leanprover/elan)) and Foundry:

```sh
(cd lean_sphincs_verifier && lake exe cache get) # once, fetches mathlib cache
./check-all.sh                                   # bytecode pin, forbidden terms, proofs, axioms, vectors
lean_sphincs_verifier/check-contract.sh          # bytecode pin only (seconds, no Lean required)
```
