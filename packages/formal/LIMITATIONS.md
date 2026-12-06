# Limitations

## lean_sphincs_verifier

What `verify_eq_verify` rests on, beyond Lean's logic:

- **The model is a transcription.** `Contract.lean` follows the wallet contracts' `src/verifiers/LeanSphincsVerifier.sol`
  function by function, its assembly as the EVM runs it; no proof ties it to the compiled bytecode.
  The vectors check the model against the deployed bytecode's tests (the same 56 cases pass both),
  not every input. A proof over the bytecode would run it in an EVM semantics in Lean (EthLib's
  `EthLib/Execution/Evm`).
- **`KECCAK256` is Keccak-256.** The model's `KECCAK256` is the statement's `keccak256With` over
  Keccak-f[1600], read as a big-endian word: what the opcode computes, taken as its definition.
- **Memory.** Each assembly function is modelled with memory of its own. That the scratch space
  each uses, from the free memory pointer, never overlaps the lists `_list` allocated is argued in
  `Contract.lean` from the pointer's arithmetic, not proved; that each function's answer does not
  depend on the memory it finds is proved (`Proofs/Assembly.lean`).
- **ABI decoding and gas.** `verify` is modelled from its decoded arguments: Solidity's decoding of
  the calldata, the dispatcher, and running out of gas are not.
- **Offsets are numbers.** The contract's calldata offsets are words added without overflow checks;
  the model adds them as numbers, as they stay far below `2^256`.

What the scheme's security rests on is leanVM's: its statement proves leanSPHINCS strongly
unforgeable in the random-permutation model, for one key, against classical attackers
(`leanEthereum/leanVM`, `formal/LIMITATIONS.md`).
