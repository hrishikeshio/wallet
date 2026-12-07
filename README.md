# Slice Wallet

Kernel v4 smart accounts owned by weighted signers of any kind (Ethereum wallets, passkeys, post-quantum or composite ERC-7913 keys), with policy-scoped app permissions, spending limits, and guardian recovery.

## Packages

- [`@slicekit/wallet`](./packages/wallet) — Low-level Slice Wallet runtime for Kernel v4 passkey accounts, isolated signing ceremonies, policy-scoped execution, provider integration, and recovery
- [`contracts`](./packages/contracts) — Solidity Kernel v4 modules, ERC-7913 key verifiers (P-256, leanSPHINCS, composite), revocation registry, ERC-8395 grant verifier, Foundry tests, and canonical deployment manifests
- [`formal`](./packages/formal) — Lean 4 proofs that LeanSphincsVerifier matches leanVM's leanSPHINCS specification

## Scope

This repository owns the low-level wallet runtime, its onchain enforcement modules, and their formal proofs. Application identity, authentication, and the Wagmi connector live outside it.

- [Wallet SDK](./packages/wallet/README.md) — entry points, provider, permissions, recovery, and relaying.
- [Contracts](./packages/contracts/README.md) — module architecture, key verifiers, security invariants, and deployments.
- [Formal proofs](./packages/formal/README.md) — Lean 4 theorems, trusted base, and verification commands.

## Application integration

Install `@slicekit/wallet` directly when building a wallet host, signer or recovery surface, custom EIP-1193/Viem integration, or wallet infrastructure.

## Development

```bash
bun install
bun run build
bun run type-check
bun run test

cd packages/contracts
forge soldeer install
forge build
forge test

cd ../..
packages/formal/lean_sphincs_verifier/check-contract.sh
```

## Formal verification

[`packages/formal/`](./packages/formal/README.md) proves `LeanSphincsVerifier` in Lean 4 against leanVM's leanSPHINCS specification. Requires Lean ([elan](https://github.com/leanprover/elan)) and Foundry:

```bash
(cd packages/formal/lean_sphincs_verifier && lake exe cache get) # once, fetches mathlib cache
packages/formal/check-all.sh
```

`Development` above runs `check-contract.sh` alone, checking in seconds that the contract still compiles to the bytecode the Lean model transcribes.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](./LICENSE-APACHE))
- MIT license ([LICENSE-MIT](./LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
