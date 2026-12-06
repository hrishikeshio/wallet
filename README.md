# Slice Wallet

The low-level TypeScript and Solidity implementation of the passkey-controlled Kernel v4 wallet.

## Packages

- [`@slicekit/wallet`](./packages/wallet) — Low-level Slice Wallet runtime for Kernel v4 passkey accounts, isolated signing ceremonies, policy-scoped execution, provider integration, and recovery
- [`contracts`](./packages/contracts) — Slice-owned Kernel policies, weighted owners and guardians with P-256, leanSPHINCS and composite key verifiers, authorization revocation registry, and ERC-6492 bootstrap factory, with Foundry tests, deployment scripts, and the canonical address manifest.
- [`formal`](./packages/formal) — Lean 4 proofs that LeanSphincsVerifier verifies leanSPHINCS exactly as leanVM's Lean statement defines it.

## Scope

This repository owns the low-level wallet runtime and its onchain
enforcement modules. It does not own application identity, authentication, or
the Wagmi connector.

See the [Wallet package](./packages/wallet/README.md) and
[contracts](./packages/contracts/README.md) READMEs for APIs, security
boundaries, deployment facts, and package-specific development guidance.

## Application integration

Install `@slicekit/wallet` directly when building a wallet host, signer or
recovery surface, custom EIP-1193/Viem integration, or wallet infrastructure.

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

[`packages/formal/`](./packages/formal/README.md) proves `LeanSphincsVerifier` in Lean 4 against
leanVM's statement of leanSPHINCS. Its gate needs Lean
([elan](https://github.com/leanprover/elan)) and Foundry; a first build fetches mathlib's cache:

```bash
(cd packages/formal/lean_sphincs_verifier && lake exe cache get)
packages/formal/check-all.sh
```

The development commands above run only `check-contract.sh`, which fails once the contract no
longer compiles to the code the proof models.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](./LICENSE-APACHE))
- MIT license ([LICENSE-MIT](./LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
