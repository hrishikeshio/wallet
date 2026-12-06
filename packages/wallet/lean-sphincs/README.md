# leanSPHINCS Signer (`signer.wasm`)

WebAssembly wrapper around [leanVM](https://github.com/leanEthereum/leanVM)'s unmodified `lean_sphincs` crate (pinned in [`Cargo.toml`](./Cargo.toml)) behind the minimal C ABI in [`src/lib.rs`](./src/lib.rs).

- **Runtime:** Loaded by `createSliceWalletLeanSphincsSigner` (`../src/protocol/leanSphincsSigner.ts`) and exposed through `leanSphincs` (`@slicekit/wallet/utils`).
- **Interface (`src/lib.rs`):** Single shared buffer (`seed(32) | message(32) | publicKey(32) | signature(7740)`) with `buffer`, `buffer_len`, `ls_keygen`, `ls_sign`, `ls_verify`, and `clear`.
- **License:** leanVM is dual-licensed MIT / Apache-2.0; shipped here under MIT ([`LICENSE-MIT`](./LICENSE-MIT)).

## Rebuild

Requires Rust 1.98.1 with the `wasm32-unknown-unknown` target:

```bash
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/slice_id_lean_sphincs.wasm signer.wasm
```

Then regenerate the embedded module for `@slicekit/wallet/utils` from `packages/wallet/`:

```bash
bun run generate:lean-sphincs
```

## Verification

`../src/protocol/leanSphincsSigner.test.ts` checks `signer.wasm` against the EthLib test vectors kept in leanVM (`crates/lean_sphincs/tests/lean_sphincs/ethlib`).
