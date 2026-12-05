# leanSPHINCS signer

`signer.wasm` is [leanVM](https://github.com/leanEthereum/leanVM)'s `lean_sphincs` crate at the commit `Cargo.toml` pins, unmodified, behind the C interface in `src/lib.rs`. `createSliceWalletLeanSphincsSigner` (`src/protocol/leanSphincsSigner.ts`) runs it, and Slice ID embeds it in its signing worker. leanVM is dual-licensed, MIT or Apache-2.0; the package ships it under leanVM's MIT license, in `LICENSE-MIT` here.

To build it again, with Rust 1.98.1 and its `wasm32-unknown-unknown` target, from this directory:

```bash
cargo build --release --target wasm32-unknown-unknown && cp target/wasm32-unknown-unknown/release/slice_id_lean_sphincs.wasm signer.wasm
```

Then embed it again for `leanSphincs` (`@slicekit/wallet/utils`) with `bun run generate:lean-sphincs` from the package directory.

`src/protocol/leanSphincsSigner.test.ts` checks it against ethereum/EthLib's vectors, which leanVM now keeps in `crates/lean_sphincs/tests/lean_sphincs/ethlib`.
