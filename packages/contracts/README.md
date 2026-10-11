# Slice Wallet Contracts

The onchain enforcement layer of Slice Wallet. This project contains
the Slice-owned Kernel modules and revocation registry, the ZeroDev
modules Slice builds and deploys itself, their deployment facts, and the tests
and scripts needed to reproduce them.

## Scope

This project builds nine Slice-owned contracts:

- `AuthorizationRevocationRegistry`: issuer-scoped revocation IDs and monotonic
  epochs for ERC-8128 delegation profiles.
- `SlicerRegistryPolicy`: an additional Kernel policy that restricts dynamic
  store-management targets to canonical Slicer contracts and rejects role
  mutation paths.
- `TimelockPolicy`: delayed, guardian-cancellable recovery proposals and
  execution windows. It is kernel-7579-plugins PR #61's TimelockPolicy, adapted
  as its header lists.
- `WeightedP256Signer`: fixed-role 2-of-2 checkout authority combining an
  origin-bound P-256 session key with Slice's ECDSA policy co-signer.
- `Erc6492BootstrapFactory`: decompression and forwarding of pinned Kernel v4
  deployment calldata during counterfactual signature verification.
- `DenySignaturePolicy`: permits an installed grant's user operations while
  refusing all ERC-1271 account messages, using the current policy interface.
  See [App grants sign no messages](#app-grants-sign-no-messages).
- `SliceCallPolicy`: preserves ZeroDev's call-rule encoding and checks while
  using the current policy interface. Removal clears a bounded inventory of
  rules, allowing the same permission configuration to be enabled again. An
  explicit account install also repairs state retained after a failed callback. Rule
  data retains upstream's account-associated contiguous storage for ERC-7562.
- `SliceTimestampPolicy` and `SliceRateLimitPolicy`: retain the previous
  validity-window and finite, spaced-operation behavior and wire formats on
  the current policy interface. Removal clears configuration so an explicit
  owner reinstall works, including after a failed uninstall callback; ordinary
  validation preserves consumed usage.

It also deploys Slice's Kernel Staker: upstream Kernel's `Staker`, vendored
from the pinned commit without source changes, compiled with this project's
settings and constructed with Slice's owner (see [Slice Staker](#slice-staker)).

The unmodified ZeroDev modules the wallet uses are vendored here,
compiled with this project's settings and deployed by Slice under its own
CREATE2 salt (`slice.kernel.<module>.v1`), never taken from an earlier
deployment:

- From `zerodevapp/kernel-7579-plugins` PR #61 (the Trail of Bits remediation
  snapshot), in `src/kernel-7579-plugins/`: `WebAuthnValidator` (the root
  validator), `WebAuthnSigner`, `SudoPolicy` and `WeightedECDSASigner`.
The original `CallPolicy`, `TimestampPolicy` and `RateLimitPolicy` sources are
retained unchanged in `src/kernel-7579-plugins-v3/` for provenance. Active grants
use their Slice adapters. The originals build on the Kernel v3.1 SDK base in
`src/kernel-v3/`.

`test/Deployments/ManifestAddresses.t.sol` checks that each one, like every
Slice contract, sits at the address its init code and salt give.

The project also owns `deployments/addresses.json`, the Kernel release
manifest `deployments/kernel-v0.4.0.json`, Foundry deployment and
local-seeding scripts, invariant/unit tests, and the pinned third-party
Solidity dependencies needed to build the contracts.

It does not own Kernel, EntryPoint or the P-256 verifiers. Slice Wallet pins
those deployments and runtime hashes in the manifest, while the source remains
upstream.

## Upstream source pins

- Kernel v4 is pinned to `zerodevapp/kernel` commit
  `c960b42d2ed4adb0d5328f6e762962debdf8e57a` (PR #152). The vendored
  `Staker`, types and interfaces come from that commit.
- ERC-4337 interfaces are pinned to the Account Abstraction 0.9 dependency at
  commit `86fcd84cf7263fe384d61d078ee747b16e69a496`, exactly as selected by that
  Kernel commit.
- ZeroDev's plugin modules are pinned to `zerodevapp/kernel-7579-plugins`
  commit `a868ce8b83ec7022bed7e959453a17a12b2d4c4d` (PR #61), and CallPolicy,
  RateLimitPolicy and TimestampPolicy to commit
  `00746ff559ada1c730d0a860287c3f3b0dec31e4`, with the Kernel v3.1 SDK base
  their projects pinned, `zerodevapp/kernel` commit
  `379417c7d4932537ec0781fe83d97239244bd11a`. ZeroDev validated PR #61 against
  Kernel `a836274`; the Kernel v4 tests here run every module on `c960b42`
  through EntryPoint v0.9 `handleOps`.
- `SliceCallPolicy` retains the call-rule ABI and checker from CallPolicy
  v0.0.4, builds on PR #61's `PolicyBase`, and replaces permanent deprecation
  with bounded uninstall cleanup. Install data and stored rule bytes are
  limited to 32 KiB and at most 64 call rules; each rule's encoded payload is
  limited to 4 KiB, fitting ERC-7562's associated slots `+0..128` including its
  length slot. `SliceTimestampPolicy` and `SliceRateLimitPolicy` use the same
  current base and replace permanent deprecation with configuration cleanup,
  retaining their previous window/budget behavior. Their addresses are
  generated locally; production runtime hashes remain unprovisioned until
  an explicit deployment and verification.
- `SlicerRegistryPolicy` and `WeightedP256Signer` build on the policy and
  signer bases of kernel-7579-plugins commit
  `332deed6eeef3d6279cde50aa1d51eff53728bd4`, adapted in `src/base/`.

The upstream review on 2026-10-11 also checked the current
[ZeroDev SDK CallPolicy constants](https://github.com/zerodevapp/sdk/blob/cd7c05b53b6ae6bede7dfefe9e59fbddfadf0c0a/plugins/permission/constants.ts)
and [SDK PR #241](https://github.com/zerodevapp/sdk/pull/241). Version v0.0.5
adds `SLICE_EQUAL` for dynamic argument slices. Neither the current plugin
master nor pinned PR #61 contains that policy's Solidity source, and the
public verified-source checks did not yield a source that establishes its
lifecycle or current Kernel compatibility. An SDK address alone is not a
source pin. The Slice adapter therefore keeps the verified v0.0.4 call-rule
semantics and [associated storage layout](https://eips.ethereum.org/EIPS/eip-7562#definitions).
PR #61's redesigned RateLimitPolicy permits reinstall but changes to
timestamp-based fixed windows and reads `block.timestamp` during validation;
it is not a replacement for the existing finite budget.

Kernel's pinned module manager removes authority before calling a module's
`onUninstall`, and ignores that callback's failure. The Slice modules therefore
allow an explicit account install to repair retained configuration without
double-counting it. This does not replenish a grant during ordinary validation.
Pinned upstream WebAuthnSigner, WeightedECDSASigner and TimelockPolicy instead
require their retained configuration to be cleared before reinstall. The SDK
reads both Kernel membership and module configuration, and can prepare an
owner-authorized cleanup only for detached state. Cleanup is chain-specific:
its upstream callback refuses an already clean account on another chain.

Vendored files identify their upstream path and pin in a header. Exact copies
put it above the upstream file, which follows unchanged, and
`test/Vendored/UpstreamSources.t.sol` checks each one against the SHA-256 of
the upstream file, so any edit fails the tests. Adapted files enumerate every
intentional deviation in the header, before the Solidity source.

Kernel's `Staker` and the Kernel files it imports keep their upstream paths
(`src/Staker.sol`, `src/types/`), so their relative imports resolve unchanged.
The ERC-4337 files sit in `src/account-abstraction/`, which `remappings.txt`
maps to upstream's `account-abstraction/` import prefix. The plugin trees keep
their upstream paths too: context remappings resolve the `src/...` imports of
files under `src/kernel-7579-plugins/` inside that tree, and the `kernel/...`
imports of files under `src/kernel-7579-plugins-v3/` to `src/kernel-v3/src/`.

## Kernel release artifacts

Upstream's `releases/v0.4.0.json` predates the audit fixes and does not match
the pinned commit, so Slice builds the Kernel contracts it deploys
(`KernelUUPS`, `KernelImmutableECDSA` and `KernelFactory`) itself:

```bash
bash ../scripts/build-kernel-release.sh          # rewrite the manifest
bash ../scripts/build-kernel-release.sh --check  # verify it reproduces
```

The script fetches the pinned commit, requires Foundry 1.7.1, and builds with
upstream's own `foundry.toml` (solc 0.8.33, via-IR, 200 optimizer runs,
Prague, no CBOR metadata), refusing any other resolved settings. It writes
`deployments/kernel-v0.4.0.json` in upstream's manifest shape: each Kernel
contract's creation code, constructor arguments, init code, and CREATE2 address
under the canonical deployer with salt zero. Local seeding deploys exactly that
init code, and `addresses.json` pins the resulting addresses and init-code
hashes. The Staker is not part of the release: see [Slice Staker](#slice-staker).

## Slice Staker

Accounts are created by `KernelFactory`, but a UserOperation names Slice's
Staker as its factory, with `deployWithFactory(KernelFactory, deploy(...))` as
its factory data. ERC-7562 (STO-021) lets a first UserOperation touch storage
associated with the new account in other contracts, such as the WebAuthn root
validator's, only when its factory is staked, and `KernelFactory` cannot stake.
The Staker forwards to factories its owner approved and holds the EntryPoint
v0.9 stake. `KernelFactory` derives the account's address the same way
whoever calls it, so going through the Staker changes no address.

The Staker is `src/Staker.sol`: upstream's `src/Staker.sol` at the pinned
commit, vendored without source changes together with the files it imports. It
is compiled with this project's `foundry.toml`, like the Slice contracts,
rather than with upstream's settings, so its bytecode, and with it its address,
differs from a build of upstream's repository. Nothing relies on upstream's
build: the owner is part of the init code, so there is no shared upstream
instance to match, and every owner has its own Staker. Compiled here, the
Staker is built, deployed and tested from the source in this repository with
one toolchain, like the Slice contracts, while the hash check keeps that source
upstream's.

Its init code is that creation code with Slice's owner as the constructor
argument, sent to the canonical CREATE2 deployer with salt
`keccak256("slice.kernel.staker.v1")`, so the owner, the salt and the code fix
the Staker's address: the same on every chain for the same owner. The compiled
runtime reads no immutable, so its code hash is the same on every chain and for
every owner. `test/SliceStaker/SliceStaker.t.sol` checks that this init code
creates exactly the compiled runtime, and that the recorded init-code hashes
and runtime hashes in `addresses.json` are this build's.

- **Owner.** Slice's multisig, at the same address on every chain. It does not
  exist yet, so `contracts.sliceStaker` in `addresses.json` records no owner,
  address or init-code hash, and no chain can be admitted until it does.
- **Local Anvil.** `SeedKernel.s.sol` deploys the Staker with Anvil's first
  account (`0xf39F…2266`) as its owner, at
  `0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929` (`development.sliceStaker`),
  approves `KernelFactory` and stakes 1 ETH for one day
  (`SLICE_STAKER_STAKE_WEI`, `SLICE_STAKER_UNSTAKE_DELAY_SEC`).
- **Counterfactual verification.** ERC-6492 signatures and account proofs carry
  the `KernelFactory` call itself (compressed through
  `Erc6492BootstrapFactory` where it is deployed), never the Staker: verifiers
  simulate it without a stake or approval on any chain with Kernel, including
  Ethereum, the authorization chain. Recovery operations, which their signer
  submits to EntryPoint itself, also deploy through `KernelFactory` directly.

`script/DeploySliceStaker.s.sol` deploys it (`SLICE_STAKER_OWNER`,
`SLICE_STAKER_STAKE_WEI`, and `SLICE_STAKER_UNSTAKE_DELAY_SEC` of at least one
day).
When the broadcaster is the owner it also approves `KernelFactory` and tops up
the stake; for the multisig it prints the two calls the multisig must send.
`scripts/deploy-wallet-contracts.sh` runs it on every supported chain once
`contracts.sliceStaker.owner` is set.

## Account state and pending work

Recovery reads the current root, installed recovery authority, guardian
membership, timelock configuration, signer epoch and operation nonce through
bounded RPC batches on each home chain. It does not reconstruct account history
or require equal nonces. Chains with different signing contexts receive
independently signed proposals and executions for the same replacement root.
Conflicting guardian or timelock configuration is flagged for alignment under
the authority that actually controls each chain.

The authenticated ID registry stores account creation material and signed
pending operations, so another device can resume approved work. It does not
mirror current onchain state. Replaying an already-signed operation still needs
the nonce that signature approved; generating a fresh recovery operation uses
that chain's current nonce. No additional event emitter, running hash or event
indexer is needed for this model. See
[`plan_slice-id-state-alignment.md`](../../../plans/plan_slice-id-state-alignment.md).

## App grants sign no messages

Kernel answers ERC-1271 for any installed permission: it asks each of the
permission's policies (`checkSignaturePolicy`), then its signer, and the
signature is valid when all of them agree (Trail of Bits' kernel-7579-plugins
finding 8). `CallPolicy`, `TimestampPolicy` and `RateLimitPolicy` agree to
every signature, so on those alone the session key of an app grant would sign
any message for the account, a token permit or an off-chain order, outside the
grant's call rules and its validity window, until the grant is revoked.

Every app grant therefore ends with `DenySignaturePolicy`, installed with empty
configuration. The policy passes user operations of an installed permission and
refuses every account message signature. The grant's key still runs the grant's
calls. `@slicekit/wallet` refuses to build an app grant without it
(`assertWalletPermissionSignsNoMessages`).

- **The contract.** Slice's `src/policies/DenySignaturePolicy.sol` builds on
  PR #61's current `PolicyBase`, under salt
  `slice.kernel.deny-signature-policy.v1`. It records installation per account
  and permission, supports uninstall and reinstall, and rejects messages even
  after uninstall. It does not depend on the older SignaturePolicy or an empty
  CallerPolicy allowlist. Chain admission requires its provisioned runtime.
- **Explicit message consent.** Token permits, offchain orders and account
  logins use a root/device approval. The root passkey and device passkeys
  (`SudoPolicy`, root-equivalent by design) retain that authority. Recovery
  (`TimelockPolicy`), store management (`SlicerRegistryPolicy`) and checkout
  (`WeightedP256Signer`) already refuse ERC-1271 themselves.
- **Request authentication.** An ERC-8128 session still signs delegated HTTP
  requests with its own key; it does not need to sign arbitrary messages as the
  account through ERC-1271.
- **Verification.** `test/SignaturePolicy/SignaturePolicyKernel.t.sol` exercises
  scoped transactions, rejected personal/typed/replayable message signatures,
  retained root/device signatures and bounded installation/execution overhead
  through Kernel v4 and EntryPoint v0.9. The same grant without this policy
  demonstrates the unrestricted message authority being removed.

## Deploying to a chain

In this order, on every supported chain:

1. **Slice's multisig**, at its one address. It must exist before the Staker:
   the Staker's CREATE2 address depends on its owner. Record it as
   `contracts.sliceStaker.owner`.
2. **The Kernel release**: `KernelUUPS`, `KernelImmutableECDSA`, then
   `KernelFactory`, each by sending salt zero followed by its manifest
   `init_code` to the CREATE2 deployer. EntryPoint v0.9 must already be
   there.
3. **The Slice Staker** (`bun run deploy:wallet-contracts` from the repository
   root does this before step 4): deploy it, then have the multisig call
   `approveFactory(KernelFactory, true)` and `stake(EntryPoint v0.9, delay)`
   with at least the chain policy's `sliceStaker.minimumStakeWei`, for at least
   its `minimumUnstakeDelaySec` (never under a day). Rerun the command, or
   `verify:chains`, to record the observed owner, approval and stake.
4. **The Slice contracts and the ZeroDev modules Slice builds**:
   `bun run deploy:wallet-contracts` deploys the ones missing and records their
   runtime hashes.

A chain is admitted only with all of it recorded: `chainAdmission.ts` in
`@slicekit/wallet` requires the Staker's runtime code, its recorded owner,
`KernelFactory` approved and the stake, and `verify:chains` (weekly in CI)
checks them on the chain.

## Relationship to the packages

`@slicekit/wallet` consumes `deployments/addresses.json` directly to generate
chain manifests, deployment profiles, and runtime admission facts used by its
protocol and client entry points. The JavaScript package does not duplicate
contract addresses or Solidity behavior.

Contract changes, manifest changes, generated chain facts, and the wallet
runtime therefore move through the same public repository and review history.

## Deployment facts

The Slice-owned contracts use the canonical Foundry CREATE2 deployer, so
their addresses are chain-invariant across chains, as is the Slice Staker's for
its one owner. Deployment scripts deploy only the selected missing Slice-owned
modules.

`deployments/addresses.json` stores canonical contract addresses once. Each
supported chain records only its observed runtime hashes and verification
evidence. A chain is admitted by the generated Wallet manifest only
when all authority-specific deployment evidence is complete.

## Development

From this directory:

```bash
forge soldeer install
forge build
forge test
```

Foundry-generated `dependencies/`, `cache/`, `out/`, and `broadcast/`
directories are not exported by the repository sync.

Foundry tests cover actual Kernel v4/EntryPoint v0.9 execution, policy lifecycle
and the account-associated storage slots read by CallPolicy validation. Local
Alto 0.0.21 fixtures run with safe mode disabled: its strict validator cannot
decode EntryPoint v0.9's `DelegateAndRevert` simulation results. These fixtures
therefore do not prove strict ERC-7562 bundler acceptance. The associated-storage
regression checks the rule payload's entire `+0..128` range directly; a strict
bundler integration remains dependent on an EntryPoint v0.9-compatible validator.

## License

The Solidity project is available under the [MIT License](./LICENSE). The
TypeScript package retains its Apache-2.0-or-MIT dual license.
