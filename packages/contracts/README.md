# Slice Wallet Contracts

The onchain enforcement layer of Slice Wallet. This project contains
the Slice-owned Kernel modules and revocation registry, the vendored sources
of the ZeroDev modules the wallets use from ZeroDev's own deployments, their
deployment facts, and the tests and scripts needed to reproduce them.

## Scope

The deployed Slice-owned contracts are:

- `AuthorizationRevocationRegistry`: issuer-scoped revocation IDs and monotonic
  epochs for ERC-8128 delegation profiles.
- `Erc6492BootstrapFactory`: decompression and forwarding of pinned Kernel v4
  deployment calldata during counterfactual signature verification, alone or
  followed by one call to the account (`deployAndCall`). Stateless, and its
  calls carry no authority.
- `DenySignaturePolicy`: passes every user operation and refuses every
  ERC-1271 signature, with no state and no configuration. See
  [App grants sign no messages](#app-grants-sign-no-messages).
- `DelegationVerifier`: stateless verification of ERC-8395 grant proofs, with
  its own notes in [`src/verification/README.md`](./src/verification/README.md).

The contracts below are deployed too, at their manifest addresses on every
production chain, except `CosignedSessionSigner` and `SlicerRegistryHook`,
deployed on Base alone:

- `TimelockPolicy`: delayed, guardian-cancellable recovery proposals and
  execution windows. It is kernel-7579-plugins PR #61's TimelockPolicy, adapted
  as its header lists.
- `CosignedSessionSigner`: the fixed 2-of-2 signer of Faster checkout and
  store-management keys, combining a P-256 session key with Slice's ECDSA
  policy co-signer, whose approval of each operation carries a deadline
  returned as `validUntil`. It refuses every ERC-1271 signature.
- `WeightedValidator` and `WeightedSigner`: upstream weighted aggregation and
  linked lists of members, with a shared decoder for packed ECDSA,
  passkey and raw P-256 approvals. P-256 keys arrive compressed and a passkey
  approval carries only the client data after its challenge, which keeps
  counterfactual sign-in proofs small. The wire format is documented in
  [`WeightedThresholdBase.sol`](./src/base/WeightedThresholdBase.sol). Their members
  are the account's owners (`WeightedValidator`, the root) and each permission's signers
  (`WeightedSigner`, per permission id and account); `WeightedValidator.owners(owner, account)`
  and `WeightedSigner.signers(signer, id, account)` read a member's weight and the next in its list,
  and for an owner whether it was removed. Install
  data is `abi.encode(address[] members, uint24[] weights, uint24 threshold, bytes32 salt)`,
  and only its canonical encoding installs. Every approval (operation, message and
  Kernel install) signs a hash in place of upstream's configuration epoch (message
  approvals wrap Kernel's hash, and for `WeightedSigner` the permission id):
  `WeightedSigner`'s configuration hash, the keccak of its install data, and
  `WeightedValidator`'s install hash (`installHash(account)`), the keccak of the root's
  last install data, then that hashed with each call that set the threshold or raised
  a weight. Installing other data, even the same members under a new salt,
  voids every earlier approval, while every chain that installed the same data accepts
  the same approvals however it got there. Reinstalling byte-identical data keeps
  approvals: whoever installs picks a new salt for each install.
  The account changes its root's owners one at a time, calling `addOwner`,
  `removeOwner`, `setWeight` and `setThreshold` itself. Adding and removing an owner
  and lowering a weight keep the install hash, so the other owners' approvals stand;
  setting the threshold or raising a weight rekeys it, voiding every earlier approval.
  A removed owner is never added or installed back, and a root holds at most 256
  owners. `configurationHash` follows every change, the same on every chain that
  applies the same changes in the same order. Approvals before the last cover the
  operation's account, calls, nonce and the hash they sign under; the last covers the
  whole operation. One `WeightedValidator` approval can cover several operations, such
  as the same change on several chains, through two Merkle roots: the last signs the
  root of their final hashes, the others the root of their proposal hashes.
  Uninstalling an empty configuration is a no-op, so recovery's fixed
  `[onUninstall, onInstall]` batch also restores a root left empty. Each install
  emits its members and weights (`OwnerAdded` on `WeightedValidator`, `SignerAdded`
  on `WeightedSigner`, with the permission id), then
  `ConfigurationInstalled` with its hash, threshold and total weight; each
  removal emits its members (`OwnerRemoved`, `SignerRemoved`), then
  `ConfigurationRemoved` (which clears the hash), and each owner change its owner's
  event, then `ConfigurationInstalled` with the new state. `WeightedSigner` and
  `CosignedSessionSigner` refuse an id Kernel can't reach: Kernel passes
  `bytes32(bytes4 permissionId)`, so an id with any of its low 28 bytes set is refused.
- `DomainSignaturePolicy`: expiring ERC-1271 authority for selected EIP-712
  domains, checked by reconstructing Kernel's nested ERC-7739 digest. It
  refuses operations and authorizes every message type within an allowed domain.
  A malformed slot fails like a wrong signature. Uninstalling retires the id, so
  a renewal takes a new id and an unspent install approval can't restore a
  revoked permission.
- `GrantSignaturePolicy`: `DomainSignaturePolicy` fixed to the ERC-8395 grant
  domain (`DelegationVerifier`, at its address on every chain), for a sign-in
  owner that signs grants, and so creates sessions, within limits set at
  install (`GrantLimits`): the audiences (websites) and scopes a grant may name,
  as many as needed and matched exactly, or every one with `anyAudience` or
  `anyScope` (and an empty list; a flag beside a list, or no audience at all, is
  refused). Without `anyScope`, an empty scope list means sign-in only, as an
  empty scope list does in a grant;
  the longest session (`validUntil - validAfter`); the longest request window
  (`maxRequestValiditySeconds`, at least 1, as grant verifiers require); and how
  far a grant may be passed on (`remainingDelegations`). A grant ends after it
  starts, never outlives the permission, and holds every value to its EIP-712
  type. Limits change only by replacing the permission. A malformed slot fails
  like a wrong signature. The policy limits nothing else in a grant (its
  delegate, profile or required components). The policy
  slot carries the grant's EIP-712 words, strings as their hashes, and the policy
  rebuilds `DelegationVerifier.hashGrantStruct` from them, so the digest checked
  commits to every value it limits. It refuses other message types and every
  operation. A grant's ERC-1271 envelope grows by about 450 bytes (1,345 bytes
  with one audience, against 897 for a domain-only one).
- `SpendingLimitHook`: per-permission periodic budgets for native net outflow,
  direct standard ERC-20 transfers and Permit2 allowances. A listed token's ERC-20
  `approve` may name only Permit2, which grants nothing on its own
  (`increaseAllowance`/`decreaseAllowance` are refused). Each Permit2 `approve` of
  a listed token is charged in full to the current period, must expire within
  it and may not be Permit2's unlimited amount (the largest uint160, which no
  pull lowers), so a spender, whose pull never runs on the account, takes at
  most what the period granted. The check in progress between `preCheck` and `postCheck`
  lives in transient storage, so one that is never closed ends with its
  transaction. Gas, EntryPoint prefunding and paymaster fees are separate:
  a holder who signs its own operations sets their fees, so every permission that
  carries the hook also carries `GasPolicy`.
  Only standard ERC-20 semantics are supported: exclude fee-on-transfer/rebasing
  tokens, indirect approval mechanisms and arbitrary token mutation. Compose with
  explicit call rules, `GasPolicy` and `DenySignaturePolicy`. Installs emit the limits, removals the id, and each nonzero charge
  emits `Spent` with the period's running total.
- `SlicerRegistryHook`: a store-management permission's scoped execution hook.
  Its call rules let `_addCurrencies` and `release` reach any target; the hook
  runs them only on a canonical Slicer, a contract SliceCore registers under the
  `slicerId()` it reports, and refuses calls to the account, a Slicer's
  `multicall` and the four role functions. Kernel runs it within
  `executeUserOp`, before the calls, so its reads of the target and SliceCore
  happen during execution: the permission's validation reads no storage outside
  the account, and an operation it refuses is included and reverts. Install and
  removal data is the Kernel hook id alone. It checks no ERC-1271 signature: the
  permission's signer, `CosignedSessionSigner`, refuses every one.
- `GasPolicy`: PR #61's policy, with one local inlined so it compiles without
  via-IR. Each operation's maximum cost (every gas limit, the paymaster's
  included, at its maximum fee: what EntryPoint may take from the account) comes
  off a budget set at install, and an operation above what is left fails
  validation. The budget doesn't refill: a permission that needs more comes back
  under a new id. It can also require a paymaster, optionally a named one, and it
  refuses every signature.
  - Size budgets on gas limits times maximum fee: that is what each operation is
    charged, sponsored or not, and it is well above what operations usually cost.
  - A permission meant to be sponsored names its sponsor.
- `ScopedCallPolicy`: the vendored call policy adapted to unwrap Kernel v4's
  `executeUserOp` prefix, required for permissions with scoped execution hooks.
  It uses bounded decoding, requires a live policy ID and accepts only supported
  execution modes. Nonzero-selector call rules stay upstream's; selector zero
  authorizes only empty calldata, so a native-transfer rule can't reach a
  contract's fallback with data. A rule over 127 words is refused at install
  to stay in associated storage (see [Development](#development)); installs emit
  the rules and removals the id. No rule may name the account itself or
  delegatecall, and no call to the account passes, through a wildcard rule
  either: a call to the account reaches its configuration (`installModule`,
  `setRoot`) and a delegatecall runs its target's code as the account.
  `@slicekit/wallet` refuses rules that reach the wallet's modules; recovery's
  `WeightedValidator` rotation is built separately.
- `ParentExecutor`: the configured parent executes through a child's installed
  executor, including changes to the child's owners. Install data is
  `abi.encode(parent, generation)`: zero in a creation configuration, otherwise
  the child's current generation (`generation(child)`). Every uninstall moves it
  to a hash of the chain, the child and the previous generation. Removing a
  parent link deploys the child and uninstalls the link on every supported chain.

`script/DeploySliceWalletContracts.s.sol` deploys every Slice-owned contract above
(see [Deploying to a chain](#deploying-to-a-chain)). It and the single-contract
scripts of the revocation registry, `SlicerRegistryHook` and `TimelockPolicy`
reuse `CanonicalCreate2Script`, which calls the canonical factory explicitly on
every chain. Deployment integration
must still attest the expected runtime on both newly deployed and existing-code paths.

Install and revoke each permission’s signer, policies and scoped hook atomically;
removing only a policy does not revoke its signer. Parent-link displays must combine
`ParentExecutor.parent(child)` with Kernel’s executor installation status because
failed cleanup may leave module-local state after authority has been revoked.

For indexers, the Slice modules that log (see
[Logs for Slice's indexer](#logs-for-slices-indexer)) emit their installs and
removals keyed by account (and id), and `SpendingLimitHook` its charges. Index
those events from the modules' own addresses only. Kernel's
`ModuleInstalled`/`ModuleUninstalled` are the standard ERC-7579 events, unindexed
and emitted by every modular account on a chain, so they are not indexed. A
module event records what the calling account reported. Read root and module
state from the account when a decision depends on them.

Message verification soft-fails for an unknown signer, allowing Kernel’s ordinary
then replayable ERC-7739 attempts; malformed encodings can still revert. A replayable
approval counts exactly where the hash it signs is the chain's: for `WeightedSigner`,
the configuration hash of byte-identical install data; for `WeightedValidator`, the
install hash of byte-identical install data and the same rekeying calls since, its
signer an owner there. A chain holding another configuration needs its own approvals.

It also deploys Slice's Kernel Staker: upstream Kernel's `Staker`, vendored
from the pinned commit without source changes, compiled with this project's
settings and constructed with Slice's owner (see [Slice Staker](#slice-staker)).

The wallets use ZeroDev's own deployments of the ZeroDev modules, at the
addresses ZeroDev deployed them to on every supported chain (the canonical
CREATE2 deployer, salt zero). Their sources are vendored here without changes,
and the tests run them:

- From `zerodevapp/kernel-7579-plugins` PR #61 (`a868ce8b`), in
  `src/kernel-7579-plugins/`: `WebAuthnSigner`. Its
  `WeightedECDSASigner`, the source `WeightedSigner` is adapted from, is
  vendored beside it; no Slice wallet installs it.
- From the kernel-7579-plugins per-module projects, in
  `src/kernel-7579-plugins-v3/`: `TimestampPolicy` and `RateLimitPolicy`, which
  PR #61 drops or redesigns. They build on the Kernel v3.1 SDK base in
  `src/kernel-v3/`, as `ScopedCallPolicy` does. ZeroDev's later
  `RateLimitPolicy` (`0xE2663E2f94ef2Dc11CC06A7914A037d78a0652Dc`) is PR #61's
  redesign, which reads the block timestamp while validating, and is not used.

`deployments/zerodev-modules.json` holds the exact init code of each of
ZeroDev's deployments (see [ZeroDev module artifacts](#zerodev-module-artifacts)).
`test/Deployments/ManifestAddresses.t.sol` checks that each module sits where
that init code lands, and each Slice contract at the address its init code and
salt give.

The project also owns `deployments/addresses.json`, the Kernel release
manifest `deployments/kernel-v0.4.0.json`, the ZeroDev module manifest
`deployments/zerodev-modules.json`, Foundry deployment and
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
  commit `a868ce8b83ec7022bed7e959453a17a12b2d4c4d` (PR #61), and
  RateLimitPolicy and TimestampPolicy to commit
  `00746ff559ada1c730d0a860287c3f3b0dec31e4`, with the Kernel v3.1 SDK base
  at `zerodevapp/kernel` commit `379417c7d4932537ec0781fe83d97239244bd11a`,
  which RateLimitPolicy's project pins. TimestampPolicy's
  project pins a later commit of that branch (`49842d56`) and compiles to the
  same bytecode on either. ZeroDev validated PR #61 against Kernel `a836274`;
  the Kernel v4 tests here run every module on `c960b42` through EntryPoint
  v0.9 `handleOps`.
- `CosignedSessionSigner` builds on the signer base of kernel-7579-plugins
  commit `332deed6eeef3d6279cde50aa1d51eff53728bd4`, adapted in `src/base/`.
  PR #61 leaves that base as it is at that commit.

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

### The latest upstream, or the reason it is not

Checked against GitHub on 2026-10-11:

- **Kernel.** `c960b42` is the tip of `dev` and `release/v4`, and the commit
  the `v4.0` tag names (released 2026-10-05).
- **PR #61 modules.** `a868ce8b` (2026-10-07) is the head of PR #61, still
  open. `master` (`332deed`, 2026-04-21) is older: fewer modules, in earlier
  versions.
- **TimestampPolicy.** The vendored file is the last source ZeroDev
  published: upstream last changed it in 2024, removed the per-module projects
  in `88a4d4c3` (2026-01-26), and carries it in neither `master` nor PR #61.

  Checked on 2026-10-21: ZeroDev's RateLimitPolicy deployment
  (`0xf63d4139B25c836334edD76641356c6b74C86873`) is verified on Sourcify and
  identical to the vendored copy; its TimestampPolicy deployment
  (`0xB9f8f524bE6EcD8C945b1b87f9ae5C192FdCE20F`) is not verified.
- **RateLimitPolicy.** PR #61 has two successors, and both read
  `block.timestamp` while they validate an operation: `ThrottlePolicy` (the
  same spaced, finite budget, anchored to the clock) and a new
  `RateLimitPolicy` (a window that refills, set from the clock at install
  too). ERC-7562 blocks `TIMESTAMP` during validation (OP-011), so a bundler
  refuses every operation of a grant that holds either. The vendored policy
  works from its stored budget alone.
- **Message signing.** No upstream policy refuses every signature without
  side effects: see [App grants sign no messages](#app-grants-sign-no-messages).

### A permission id is installed once

`ScopedCallPolicy`, `DomainSignaturePolicy`, `TimestampPolicy`, `RateLimitPolicy`
and `GasPolicy` take an install only for an id the account has never installed, and mark an id removed
for good. Two
things follow that the wallet relies on:

- A revoked grant stays revoked. The root approves a grant's modules off chain
  and whoever holds the approval installs them, so an approval that was never
  spent outlives the grant's revocation. The policies refuse it.
- A live grant keeps the rules, window and budget it was installed with: no
  install replaces them.

A permission that has to come back therefore comes back under another id. An
app grant's id already differs each time, since it commits to the grant's
validity window and key. A recovery method the user returns to (the same
guardians and delay) has to take a new id as well: its old one ended with its
removal.

Kernel removes a module's authority before the module's `onUninstall` and
ignores that callback's failure, so a removed permission can leave
configuration behind in PR #61's `WebAuthnSigner`, in `WeightedSigner` and in
`TimelockPolicy`, which refuse an install over it. That configuration belongs
to the removed id alone, and a new id never meets it.

`test/AppGrant/AppPermissionRevocation.t.sol` and
`test/TimelockPolicy/TimelockPolicyKernel.t.sol` run both through Kernel v4
and EntryPoint v0.9.

## Kernel release artifacts

Upstream's `releases/v0.4.0.json` does not match the pinned commit, so Slice builds the Kernel contracts it deploys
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

## ZeroDev module artifacts

The ZeroDev modules are ZeroDev's deployments, never Slice's, and
`deployments/zerodev-modules.json` pins exactly what they are:

```bash
bash ../scripts/build-zerodev-modules.sh          # rewrite the manifest
bash ../scripts/build-zerodev-modules.sh --check  # verify it reproduces
```

- The PR #61 module is built from a checkout of `a868ce8b` with its own
  `foundry.toml` (solc 0.8.30, via-IR, 20,000 optimizer runs, CBOR metadata)
  and EVM version `osaka`, Foundry's default when ZeroDev built it. solc
  0.8.30 emits the same code for `osaka` as for `prague`; only the metadata
  records it. The metadata hashes upstream's source tree, so only that tree
  reproduces it.
- `RateLimitPolicy` and `TimestampPolicy` are built from the vendored copies
  with the settings ZeroDev deployed them with (solc 0.8.24, via-IR, 200
  optimizer runs, Paris, no CBOR metadata). Their bytecode carries no metadata,
  so where the source sits doesn't change it.

The script refuses any init code that doesn't land on ZeroDev's address. Local
seeding deploys exactly that init code, so local chains and the end-to-end
runs execute the deployed bytecode. The Foundry tests compile the vendored
sources with this project's settings instead: the same source, other compiler
settings, so their gas figures are this project's build's.
`scripts/deploy-wallet-contracts.sh` never deploys these modules: it records
their runtime on each chain and stops where one is missing. Anyone can deploy
a missing one by sending its init code to the CREATE2 deployer with salt zero.

## Slice Staker

Accounts are created by `KernelFactory`, but a UserOperation names Slice's
Staker as its factory, with `deployWithFactory(KernelFactory, deploy(...))` as
its factory data. ERC-7562 (STO-021) lets a first UserOperation touch storage
associated with the new account in other contracts, such as the root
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

- **Owner.** Slice's Safe, `0x49c037287Ee60231Ca049651c147c9eC5BAEc47F`, at
  the same address on every chain. `contracts.sliceStaker` in `addresses.json`
  records it with the Staker's address,
  `0x6A050D4D492735F8CDec62fdB118FDbeA59daAff`, and init-code hash. A chain is
  admitted only once the Staker is deployed, approved and staked there.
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

## How the wallet reads and uses these contracts

Everything the wallet decides about an account comes from the chain's current
state, read through the contracts' own views with a fixed number of calls. It
queries no event log, and chains need not share a history or nonces.

- **What is live.** Kernel's `validationInfo` says whether a permission is
  installed, with which signer and policies. A module's own storage for a
  permission Kernel no longer holds gives no authority and is ignored (see
  [A permission id is installed once](#a-permission-id-is-installed-once)).
- **The recovery method.** Its permission id commits to the call rules, the
  timelock settings and `WeightedSigner`'s install data: the guardians, their
  weights, the threshold, and as its salt a generation from 0 to 7, the number
  of the setup of that exact configuration. An account is created with
  generation 0, and a method that returns installs under its next one, so its
  configuration hash changes too and no earlier approval holds.
  Nothing lists an account's permissions, so each read asks about all eight
  generations in one call per chain. Setting a method up reads
  `validationInfo`, `ScopedCallPolicy.status`, `TimelockPolicy.timelockConfig` and
  `WeightedSigner.weightedStorage` to find a generation the account
  holds or never used. Recovering reads `validationInfo`, `timelockConfig` and
  `WeightedSigner.configurationHash`, the keccak of the install data, which
  only the exact guardians, weights, threshold and generation match.
- **A recovery request.** Kernel's nonce for a permission has a 2-byte key
  that only separates EntryPoint sequences. A request takes a key from 1 to
  65,535 that `EntryPoint.getNonce` shows unused on every chain, and signs
  its two operations in Kernel's replayable mode, which leaves the chain id
  out of the signed hash: the account's `createProposal` at sequence 0 and
  the root rotation it proposes at sequence 1. One guardian signature for
  each therefore serves every chain that holds the method under the same id,
  whatever each chain ran before. A chain that holds it under another
  generation takes a request of its own. A chain whose recovery is other
  guardians is left alone: nothing gives one chain's guardians authority on
  another.
- **Stopping a request.** The account calls `EntryPoint.incrementNonce` twice
  on the request's key, so the sequence passes 1 on every chain whether or
  not the proposal reached it and neither signed operation can validate
  again, and `TimelockPolicy.cancelProposal` where a proposal is pending.
- **The account's own changes** (a passkey added or removed, recovery set or
  removed) are replayable operations of the root, signed by any of its owners.
  The ID registry keeps their signed bytes so they can be sent to a chain that
  has not run them. The registry mirrors no onchain state and cannot
  forge an operation: each chain validates what it runs, at the nonce the
  signature covers.

## Logs for Slice's indexer

The wallet itself reads chain state, never logs. Slice's indexer
(`packages/indexer`) answers what apps would otherwise read on every view, from
the logs of Slice's own modules: one address per chain each, so a chain's
subscription filters by address and no other contract's logs reach it. Kernel,
EntryPoint and ZeroDev's modules are shared with every Kernel account and are
not indexed.

- **Only wallet accounts log.** A module logs for an address only when it has
  the code KernelFactory deploys every account with, Solady's ERC-1967 proxy
  (`src/utils/SliceAccount.sol`: one `EXTCODEHASH` of an address already in the
  call). KernelFactory creates the proxy before it initializes the account, so
  an account's creation logs too. A key or any other contract still uses a
  module for itself, and logs nothing.
- **Only Kernel accounts are indexed.** The proxy keeps its implementation in
  storage, so any contract can copy its code. The indexer reads each address's
  implementation once, at its first log, and indexes only Kernel v4 accounts.
- **What logs.** The root (`WeightedValidator`: owners, weights, threshold,
  configuration hash), every permission with call rules (`ScopedCallPolicy`:
  app grants, store management, checkout, recovery), recovery proposals
  (`TimelockPolicy`), and the configuration of `WeightedSigner`,
  `DomainSignaturePolicy`, `GrantSignaturePolicy`, `SpendingLimitHook` (each
  spend too), `ParentExecutor` and `GasPolicy`. Each records its deployment
  block in the manifest, where the indexer starts.
- **What doesn't.** Kernel's and EntryPoint's state (install and operation
  nonces, code), ZeroDev's modules (`WebAuthnSigner`, `RateLimitPolicy`,
  `TimestampPolicy`) and a checkout or store-management key's session key
  and co-signer (`CosignedSessionSigner`'s `configuration`, read once when
  Slice activates the grant) stay chain reads. `ScopedCallPolicy` logs the
  same permission's install and removal.
- **The indexer's tests run this build.** `packages/indexer/tests/artifacts`
  holds the code of every logging module above and of the two drivers that play
  Kernel's part on a local chain (`test/utils/TimelockOperationDriver.sol`,
  `test/utils/ScopedHookCheckDriver.sol`); `test/Deployments/IndexerArtifacts.t.sol`
  fails until a changed contract's artifact is refreshed from `out/`.

## App grants sign no messages

Kernel answers ERC-1271 for any installed permission: it asks each of the
permission's policies (`checkSignaturePolicy`), then its signer, and the
signature is valid when all of them agree. The call-rule policy,
`TimestampPolicy` and `RateLimitPolicy` agree to every signature.

Every app grant therefore ends with `DenySignaturePolicy`. The policy passes
every user operation and refuses every signature, so the grant's key still
runs the grant's calls and signs no message. `@slicekit/wallet` refuses to
build an app grant without it (`assertWalletPermissionSignsNoMessages`).

- **The contract.** `src/policies/DenySignaturePolicy.sol` is PR #61's
  `SudoPolicy` with the signature answer inverted, on PR #61's unmodified
  `PolicyBase`, under salt `slice.kernel.deny-signature-policy.v1`. It keeps no
  state and takes no configuration: its address among a permission's policies,
  which Kernel reports (`validationInfo`), is the whole of what it does.
- **Why not an upstream policy.** None refuses every signature and nothing
  else:
  - PR #61's `CallerPolicy`, the allowlist of who may ask for a signature,
    refuses an empty list at install (`EmptyCallers`), so it always allows
    someone. Since `a868ce8b` it also stores its list in an array whose
    elements lie outside the account's associated storage, which a bundler
    refuses in the operation that installs a grant.
  - PR #61's `ThrottlePolicy`, `RateLimitPolicy` and `GasPolicy` refuse
    signatures because they are budgets. The first two read `block.timestamp`
    during validation. `GasPolicy` would put a gas budget on every grant; the
    permissions that carry `SpendingLimitHook` hold it for that budget.
  - The 2024 `SignaturePolicy` accepts an empty list, which upstream removed
    when it became `CallerPolicy`. Its "nobody" is configuration the chain
    cannot show: the list is a mapping with nothing to read back, so a
    permission holding it with a caller listed looks the same as one without.
- **Explicit message consent.** Token permits, offchain orders and account
  logins use the root's approval: the account's passkeys, the root's owners,
  retain that authority. Recovery
  (`TimelockPolicy`), checkout and store management (`CosignedSessionSigner`)
  already refuse ERC-1271 themselves; `SlicerRegistryHook` checks store
  management's executions only.
- **Request authentication.** An ERC-8128 session still signs delegated HTTP
  requests with its own key; it does not need to sign arbitrary messages as the
  account through ERC-1271.
- **Verification.** `test/DenySignaturePolicy/DenySignaturePolicyKernel.t.sol` runs the
  grant through Kernel v4 and EntryPoint v0.9 against the same grant without
  the policy: every form Kernel takes a signature in is refused (personal,
  typed and chain-agnostic, each also inside ERC-6492), the root's passkeys
  sign as before, and the policy adds about 7,900 gas to an operation
  and about 35,500 to the operation that installs a grant.

## Deploying to a chain

In this order, on every supported chain:

1. **Slice's multisig**, at its one address. It must exist before the Staker:
   the Staker's CREATE2 address depends on its owner. Record it as
   `contracts.sliceStaker.owner`.
2. **The Kernel release and ZeroDev's modules**: `KernelUUPS`,
   `KernelImmutableECDSA`, then `KernelFactory`, and each module in
   `deployments/zerodev-modules.json`, each by sending salt zero followed by
   its manifest `init_code` to the CREATE2 deployer. EntryPoint v0.9 must
   already be there. ZeroDev deployed all of them on the supported chains.
3. **The Slice Staker** (`bun run deploy:wallet-contracts` from the repository
   root does this before step 4): deploy it, then have the multisig call
   `approveFactory(KernelFactory, true)` and `stake(EntryPoint v0.9, delay)`
   with at least the chain policy's `sliceStaker.minimumStakeWei`, for at least
   its `minimumUnstakeDelaySec` (never under a day). Commit the recorded
   `deployments/addresses.json` and the regenerated chain manifest, then rerun
   the command to record the observed owner, approval and stake;
   `verify:chains` checks them on the chain.
4. **The Slice contracts**: `bun run deploy:wallet-contracts` deploys the ones
   missing on each chain (the weighted-owner modules and the co-signed session
   signer included; `SlicerRegistryHook` and the co-signed session signer on
   Base only)
   and records their runtime hashes, and those of ZeroDev's modules. A contract
   that doesn't belong on a chain records none there, whatever is deployed at
   its address.
   - **Before anything:** it reinstalls the dependencies from `soldeer.lock`,
     and refuses to go on while the wallet package, its scripts or the chain
     policy have uncommitted changes, or while any address the build gives
     differs from `deployments/addresses.json` (rerun with `--generate-only`
     and commit the result). `--dry-run` runs the same checks and prints the
     plan.
   - **Secrets stay off the command line:** the deployer signs from a Foundry
     keystore named by `DEPLOYER_ACCOUNT` (create it with
     `cast wallet import <name> --interactive`; `ETH_PASSWORD`, the path of a
     file holding the keystore password, or a prompt unlocks it), and the RPC
     URL and `ETHERSCAN_API_KEY` reach Foundry through its environment.
   - Before sending anything on a chain it checks that the deployer can cover
     each transaction's gas limit times its maximum fee, and stops otherwise.
   - Once every chain is recorded, it verifies every contract it owns, the
     Staker included, on each chain's explorer and on Sourcify, and fails while
     any isn't. Each chain's `explorerVerified` in `deployments/addresses.json`
     records the addresses each verifier has verified; a contract's CREATE2
     address changes with its code, so a rerun skips those and asks neither
     verifier again. A verifier that refuses for too many requests gets one,
     two, then four minutes before the next attempt. Commit the recorded
     `deployments/addresses.json` and the regenerated chain manifest before
     rerunning it.

A chain is admitted only with all of it recorded: `chainAdmission.ts` in
`@slicekit/wallet` requires the runtime of every contract the SDK relies on
(`WeightedValidator`, `ScopedCallPolicy` and, for checkout and store
management, `CosignedSessionSigner` among them), the Staker's runtime code, its recorded
owner, `KernelFactory` approved and the stake, and `verify:chains` (weekly in
CI) checks them on the chain.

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

Foundry tests run every module on Kernel v4 through EntryPoint v0.9
`handleOps`. Local Alto 0.0.21 fixtures run with safe mode disabled: its strict
validator cannot decode EntryPoint v0.9's `DelegateAndRevert` simulation
results, so those fixtures do not prove a bundler's ERC-7562 acceptance. The
tests check the rules themselves instead, on the opcodes a validation executes
(`test/utils/Erc7562Trace.sol`): every storage slot a module reads or writes
must be associated with the account, and no module may read the environment.

- `test/AppGrant/AppPermissionErc7562.t.sol` holds an app grant to that for
  its install by the grant's first operation (Kernel's enable mode), its
  install at account creation, and a later operation.
- `test/TimelockPolicy/TimelockPolicyKernel.t.sol` does the same for the
  recovery method's install, both ways.
- `test/SlicerRegistryHook/SlicerRegistryHookKernel.t.sol` does it for a
  store-management operation: its validation runs no code of the hook, the
  Slicer or SliceCore.
- `ScopedCallPolicy` stores a call rule in consecutive slots from one associated
  slot. A rule stays associated while it fits 127 words, so the policy refuses a
  larger one at install, as `@slicekit/wallet` does before it
  (`normalizeWalletPolicyDescriptor`): the tests show a rule at that bound and the
  largest the SDK admits inside the range, and the next sizes refused.

`foundry.toml` pins the EVM version to `osaka`, so builds don't follow the
compiler's default and the tests have its P-256 precompile, which every
supported chain provides at `0x100`. `test/Deployments/Opcodes.t.sol` keeps every
contract Slice deploys to Cancun's opcodes, which all of them run.

Forge records opcodes only when it traces, so `foundry.toml` sets verbosity 3.
Run at a lower one (`forge test -vv`), those tests skip themselves.

## License

The Solidity project is available under the [MIT License](./LICENSE). The
TypeScript package retains its Apache-2.0-or-MIT dual license.
