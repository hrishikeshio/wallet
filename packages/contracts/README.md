# Slice Wallet Contracts

> [!WARNING]
> **Not for production use yet.** These contracts haven't been audited, and
> leanSPHINCS, the post-quantum signature scheme `LeanSphincsVerifier` checks,
> isn't final: its parameters, and with them its keys and signatures, may still
> change. Until an audited release, don't hold funds in accounts that rely on
> them, and don't depend on their addresses, which change with every revision.

The onchain enforcement layer of Slice Wallet. This project contains the
Slice-owned Kernel v4 modules, the ERC-7913 verifiers they check keys with (one
of them, `LeanSphincsVerifier`, for anyone's use), the revocation registry and
the ERC-8395 grant verifier; the vendored sources of the ZeroDev modules the
wallets use from ZeroDev's own deployments; their deployment facts; and the
tests and scripts needed to reproduce them.

## Scope

Every Slice contract below has one CREATE2 address, the same on every chain
(`deployments/addresses.json`). Each chain's `runtimeCodeHashes` there records
which are deployed on it, null where one isn't yet. `CosignedSessionSigner` and
`SlicerRegistryHook` belong on Base alone, every other contract on every
supported chain.

### Account modules

- `WeightedValidator` and `WeightedSigner`: the account's owners
  (`WeightedValidator`, the root) and each permission's signers
  (`WeightedSigner`, per permission id and account), counted by weight against
  a threshold. See [Weighted owners and signers](#weighted-owners-and-signers).
- `TimelockPolicy`: delayed, guardian-cancellable recovery proposals and
  execution windows. It is kernel-7579-plugins PR #61's TimelockPolicy, adapted
  as its header lists.
- `CosignedSessionSigner`: the fixed 2-of-2 signer of Faster checkout and
  store-management keys, combining a P-256 session key with Slice's ECDSA
  policy co-signer, whose approval of each operation carries a deadline
  returned as `validUntil`. It refuses every ERC-1271 signature, and a
  permission id Kernel can't reach (see
  [Install and changes](#install-and-changes)).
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
- `GasPolicy`: PR #61's policy, adapted as its header lists. Each operation the
  account pays for has its maximum cost (every gas limit, the paymaster's
  included, at its maximum fee: what EntryPoint may take from the account)
  taken from a budget set at install, and an operation above what is left fails
  validation. With period zero the budget covers the permission's life and
  doesn't refill: a permission that needs more comes back under a new id. With a
  period, the budget is each period's: the operation names its period
  (`block.timestamp / period`) in nonce bytes 6 to 11, after Kernel's mode,
  type and permission id, and EntryPoint takes it only within that period. An
  operation a paymaster pays costs the budget nothing, unless the policy
  requires a paymaster (optionally a named one): then every operation names it
  and is charged. Install data is `abi.encode(uint128 allowed, bool
  enforcePaymaster, address allowedPaymaster, uint48 period)`. It refuses every
  signature.
  - Size budgets on gas limits times maximum fee: that is what each operation
    the account pays is charged (every operation, when a paymaster is
    required), and it is well above what operations usually cost.
  - A permission meant to be sponsored names its sponsor.
- `DomainSignaturePolicy`: expiring ERC-1271 authority for selected EIP-712
  domains, checked by reconstructing Kernel's nested ERC-7739 digest. It
  refuses operations and authorizes every message type within an allowed domain.
  Install data is `abi.encode(uint48 validUntil, SignatureDomain[] domains)`, at
  most 8 domains, each bound to the chain it is installed on, and a signature's
  slot is `abi.encode(domainIndex, nestedTypeHash, contentsHash, replayable)`.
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
  the longest session (`validUntil - validAfter`, at most `maxSessionSeconds`; zero leaves only the permission's expiry); the longest request window
  (`maxRequestValiditySeconds`, at least 1, as grant verifiers require); and how
  far a grant may be passed on (`maxRemainingDelegations`). A grant ends after it
  starts, never outlives the permission, and holds every value to its EIP-712
  type. Limits change only by replacing the permission. A malformed slot fails
  like a wrong signature. The policy limits nothing else in a grant (its
  delegate, profile or required components). The policy
  slot carries the grant's EIP-712 words, strings as their hashes, and the policy
  rebuilds `DelegationVerifier.hashGrantStruct` from them, so the digest checked
  commits to every value it limits. It refuses other message types and every
  operation. A grant's ERC-1271 envelope grows by about 450 bytes (1,345 bytes
  with one audience, against 897 for a domain-only one).
- `DenySignaturePolicy`: passes every user operation and refuses every
  ERC-1271 signature, with no state and no configuration. See
  [App grants sign no messages](#app-grants-sign-no-messages).
- `ParentExecutor`: the configured parent executes through a child's installed
  executor, including changes to the child's owners. Install data is
  `abi.encode(parent, generation)`: zero in a creation configuration, otherwise
  the child's current generation (`generation(child)`). Every uninstall moves it
  to a hash of the chain, the child and the previous generation. Removing a
  parent link deploys the child and uninstalls the link on every supported chain.

### Key verifiers

Every key other than an Ethereum wallet is checked by an ERC-7913 verifier
contract: the weighted modules call its `verify(key, hash, signature)`, which
answers `0x024ad318` for a valid signature. No verifier holds state or has an
owner, and a key or signature it can't read is refused, never reverted on.

- `P256KeyVerifier`: P-256 keys, a passkey's and a browser's alike, so one key
  is one member whichever way it signs.
  - A key is `x(32) y(32)`, a point on the curve.
  - A 64-byte signature is a browser key's: `r s` over SHA-256 of the hash, as
    WebCrypto signs.
  - A longer one is a passkey's, with user verification required:
    `r(32) s(32) authenticatorData length(2) authenticatorData`, then the client
    data after its challenge. The verifier rebuilds the JSON from
    `{"type":"webauthn.get","challenge":"` and the hash in base64url, so a
    passkey signature carries only the rest, which keeps counterfactual
    sign-in proofs small. A passkey's own signed message is never 32 bytes, so
    neither form passes for the other.
  - In both forms `s` is at most n/2, as Solady's P-256 check refuses a higher
    one: a signer's high `s` is sent as `n - s`.
- `LeanSphincsVerifier`: the ERC-7913 verifier of leanSPHINCS keys, for any
  account or contract to use as is. It has no state and no owner, answers the
  same on every chain, and is deployed by `script/DeployLeanSphincsVerifier.s.sol`
  through the canonical CREATE2 deployer with the salt
  `keccak256("leansphincs.verifier")`, so it has the same address everywhere; the
  build settings are pinned in `foundry.toml`. A key is `PK.seed(16) ‖ PK.root(16)`
  and a signature 7,740 bytes over a 32-byte hash, with the parameters of Ethereum's
  specification at the commit its header names; other parameters would be another
  contract at another address. A key or signature of any other length is refused,
  never reverted on. It costs about 140,000 gas a signature; `LeanSphincs.sol`
  calls it from any contract, and as a member of a weighted configuration a
  leanSPHINCS signer is the verifier's address followed by the 32-byte key. Its
  address, scheme, usage and tests are in
  [`src/verifiers/README.md`](./src/verifiers/README.md).
- `CompositeKeyVerifier`: keys made of member keys, a threshold of which must
  sign, such as a device's passkey and its leanSPHINCS key, both required.
  - A key is `threshold(1) ‖ count(1) ‖ count × (length(2) ‖ member) ‖ salt`,
    the salt being whatever bytes follow the members. A member is an Ethereum
    address, checked by `ecrecover`, or a verifier's address followed by its
    key, which may be another composite key.
  - A signature is, for each member that signs, `index(1) ‖ length(2) ‖
    signature`, in ascending index order, exactly the threshold of them.
  - Members sign the EIP-712 hash of `CompositeKeyApproval(bytes32 hash)` under
    the domain `CompositeKeyVerifier`, version `1`, the verifier's address and
    no chain id, so a wallet can sign it as typed data and an approval counts
    only under this verifier. It doesn't name the key, so a passkey can sign
    before anyone knows which device it is; the same members' approval counts
    under every composite key that holds them. A salt or another member order
    gives the same members another id, which a root can add after removing the
    first. A member shorter than an address, or the zero address, makes
    the key refused.
  - It calls only the verifiers its key names, in the key's order, and stops at
    the first member that fails.

A key's id commits to its verifier's address, so a key that acts on several
chains needs its verifier at the same address on each; where the verifier has
no code, the key's approvals are refused. A new kind of key takes a new
verifier at one address everywhere, and an account adds its keys' ids with
`addOwner`: no module changes
(`test/LeanSphincs/LeanSphincsKernel.t.sol`,
`test_aNewVerifierReplacesTheOldOneWithoutANewAccount`).

### Supporting contracts

- `AuthorizationRevocationRegistry`: issuer-scoped revocation IDs and monotonic
  epochs for ERC-8128 delegation profiles.
- `Erc6492BootstrapFactory`: decompression and forwarding of pinned Kernel v4
  deployment calldata during counterfactual signature verification, alone or
  followed by one call to the account (`deployAndCall`). Stateless, and its
  calls carry no authority.
- `DelegationVerifier`: stateless verification of ERC-8395 grant proofs, with
  its own notes in [`src/verification/README.md`](./src/verification/README.md).

### Deploy scripts

`script/DeploySliceWalletContracts.s.sol` deploys every Slice contract above
(see [Deploying to a chain](#deploying-to-a-chain)). Each script sends the salt
and init code to the canonical CREATE2 deployer itself, since Forge doesn't
route a salted `new` through it on every chain. The revocation registry,
`SlicerRegistryHook`, `TimelockPolicy`, `DelegationVerifier` and
`LeanSphincsVerifier` also have scripts of their own; the last two refuse an
address that holds other code. A CREATE2 address fixes the init code, and
`scripts/deploy-wallet-contracts.sh` records the runtime hash it finds at each
address.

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

The weighted modules read a malformed or unknown approval of a message as a wrong
signature, so Kernel goes on to its replayable ERC-7739 attempt. An operation
whose approvals before the last are out of order, carry no weight or fail their
check reverts its validation instead. A replayable
approval counts exactly where the hash it signs is the chain's: for `WeightedSigner`,
the configuration hash of byte-identical install data; for `WeightedValidator`, the
install hash of byte-identical install data and the same rekeying calls since, its
signer an owner there. A chain holding another configuration needs its own approvals.

The project also builds and deploys Slice's Kernel Staker
(`script/DeploySliceStaker.s.sol`): upstream Kernel's `Staker`, vendored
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

It does not own Kernel, EntryPoint or the P-256 verifiers `P256KeyVerifier`
falls back to where a chain lacks the precompile (`p256Verifier`,
`soladyP256Verifier`). Slice Wallet pins those deployments and runtime hashes in
the manifest, while the source remains upstream.

## Weighted owners and signers

`WeightedValidator` (the root) and `WeightedSigner` (each permission's signers)
keep PR #61's weighted aggregation and linked lists of members, with the
changes their headers list. They count weights and check only an Ethereum
wallet's signature themselves; every other key's is checked by the verifier its
signer names (see [Key verifiers](#key-verifiers)), so a new kind of key takes a
new verifier and never a new module. The wire format is also documented in
[`WeightedThresholdBase.sol`](./src/base/WeightedThresholdBase.sol).

### Members

- A member is an Ethereum wallet, by its address, or a key, by its id: the low
  20 bytes of `keccak256(verifier ‖ key)`. A contract account can be a member
  only through a verifier.
- A member that needs several keys to sign is one composite key
  (`CompositeKeyVerifier`). Slice ID makes each device one owner, the 2 of 2 of
  its passkey and its leanSPHINCS key, so neither kind of key acts alone however
  many devices an account holds; people with several devices nest the same way
  (`test/LeanSphincs/LeanSphincsKernel.t.sol`).
- A signature's approvals must reach the threshold, which is at most the
  members' total weight. A removal or a lower weight that would leave them
  below it is refused, and so is removing the root's last owner.
- A root holds at most 256 owners.
- `WeightedValidator.owners(owner, account)` and
  `WeightedSigner.signers(signer, id, account)` read a member's weight and the
  next in its list, and for an owner whether it was removed.

### Approvals

A signature is approvals one after another, in strictly ascending signer id.
Each starts with a kind byte:

- `0x00`, an Ethereum wallet: `r(32) s(32) v(1)`, a secp256k1 signature of the
  hash itself, with no message prefix. Its id is the address it recovers.
- `0x01`, a key: `signer length(2) signer signature length(2) signature`,
  lengths big-endian. The signer is a verifier's address followed by the key,
  so it is longer than 20 bytes.

A module calls a key's verifier only once the key's id holds weight. No code, a
revert, any answer but `0x024ad318`, or running out of gas counts as a wrong
signature.

Each approval signs an EIP-712 hash under the module's domain: its name
(`WeightedValidator` or `WeightedSigner`), version `0.0.1` and address, with the
chain id except in Kernel's replayable mode.

- **Operations.** The approvals before the last sign
  `Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 installHash)`,
  with id zero for the root (`WeightedSigner` signs the permission id and its
  `configurationHash`). They cover the operation's account, calls and nonce. The
  last signs `WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)`,
  which covers the whole operation, its fees included, so the last approver
  chooses the fees.
- **Messages.** Every approval signs `WeightedMessage(bytes32 hash,bytes32 installHash)`,
  or `WeightedMessage(bytes32 id,bytes32 hash,bytes32 configurationHash)` for
  `WeightedSigner`, without the chain id, over the hash Kernel passes. The
  signature ends with the approval that reaches the threshold.
- **Several operations.** One `WeightedValidator` approval can cover several
  operations, such as the same change on several chains, through two Merkle
  roots: `0xff ‖ root(32) ‖ count(1) ‖ count × node(32) ‖ proposalRoot(32) ‖
  count(1) ‖ count × node(32) ‖ approvals`, pairs hashed in sorted order. The
  last approval signs `WeightedUserOperations(bytes32 root)` over the
  operations' final hashes, the others `WeightedProposals(bytes32 root)` over
  their proposal hashes, both without the chain id.

### Install and changes

Install data is `abi.encode(address[] members, uint24[] weights, uint24 threshold,
bytes32 salt)`, and only its canonical encoding installs.

Every approval signs, in place of upstream's configuration epoch, a hash of the
configuration: `WeightedSigner`'s `configurationHash`, the keccak of its install
data, and `WeightedValidator`'s install hash (`installHash(account)`), the
keccak of the root's last install data, then that hashed with each call that
set the threshold or raised a weight. Installing other data, even the same members
under a new salt, voids every earlier approval, while every chain that installed
the same data accepts the same approvals however it got there. Reinstalling
byte-identical data keeps approvals: whoever installs picks a new salt for each
install.

The account changes its root's owners one at a time, calling `addOwner`,
`removeOwner`, `setWeight` and `setThreshold` itself. Adding and removing an
owner and lowering a weight keep the install hash, so the other owners'
approvals stand; setting the threshold or raising a weight rekeys it, voiding
every earlier approval. A
removed owner's id is never added or installed back. A composite key's members
under another id are another owner, and the approvals they signed under the
same install hash count for it.
`WeightedValidator.configurationHash` follows every change, the same on every
chain that applies the same changes in the same order. `WeightedSigner` has no
member changes: its signers change only by a new install.

Uninstalling an empty configuration is a no-op, so recovery's fixed
`[onUninstall, onInstall]` batch also restores a root left empty.
`WeightedSigner` also answers ERC-7579 stateless validation: the caller passes
`abi.encode(signers, weights, threshold)`, and approvals sign the given
hash as is. `WeightedSigner` and `CosignedSessionSigner` refuse an id Kernel
can't reach: Kernel passes `bytes32(bytes4 permissionId)`, so an id with any of
its low 28 bytes set is refused.

### Events

Each install emits its members and weights (`OwnerAdded` on
`WeightedValidator`, `SignerAdded` on `WeightedSigner`, with the permission id),
then `ConfigurationInstalled` with its hash, threshold and total weight. A removal emits its members' events (`OwnerRemoved`, `SignerRemoved`),
then `ConfigurationRemoved` with the hash it removes. `addOwner` and `setWeight`
emit `OwnerAdded`, `removeOwner` emits `OwnerRemoved` and `setThreshold`
neither; each change then emits `ConfigurationInstalled` with the new state.

## Upstream source pins

- Kernel v4 is pinned to `zerodevapp/kernel` commit
  `437075d6fa371e123825a321f78f97c1161f84ac`, the head of PR #156 on
  `c960b42` (PR #152). The vendored `Staker`, types and interfaces come from
  that commit.
- ERC-4337 interfaces are pinned to the Account Abstraction 0.9 dependency at
  commit `b36a1ed52ae00da6f8a4c8d50181e2877e4fa410` (`v0.9.0`), exactly as
  selected by that Kernel commit.
- ZeroDev's plugin modules are pinned to `zerodevapp/kernel-7579-plugins`
  commit `a868ce8b83ec7022bed7e959453a17a12b2d4c4d` (PR #61), and
  RateLimitPolicy and TimestampPolicy to commit
  `00746ff559ada1c730d0a860287c3f3b0dec31e4`, with the Kernel v3.1 SDK base
  at `zerodevapp/kernel` commit `379417c7d4932537ec0781fe83d97239244bd11a`,
  which RateLimitPolicy's project pins. TimestampPolicy's
  project pins a later commit of that branch (`49842d56`) and compiles to the
  same bytecode on either. ZeroDev validated PR #61 against Kernel `a836274`;
  the Kernel v4 tests here run every module on `437075d` through EntryPoint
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

Checked against GitHub on 2026-10-11, and Kernel on 2026-12-05:

- **Kernel.** `437075d` is the head of PR #156, an open draft against `dev`
  that aligns Kernel with the EntryPoint v0.9.0 release: a validity window is
  in block numbers when both bounds have the mode bit set, as EntryPoint
  decides it. `dev` and `release/v4` are still at `c960b42`, the commit the
  `v4.0` tag names (released 2026-10-05).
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

`ScopedCallPolicy`, `DomainSignaturePolicy`, `GrantSignaturePolicy`, `TimestampPolicy`,
`RateLimitPolicy` and `GasPolicy` take an install only for an id the account has never
installed, and mark an id removed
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
configuration behind in PR #61's `WebAuthnSigner`, in `WeightedSigner`,
`CosignedSessionSigner`, `TimelockPolicy`, `SpendingLimitHook` and
`SlicerRegistryHook`, which refuse an install over it. That configuration belongs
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
- **The account's own changes** (a device's keys added or removed, recovery set
  or removed) are replayable operations of the root, approved by owners that
  reach its threshold (in Slice ID, one device: its passkey and its leanSPHINCS
  key as one composite key).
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
  logins use the root's approval: the root's owners (in Slice ID, a device's
  passkey and leanSPHINCS key together) retain that authority. Recovery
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
2. **ZeroDev's modules**: each module in `deployments/zerodev-modules.json`,
   by sending salt zero followed by its manifest `init_code` to the CREATE2
   deployer. EntryPoint v0.9 and the P-256 verifiers the manifest records
   (`p256Verifier`, `soladyP256Verifier`) must already be there. ZeroDev
   deployed all of them on the supported chains.
3. **The Kernel release** (`bun run deploy:wallet-contracts` from the
   repository root does steps 3 to 5, in order): `KernelUUPS`,
   `KernelImmutableECDSA`, then `KernelFactory`, where missing, each by
   sending salt zero followed by its `init_code` in
   `deployments/kernel-v0.4.0.json` to the CREATE2 deployer
   (`script/DeployKernelRelease.s.sol`), then their runtime hashes are
   recorded.
4. **The Slice Staker**: deploy it, then have the multisig call
   `approveFactory(KernelFactory, true)` and `stake(EntryPoint v0.9, delay)`
   with at least the chain policy's `sliceStaker.minimumStakeWei`, for at least
   its `minimumUnstakeDelaySec` (never under a day). The command prints, per
   chain, the calls the multisig still has to send, a new `KernelFactory`'s
   approval included, and the `bun safe:propose` command that queues them.
   Commit the recorded `deployments/addresses.json` and the regenerated chain
   manifest, then rerun the command to record the observed owner, approval and
   stake; `verify:chains` checks them on the chain.
5. **The Slice contracts**: `bun run deploy:wallet-contracts` deploys the ones
   missing on each chain (the weighted-owner modules, their key verifiers and
   the co-signed session signer included; `SlicerRegistryHook` and the
   co-signed session signer on Base only)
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
   - Once every chain is recorded, it verifies every contract it builds, the
     Staker included (the Kernel release is built from upstream's tree), on
     each chain's explorer and on Sourcify, and fails while
     any isn't. Each chain's `explorerVerified` in `deployments/addresses.json`
     records the addresses each verifier has verified; a contract's CREATE2
     address changes with its code, so a rerun skips those and asks neither
     verifier again. A verifier that refuses for too many requests gets one,
     two, then four minutes before the next attempt. Commit the recorded
     `deployments/addresses.json` and the regenerated chain manifest before
     rerunning it.

A chain is admitted only with all of it recorded: `chainAdmission.ts` in
`@slicekit/wallet` requires the runtime of every contract the SDK relies on
(`WeightedValidator`, `WeightedSigner`, `P256KeyVerifier`,
`LeanSphincsVerifier`, `ScopedCallPolicy` and, for checkout and store
management, `CosignedSessionSigner` among them), both P-256 verifiers passing a
check signature, the Staker's runtime code, its recorded owner, `KernelFactory`
approved and the stake, and `verify:chains` (weekly in CI) checks them on the
chain. Where `LeanSphincsVerifier` is missing on a chain, anyone can deploy it
there from this directory, signing with a Foundry keystore:
`forge script script/DeployLeanSphincsVerifier.s.sol --rpc-url <url> --broadcast --account <keystore> --sender <address>`.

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
- `test/WeightedOwners/WeightedOwnersKernel.t.sol` does it for the root's
  creation and validation, and `test/LeanSphincs/LeanSphincsKernel.t.sol`
  shows both key verifiers read no storage.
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
Run at a lower one (`forge test -vv`), those tests skip themselves. It also
raises the test gas limit, so traces that hold the verifiers' calls fit.

## Audits

These contracts have been reviewed only internally so far. Each review was run
by Slice with AI auditors working in separate contexts, and every finding was
checked by a second model before it was recorded. Findings were fixed or are
tracked by Slice. No independent firm has audited the contracts yet.

| Date | Reviewed | Auditors, then verification |
|---|---|---|
| 2026-10-30 | The wallet SDK and contracts, and their Kernel v4 integration | GPT-6.1 Sol |
| 2026-11-12 | The Slice-owned contracts: TimelockPolicy, the weighted signer and recovery | Claude Opus 5.5, Claude Fable 5.2 |
| 2026-11-15 | Every wallet contract and deploy script, and the new weighted-owner contracts | GPT-6.1 Sol, GPT-6 Astra; Claude Opus 5.5, Claude Fable 5.2 |
| 2026-11-16 | This project as the weighted-owner contracts were frozen, and `GrantSignaturePolicy` | Claude Opus 5.5, Claude Fable 5.2; GPT-6.1 Sol, GPT-6 Astra |
| 2026-11-17 | Every Solidity file in `src/`, with the Kernel, EntryPoint and Solady code they rely on | GPT-6.1 and 6.2 Sol, GPT-6 and 6.2 Astra |
| 2026-11-18 and 19 | The whole wallet: these contracts and `@slicekit/wallet` | GPT-6.2 Sol, GPT-6.2 Astra; Claude Opus 5.5, Claude Fable 5.2 |
| 2026-11-20 | `SlicerRegistryHook` | GPT-6.2 Sol, GPT-6.2 Astra |
| 2026-11-22 | Passkeys as owners: `WeightedValidator` and its base contracts | GPT-6.2 Sol, GPT-6.2 Astra |
| 2026-11-23 | The whole wallet, in full: these contracts and `@slicekit/wallet` | Claude Opus 5.5, Claude Fable 5.2 |
| 2026-11-25 | `SpendingLimitHook` with Permit2, and `GasPolicy`'s periods | GPT-6.2 Sol, GPT-6.2 Astra |
| 2026-12-04 | The key verifiers: approval parsing and owner ids, `P256KeyVerifier`, `LeanSphincsVerifier` against its specification's vectors, and their deploy scripts | Claude Opus 5.5, Claude Fable 5.2 |

### An open call for audits

Anyone may review these contracts, and Slice welcomes it:

- Report a vulnerability privately to security@slice.so (see the repository's
  security policy), ideally with a Foundry test that shows it.
- Publish anything else openly: reviews, gas savings and formal proofs.
  `LeanSphincsVerifier` is meant for anyone's use, so reviews of it, and proofs
  that it matches leanVM's Lean statement of leanSPHINCS, are especially
  welcome.
- A review can name exactly what it covers: the sources at a commit,
  `foundry.toml` and `deployments/addresses.json` reproduce every address.

## License

The Solidity project is available under the [MIT License](./LICENSE). The
TypeScript package, `@slicekit/wallet`, keeps its MIT OR Apache-2.0 dual license.
