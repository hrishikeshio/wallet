# Slice Wallet Contracts

The onchain enforcement layer of Slice Wallet. This project contains
the Slice-owned Kernel modules, registry and account change log, the ZeroDev
modules Slice builds and deploys itself, their deployment facts, and the tests
and scripts needed to reproduce them.

## Scope

This project owns six deployed contracts:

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
- `AccountChangeLog`: one function, `record(uint256 nonce)`, which emits
  `AccountChanged(account, nonce)` with its caller as the account. It keeps no
  state and checks nothing. See [Account change log](#account-change-log).

It also deploys Slice's Kernel Staker: upstream Kernel's `Staker`, vendored
from the pinned commit without source changes, compiled with this project's
settings and constructed with Slice's owner (see [Slice Staker](#slice-staker)).

Every ZeroDev module the wallet uses is vendored here without source changes,
compiled with this project's settings and deployed by Slice under its own
CREATE2 salt (`slice.kernel.<module>.v1`), never taken from an earlier
deployment:

- From `zerodevapp/kernel-7579-plugins` PR #61 (the Trail of Bits remediation
  snapshot), in `src/kernel-7579-plugins/`: `WebAuthnValidator` (the root
  validator), `WebAuthnSigner`, `SudoPolicy` and `WeightedECDSASigner`.
- From the last kernel-7579-plugins master commit carrying them, in
  `src/kernel-7579-plugins-v3/`: `CallPolicy` (v0.0.4), `RateLimitPolicy`,
  `TimestampPolicy` and `SignaturePolicy`, which PR #61 drops or redesigns.
  They build on the Kernel v3.1 SDK base in `src/kernel-v3/`.
  `SignaturePolicy` keeps an app grant's key from signing messages for the
  account: see [App grants sign no messages](#app-grants-sign-no-messages).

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
  RateLimitPolicy, TimestampPolicy and SignaturePolicy to commit
  `00746ff559ada1c730d0a860287c3f3b0dec31e4`, with the Kernel v3.1 SDK base
  their projects pinned, `zerodevapp/kernel` commit
  `379417c7d4932537ec0781fe83d97239244bd11a`. ZeroDev validated PR #61 against
  Kernel `a836274`; the Kernel v4 tests here run every module on `c960b42`
  through EntryPoint v0.9 `handleOps`.
- `SlicerRegistryPolicy` and `WeightedP256Signer` build on the policy and
  signer bases of kernel-7579-plugins commit
  `332deed6eeef3d6279cde50aa1d51eff53728bd4`, adapted in `src/base/`.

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

## Account change log

Every change to what may sign for an account (adding or removing a device
passkey, changing the main passkey, setting, changing or removing recovery,
stopping a recovery, handing a recovered account's root to Slice ID) is one
user operation in Kernel's replayable mode, signed once for every chain by the
root or a device passkey. Its batch ends with the account's own call to
`AccountChangeLog.record`, carrying that operation's EntryPoint nonce (key and
sequence). The nonce is the same on every chain, so the calldata, and the one
signature over it, stay the same too.

The log exists so that every change shows at one Slice address. Most changes
already emit from a Slice-deployed module (`WebAuthnRegistered`,
`GuardianAdded`/`GuardianRemoved`, the timelock's events), but two do not:
removing a device (`WebAuthnSigner.onUninstall` and `SudoPolicy` emit nothing)
and stopping a recovery on a chain its proposal never reached, where the
account only calls `EntryPoint.incrementNonce`.
`test/AccountChangeLog/AccountChangeLogKernel.t.sol` runs both through Kernel
v4 and EntryPoint v0.9, and measures what the record adds to a change: about
7,000 gas where the batch grows by one call (5,777 of execution, 224 bytes of
calldata), about 8,900 where a single call becomes a batch of two.

- **The account calls it, nothing sits in front of EntryPoint.** EntryPoint
  v0.9 refuses `handleOps` from a contract, so a change cannot be routed
  through one; `msg.sender` of `record` is the account.
- **Recovery's own operations carry no record.** The guardians' proposal and
  its execution run under the recovery permission's CallPolicy, which allows
  `createProposal` and the root validator's rotation only, and the execution
  must be the proposal's calldata to the byte. TimelockPolicy's events name
  the account in both.
- **One rule in `@slicekit/wallet`.** A change the root or a device passkey
  signs is its calls followed by exactly one record of its own nonce. Slice's
  relay sends nothing else on those keys, and the reader of an account's
  history takes nothing else: an operation without its record, with another
  nonce's, or with any other call to the log makes that chain's history
  unreadable. No app permission may reach the log, by its address or by its
  selector under a wildcard target.

Two limits anyone reading the log has to allow for:

- **A change that reverts records nothing.** Its batch reverts as a whole, so
  the record does not run. The operation still uses its nonce, and only
  EntryPoint's own events show that it happened.
- **The log is what an account says, not proof.** `record` checks neither who
  calls it nor the nonce it is given, so whoever holds a key with full
  authority over an account can record any nonce under it, in any operation.
  A reader must match each event against the operation in its transaction:
  the same account, the same nonce, in that transaction's `handleOps`.

## App grants sign no messages

Kernel answers ERC-1271 for any installed permission: it asks each of the
permission's policies (`checkSignaturePolicy`), then its signer, and the
signature is valid when all of them agree (Trail of Bits' kernel-7579-plugins
finding 8). `CallPolicy`, `TimestampPolicy` and `RateLimitPolicy` agree to
every signature, so on those alone the session key of an app grant would sign
any message for the account, a token permit or an off-chain order, outside the
grant's call rules and its validity window, until the grant is revoked.

Every app grant therefore ends with `SignaturePolicy`, installed with no caller
listed. The policy passes every user operation of a live permission and
answers a signature request only for the callers listed at install: with none,
it refuses them all, whoever asks the account. The grant's key still runs the
grant's calls. `@slicekit/wallet` refuses to build an app grant without it
(`assertWalletPermissionSignsNoMessages`).

- **The contract.** `SignaturePolicy` is ZeroDev's
  `policies/signature-caller/src/SignaturePolicy.sol` at kernel-7579-plugins
  `00746ff5`, the commit `CallPolicy`, `RateLimitPolicy` and `TimestampPolicy`
  come from, vendored without source changes and deployed under salt
  `slice.kernel.signature-caller-policy.v1`. Its later revisions (`CallerPolicy`
  in PR #61) refuse an empty caller list at install, so they cannot say "no
  caller".
- **What it leaves alone.** The root passkey and device passkeys (`SudoPolicy`,
  root-equivalent by design) sign messages as before. Recovery
  (`TimelockPolicy`), store management (`SlicerRegistryPolicy`) and checkout
  (`WeightedP256Signer`) already refuse ERC-1271 themselves.
- **What the chain shows.** The policy keeps a flag per listed caller and no
  list, so a read shows that it is live for a permission, not that no caller
  is listed. The install the root approves fixes the list to none, and an id
  is installed once: no caller can be added later.
- **Cost.** `test/SignaturePolicy/SignaturePolicyKernel.t.sol` runs the grant
  through Kernel v4 and EntryPoint v0.9 against the same grant without the
  policy: about 10,200 gas more for each operation (9,938 of execution, 64
  bytes of calldata), and about 81,400 more for the operation that installs an
  account's first grant (79,338 of execution, 416 bytes of calldata), 64,400
  for a later one. When the root installs the first grant in its own operation
  instead, about 77,200 more.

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

The six Slice-owned contracts use the canonical Foundry CREATE2 deployer, so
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

## License

The Solidity project is available under the [MIT License](./LICENSE). The
TypeScript package retains its Apache-2.0-or-MIT dual license.
