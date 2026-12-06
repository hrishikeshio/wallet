# Slice Wallet Contracts

> [!WARNING]
> **Not for production use yet.** These contracts haven't been audited, and
> their addresses change with every revision. Until an audited release, don't
> hold funds in accounts that rely on them.

The onchain layer of Slice Wallet: the Slice-owned Kernel v4 modules, the
ERC-7913 verifiers they check keys with, the revocation registry and the
ERC-8395 grant verifier, the vendored sources of the upstream contracts the
wallets use, their deployment manifests, and the tests and scripts that
reproduce them. `@slicekit/wallet` generates its chain manifests from
`deployments/addresses.json`; its README describes how the wallet reads and
uses these contracts.

## Contracts

```mermaid
flowchart LR
  A(["Kernel v4 account"])
  A -->|root| WV[WeightedValidator]
  A -->|"permission × n"| P
  A -->|executor| PE[ParentExecutor]

  subgraph P[Permission]
    subgraph S["Signer · 1"]
      WS[WeightedSigner]
      CS[CosignedSessionSigner]
      WA[WebAuthnSigner]
    end
    subgraph PO["Policies · n"]
      SCP[ScopedCallPolicy]
      TSP[TimestampPolicy]
      TLP[TimelockPolicy]
      RLP[RateLimitPolicy]
      GP[GasPolicy]
      DSP[DomainSignaturePolicy]
      GSP[GrantSignaturePolicy]
      DNP[DenySignaturePolicy]
    end
    subgraph H["Hook · 0..1"]
      SLH[SpendingLimitHook]
      SRH[SlicerRegistryHook]
    end
    S ~~~ PO ~~~ H
  end

  WV --> M
  WS --> M
  subgraph M[Members]
    EOA["EOA · ecrecover"]
    P256[P256KeyVerifier]
    CKV["CompositeKeyVerifier · k of n"]
    V7913[ERC-7913 verifier]
  end

  classDef module fill:#ddf4ff,stroke:#54aeff,color:#0a3069
  classDef signer fill:#fbefff,stroke:#c297ff,color:#3e1f79
  classDef policy fill:#dafbe1,stroke:#4ac26b,color:#044f1e
  classDef hook fill:#fff8c5,stroke:#d4a72c,color:#4d2d00
  classDef key fill:#f6f8fa,stroke:#8c959f,color:#1f2328
  class WV,PE module
  class WS,CS,WA signer
  class SCP,TSP,TLP,RLP,GP,DSP,GSP,DNP policy
  class SLH,SRH hook
  class EOA,P256,CKV,V7913 key
```

### Configurations

```mermaid
flowchart TB
  subgraph single[Single owner]
    r1(["root · t=1"]) -->|1| k1[Passkey]
  end
  subgraph multisig["Multisig 2/3"]
    r2(["root · t=2"]) -->|1| e1[EOA]
    r2 -->|1| e2[EOA]
    r2 -->|1| e3[EOA]
  end
  subgraph weighted[Weighted]
    r3(["root · t=2"]) -->|2| e4[EOA]
    r3 -->|1| k2[Passkey]
    r3 -->|1| k3[Passkey]
  end
  subgraph composite[Composite keys]
    r4(["root · t=1"]) -->|1| c1["Device · 2/2"]
    r4 -->|1| c2["Device · 2/2"]
    c1 --> k4[Passkey]
    c1 --> q1[Post-quantum key]
    c2 --> k5[Passkey]
    c2 --> q2[Post-quantum key]
  end
  subgraph parent[Parent link]
    pa(["Parent account"]) -->|ParentExecutor| ch(["Child account"])
  end
  k1 ~~~ r4
  e2 ~~~ pa

  classDef module fill:#ddf4ff,stroke:#54aeff,color:#0a3069
  classDef key fill:#f6f8fa,stroke:#8c959f,color:#1f2328
  classDef composite fill:#fbefff,stroke:#c297ff,color:#3e1f79
  class r1,r2,r3,r4,pa,ch module
  class k1,k2,k3,k4,k5,e1,e2,e3,e4,q1,q2 key
  class c1,c2 composite
```

Permissions, optional modules in parentheses:

| Permission | Signer | Policies | Hook | UserOps | ERC-1271 |
|---|---|---|---|---|---|
| Scoped calls | `WebAuthnSigner`, `WeightedSigner` | `ScopedCallPolicy`, `TimestampPolicy`, `GasPolicy`, `DenySignaturePolicy`, (`RateLimitPolicy`) | (`SpendingLimitHook`) | call rules | — |
| Co-signed session | `CosignedSessionSigner` | `ScopedCallPolicy`, `TimestampPolicy` | (`SlicerRegistryHook`) | call rules, co-signed | — |
| Recovery | `WeightedSigner` | `ScopedCallPolicy`, `TimelockPolicy` | — | root rotation, after the delay | — |
| Typed data | any | `DomainSignaturePolicy` | — | — | listed EIP-712 domains |
| Sign-in | any | `GrantSignaturePolicy` | — | — | ERC-8395 grants within limits |

### Account modules

- `WeightedValidator` and `WeightedSigner`: the account's owners (the root)
  and each permission's signers, counted by weight against a threshold. See
  [Weighted owners and signers](#weighted-owners-and-signers).
- `TimelockPolicy`: delayed, guardian-cancellable recovery proposals and
  execution windows; kernel-7579-plugins PR #61's, adapted as its header lists.
- `CosignedSessionSigner`: the fixed 2-of-2 signer of checkout and
  store-management keys, a P-256 session key and Slice's ECDSA policy
  co-signer, whose approval of each operation carries a deadline returned as
  `validUntil`. It refuses every ERC-1271 signature.
- `ScopedCallPolicy`: the vendored call policy, adapted as its header lists to
  unwrap Kernel v4's `executeUserOp` prefix for permissions with scoped
  execution hooks. Selector zero authorizes only empty calldata, so a
  native-transfer rule can't reach a contract's fallback with data. No rule,
  a wildcard one included, may call the account itself or delegatecall. A rule
  over 127 words is refused at install, to stay in the account's associated
  storage. Installs emit the rules, removals the id.
- `SpendingLimitHook`: per-permission periodic budgets for native net outflow,
  direct ERC-20 transfers and Permit2 allowances. A listed token's `approve`
  may name only Permit2 (`increaseAllowance` and `decreaseAllowance` are
  refused), and each Permit2 `approve` of it is charged in full to the current
  period, must expire within it and can't be Permit2's unlimited amount, so a
  spender takes at most what the period granted. Only standard ERC-20
  semantics are supported: exclude fee-on-transfer and rebasing tokens. Gas,
  EntryPoint prefunding and paymaster fees are separate: compose the hook with
  explicit call rules, `GasPolicy` and `DenySignaturePolicy`. Installs emit
  the limits, removals the id, and each nonzero charge `Spent` with the
  period's running total.
- `SlicerRegistryHook`: a store-management permission's scoped execution hook.
  Its call rules let `_addCurrencies` and `release` reach any target; the hook
  runs them only on a canonical Slicer (one SliceCore registers under the
  `slicerId()` it reports) and refuses calls to the account, a Slicer's
  `multicall` and the four role functions. Kernel runs it in `executeUserOp`,
  before the calls, so the permission's validation reads no storage outside
  the account, and an operation it refuses is included and reverts. Its
  install and removal data is the Kernel hook id alone.
- `GasPolicy`: PR #61's policy, adapted as its header lists. Each operation
  the account pays for has its maximum cost (every gas limit, the paymaster's
  included, at its maximum fee) taken from a budget set at install, and one
  above what is left fails validation. With period zero the budget covers the
  permission's life; with a period, it is each period's, and the operation
  names its period (`block.timestamp / period`) in nonce bytes 6 to 11, which
  EntryPoint accepts only within that period. An operation a paymaster pays
  costs nothing, unless the policy requires a paymaster (optionally a named
  one): then every operation names it and is charged. Install data is
  `abi.encode(uint128 allowed, bool enforcePaymaster, address allowedPaymaster, uint48 period)`.
  It refuses every signature.
- `DomainSignaturePolicy`: expiring ERC-1271 authority for up to 8 EIP-712
  domains, each bound to the chain it is installed on, checked by rebuilding
  Kernel's nested ERC-7739 digest. It authorizes every message type within an
  allowed domain and refuses operations. Install data is
  `abi.encode(uint48 validUntil, SignatureDomain[] domains)`, and a
  signature's slot `abi.encode(domainIndex, nestedTypeHash, contentsHash, replayable)`;
  a malformed slot fails like a wrong signature.
- `GrantSignaturePolicy`: `DomainSignaturePolicy` fixed to the ERC-8395 grant
  domain (`DelegationVerifier`), for a sign-in owner that signs grants, and so
  creates sessions, within limits set at install (`GrantLimits`):
  - the audiences (websites) and scopes a grant may name, matched exactly, or
    any with `anyAudience` or `anyScope` and an empty list (a flag beside a
    list, or no audience, is refused); without `anyScope`, an empty scope list
    means sign-in only;
  - the longest session (`validUntil - validAfter`, at most
    `maxSessionSeconds`; zero leaves only the permission's expiry), the
    longest request window (`maxRequestValiditySeconds`, at least 1) and how
    far a grant may be passed on (`maxRemainingDelegations`).

  A grant ends after it starts and never outlives the permission. The slot
  carries the grant's EIP-712 words, strings as their hashes, from which the
  policy rebuilds `DelegationVerifier.hashGrantStruct`, so the digest checked
  commits to every value it limits; it limits nothing else. It refuses other
  message types and every operation, and its limits change only by replacing
  the permission.
- `DenySignaturePolicy`: passes every user operation and refuses every
  ERC-1271 signature, with no state and no configuration. See
  [App grants sign no messages](#app-grants-sign-no-messages).
- `ParentExecutor`: the configured parent executes through a child's installed
  executor, including changes to the child's owners. Install data is
  `abi.encode(parent, generation)`: zero in a creation configuration,
  otherwise the child's current `generation(child)`, which every uninstall
  moves to a hash of the chain, the child and the previous generation.

### Key verifiers

Every key other than an Ethereum wallet is checked by an ERC-7913 verifier:
the weighted modules call its `verify(key, hash, signature)`, which answers
`0x024ad318` for a valid signature. No verifier holds state or has an owner,
and a key or signature it can't read is refused, never reverted on.

- `P256KeyVerifier`: P-256 keys, a passkey's and a browser's alike, so one key
  is one member whichever way it signs.
  - A key is `x(32) y(32)`, a point on the curve.
  - A 64-byte signature is a browser key's: `r s` over SHA-256 of the hash, as
    WebCrypto signs.
  - A longer one is a passkey's, with user verification required:
    `r(32) s(32) authenticatorData length(2) authenticatorData`, then the
    client data after its challenge. The verifier rebuilds the JSON from
    `{"type":"webauthn.get","challenge":"` and the hash in base64url, which
    keeps counterfactual sign-in proofs small. A passkey's own signed message
    is never 32 bytes, so neither form passes for the other.
  - In both forms `s` is at most n/2: a signer's high `s` is sent as `n - s`.
- `LeanSphincsVerifier`: a reference verifier, not the final one. It verifies
  leanSPHINCS's testnet variant, and leanSPHINCS isn't final; once the final
  scheme lands, a new verifier for it replaces this one here. A key is
  `PK.seed(16) ‖ PK.root(16)` and a signature 7,740 bytes over a 32-byte hash,
  at about 140,000 gas. Its scheme, usage and tests are in
  [`src/verifiers/README.md`](./src/verifiers/README.md).
- `CompositeKeyVerifier`: keys made of member keys, a threshold of which must
  sign, such as a device's passkey and a post-quantum key, both required.
  - A key is `threshold(1) ‖ count(1) ‖ count × (length(2) ‖ member) ‖ salt`,
    the salt being whatever bytes follow the members. A member is an Ethereum
    address, checked by `ecrecover`, or a verifier's address followed by its
    key, which may be another composite key. A member shorter than an address,
    or the zero address, makes the key refused.
  - A signature is, for each member that signs, `index(1) ‖ length(2) ‖
    signature`, in ascending index order, exactly the threshold of them.
  - Members sign the EIP-712 hash of `CompositeKeyApproval(bytes32 hash)` under
    the domain `CompositeKeyVerifier`, version `1`, the verifier's address and
    no chain id. It doesn't name the key, so a passkey can sign before anyone
    knows which device it is, and the same members' approval counts under every
    composite key that holds them. A salt or another member order gives the
    same members another id.
  - It calls only the verifiers its key names, in order, and stops at the
    first member that fails.

A key's id commits to its verifier's address, so a key that acts on several
chains needs its verifier at the same address on each; where the verifier has
no code, the key's approvals are refused. A new kind of key takes a new
verifier, and an account adds its keys' ids with `addOwner`: no module changes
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

## Weighted owners and signers

`WeightedValidator` (the root) and `WeightedSigner` (each permission's signers)
keep PR #61's weighted aggregation and linked lists of members, with the
changes their headers list. They check an Ethereum wallet's signature
themselves and every other key's through the verifier its signer names, so a
new kind of key takes a new verifier, never a new module.
[`WeightedThresholdBase.sol`](./src/base/WeightedThresholdBase.sol) also
documents the wire format.

### Members

- A member is an Ethereum wallet, by its address, or a key, by its id: the low
  20 bytes of `keccak256(verifier ‖ key)`. A contract account can be a member
  only through a verifier.
- A member that needs several keys to sign is one composite key
  (`CompositeKeyVerifier`), so neither key acts alone however many devices an
  account holds; people with several devices nest the same way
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
signature. A malformed or unknown approval of a message also counts as a wrong
signature, so Kernel goes on to its replayable ERC-7739 attempt; an operation
whose approvals before the last are out of order, carry no weight or fail their
check reverts its validation instead.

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
data, and `WeightedValidator`'s `installHash(account)`, the keccak of the root's
last install data, then that hashed with each call that set the threshold or
raised a weight. Installing other data, even the same members under a new salt,
voids every earlier approval, while every chain that installed the same data
and made the same such calls since accepts the same approvals, from a signer
that is an owner there, however it got there. Reinstalling byte-identical data
keeps approvals, so whoever installs picks a new salt for each install.

The account changes its root's owners one at a time, calling `addOwner`,
`removeOwner`, `setWeight` and `setThreshold` itself. Adding and removing an
owner and lowering a weight keep the install hash, so the other owners'
approvals stand; setting the threshold or raising a weight rekeys it, voiding
every earlier approval. A removed owner's id is never added or installed back.
A composite key's members under another id are another owner, and the
approvals they signed under the same install hash count for it.
`WeightedValidator.configurationHash` follows every change, the same on every
chain that applies the same changes in the same order. `WeightedSigner` has no
member changes: its signers change only by a new install.

Uninstalling an empty configuration is a no-op, so recovery's fixed
`[onUninstall, onInstall]` batch also restores a root left empty.
`WeightedSigner` also answers ERC-7579 stateless validation: the caller passes
`abi.encode(signers, weights, threshold)`, and approvals sign the given hash as
is. `WeightedSigner` and `CosignedSessionSigner` refuse an id Kernel can't
reach: Kernel passes `bytes32(bytes4 permissionId)`, so an id with any of its
low 28 bytes set is refused.

### Events

Each install emits its members and weights (`OwnerAdded` on
`WeightedValidator`, `SignerAdded` on `WeightedSigner`, with the permission id),
then `ConfigurationInstalled` with its hash, threshold and total weight. A
removal emits its members' events (`OwnerRemoved`, `SignerRemoved`), then
`ConfigurationRemoved` with the hash it removes. `addOwner` and `setWeight`
emit `OwnerAdded`, `removeOwner` emits `OwnerRemoved` and `setThreshold`
neither; each change then emits `ConfigurationInstalled` with the new state.

These and the other Slice modules' events are keyed by account (and id). A
module logs only for an address with the code `KernelFactory` deploys every
account with, Solady's ERC-1967 proxy (`src/utils/SliceAccount.sol`), which
exists before the account is initialized, so its creation logs too; a key or
any other contract using a module logs nothing. Any contract can copy that
code, so check the implementation an address's proxy points to. Index these
events from the modules' own addresses, and read the account's state where a
decision depends on it: an event records what the calling account reported.

## Upstream sources

- Kernel v4 is pinned to `zerodevapp/kernel` commit
  `437075d6fa371e123825a321f78f97c1161f84ac`, the head of PR #156 on
  `c960b42` (PR #152). The vendored `Staker`, types and interfaces come from
  that commit.
- ERC-4337 interfaces are pinned to Account Abstraction `v0.9.0`
  (`b36a1ed52ae00da6f8a4c8d50181e2877e4fa410`), as that Kernel commit selects.
- ZeroDev's plugin modules are pinned to `zerodevapp/kernel-7579-plugins`
  commit `a868ce8b83ec7022bed7e959453a17a12b2d4c4d` (PR #61), and
  `RateLimitPolicy` and `TimestampPolicy` to commit
  `00746ff559ada1c730d0a860287c3f3b0dec31e4`, with the Kernel v3.1 SDK base at
  `zerodevapp/kernel` commit `379417c7d4932537ec0781fe83d97239244bd11a`, which
  RateLimitPolicy's project pins (TimestampPolicy's pins `49842d56`, which
  compiles to the same bytecode).
- `CosignedSessionSigner` builds on the signer base of kernel-7579-plugins
  commit `332deed6eeef3d6279cde50aa1d51eff53728bd4`, adapted in `src/base/`.

The wallets use ZeroDev's own deployments of its modules, at the addresses
ZeroDev deployed them to on every supported chain (the canonical CREATE2
deployer, salt zero), and the tests run their sources, vendored without
changes: `WebAuthnSigner` from PR #61 in `src/kernel-7579-plugins/` (beside
it, `WeightedECDSASigner`, which `WeightedSigner` is adapted from and no wallet
installs), and `TimestampPolicy` and `RateLimitPolicy` from the per-module
projects in `src/kernel-7579-plugins-v3/`, on the Kernel v3.1 base in
`src/kernel-v3/`, as `ScopedCallPolicy` is. Kernel, EntryPoint and the P-256
verifiers `P256KeyVerifier` falls back to where a chain lacks the precompile
(`p256Verifier`, `soladyP256Verifier`) are upstream's too: the manifest pins
their deployments and runtime hashes.

Vendored files name their upstream path and pin in a header. Exact copies put
it above the unchanged upstream file, and `test/Vendored/UpstreamSources.t.sol`
checks each against the upstream file's SHA-256, so any edit fails the tests.
Adapted files list every intentional deviation in the header. Vendored trees
keep their upstream paths, and `remappings.txt` resolves their imports
unchanged.

### Why not the latest upstream

Checked against GitHub on 2026-10-11, and Kernel on 2026-12-05:

- **Kernel.** `437075d` (PR #156, an open draft against `dev`) aligns Kernel
  with the EntryPoint v0.9.0 release: a validity window is in block numbers
  when both bounds have the mode bit set, as EntryPoint decides it. `dev` and
  `release/v4` are still at `c960b42`, the `v4.0` tag.
- **PR #61 modules.** `a868ce8b` is the head of PR #61, still open; `master`
  (`332deed`) has fewer modules, in earlier versions.
- **TimestampPolicy.** The vendored file is the last source ZeroDev published:
  upstream removed the per-module projects in `88a4d4c3` and carries it in
  neither `master` nor PR #61.
- **RateLimitPolicy.** PR #61's successors, `ThrottlePolicy` and a new
  `RateLimitPolicy`, both read `block.timestamp` while validating, which
  ERC-7562 forbids (OP-011), so a bundler would refuse every operation of a
  grant holding either. The vendored policy works from its stored budget alone.
- **Message signing.** No upstream policy refuses every signature without
  side effects: see [App grants sign no messages](#app-grants-sign-no-messages).

### A permission id is installed once

`ScopedCallPolicy`, `DomainSignaturePolicy`, `GrantSignaturePolicy`,
`TimestampPolicy`, `RateLimitPolicy` and `GasPolicy` take an install only for an
id the account has never installed, and mark a removed id removed for good:

- A revoked grant stays revoked. The root approves a grant's modules off chain
  and whoever holds the approval installs them, so an unspent approval
  outlives the grant's revocation; the policies refuse it.
- A live grant keeps the rules, window and budget it was installed with.

A permission that has to come back therefore comes back under another id. An
app grant's id already differs each time, since it commits to the grant's
validity window and key; a recovery method the user returns to takes a new one
too.

Kernel removes a module's authority before calling its `onUninstall` and
ignores that callback's failure, so a removed permission can leave
configuration behind in `WebAuthnSigner`, `WeightedSigner`,
`CosignedSessionSigner`, `TimelockPolicy`, `SpendingLimitHook` and
`SlicerRegistryHook`, which refuse an install over it. It belongs to the
removed id alone and gives no authority: read what is live from Kernel
(`validationInfo`, an executor's installation), never from a module's storage,
and install and revoke a permission's signer, policies and hook together, as
removing only a policy doesn't revoke its signer.
`test/AppGrant/AppPermissionRevocation.t.sol` and
`test/TimelockPolicy/TimelockPolicyKernel.t.sol` run both through Kernel v4 and
EntryPoint v0.9.

## App grants sign no messages

Kernel answers ERC-1271 for an installed permission when each of its policies
(`checkSignaturePolicy`) and its signer agree, and the call-rule policy,
`TimestampPolicy` and `RateLimitPolicy` agree to every signature. Every app
grant therefore ends with `DenySignaturePolicy`, so its key runs the grant's
calls and signs no message as the account; `@slicekit/wallet` refuses to build
an app grant without it. Permits, offchain orders and logins take the root's
approval, and an ERC-8128 session signs its requests with its own key.
Recovery and `CosignedSessionSigner` refuse ERC-1271 themselves.

- **The contract.** `src/policies/DenySignaturePolicy.sol` is PR #61's
  `SudoPolicy` with the signature answer inverted, on PR #61's unmodified
  `PolicyBase`, under salt `slice.kernel.deny-signature-policy.v1`. Its address
  among a permission's policies (`validationInfo`) is the whole of what it does.
- **Why not an upstream policy.** PR #61's `CallerPolicy` refuses an empty
  list, and since `a868ce8b` stores its list outside the account's associated
  storage. `ThrottlePolicy`, `RateLimitPolicy` and `GasPolicy` are budgets, the
  first two reading `block.timestamp` during validation. The 2024
  `SignaturePolicy`'s empty list can't be told apart on chain from a list with
  a caller.
- **Tests.** `test/DenySignaturePolicy/DenySignaturePolicyKernel.t.sol` runs a
  grant through Kernel v4 and EntryPoint v0.9 with and without the policy:
  every form Kernel takes a signature in is refused (personal, typed and
  chain-agnostic, each also inside ERC-6492), the root signs as before, and
  the policy adds about 7,900 gas to an operation and 35,500 to the one that
  installs a grant.

## Deployment

Every Slice contract has one CREATE2 address through the canonical deployer,
the same on every chain. `deployments/addresses.json` records each once, and
each chain's `runtimeCodeHashes` records which are deployed there (null where
one isn't). `CosignedSessionSigner` and `SlicerRegistryHook` belong on Base
alone, every other contract on every supported chain. On a chain, in order:

1. **Upstream's contracts**: EntryPoint v0.9, the P-256 verifiers, the Kernel
   release and ZeroDev's modules. Anyone can deploy a missing Kernel contract
   or module by sending salt zero followed by its manifest `init_code` to the
   CREATE2 deployer.
2. **The Slice Staker**, then its owner's `approveFactory(KernelFactory, true)`
   and `stake` on EntryPoint v0.9.
3. **The Slice contracts**: `script/DeploySliceWalletContracts.s.sol` deploys
   them, sending each salt and init code to the CREATE2 deployer itself, since
   Forge doesn't route a salted `new` through it on every chain. The revocation
   registry, `SlicerRegistryHook`, `TimelockPolicy`, `DelegationVerifier` and
   `LeanSphincsVerifier` have scripts of their own too.

`@slicekit/wallet` admits a chain (`chainAdmission.ts`) only once the runtime
of every contract it relies on is recorded there (`LeanSphincsVerifier` isn't
required), both P-256 verifiers pass a check signature, and the Staker is
deployed, its owner recorded, `KernelFactory` approved and the stake in place.

### Pinned Kernel and ZeroDev builds

Upstream's `releases/v0.4.0.json` doesn't match the pinned Kernel commit, so
`deployments/kernel-v0.4.0.json` holds the Kernel contracts Slice pins
(`KernelUUPS`, `KernelImmutableECDSA`, `KernelFactory`) as built from that
commit with upstream's own `foundry.toml` (solc 0.8.33, via-IR, 200 optimizer
runs, Prague, no CBOR metadata): each one's creation code, constructor
arguments, init code and CREATE2 address under salt zero.

`deployments/zerodev-modules.json` holds the init code of each ZeroDev
deployment the wallets use, each landing on ZeroDev's address:

- `WebAuthnSigner`, built from a checkout of `a868ce8b` with its own
  `foundry.toml` (solc 0.8.30, via-IR, 20,000 optimizer runs, CBOR metadata)
  and EVM version `osaka`. The metadata hashes upstream's source tree, so only
  that tree reproduces it.
- `RateLimitPolicy` and `TimestampPolicy`, built from the vendored copies with
  ZeroDev's settings (solc 0.8.24, via-IR, 200 optimizer runs, Paris, no CBOR
  metadata).

The Foundry tests compile the vendored sources with this project's settings
instead, so their gas figures are this build's.

### Slice Staker

Accounts are created by `KernelFactory`, but a UserOperation names Slice's
Staker as its factory, with `deployWithFactory(KernelFactory, deploy(...))` as
its factory data: ERC-7562 (STO-021) lets a first UserOperation touch storage
associated with the new account in other contracts, such as the root
validator's, only when its factory is staked, and `KernelFactory` can't stake.
The Staker forwards to factories its owner approved and holds the EntryPoint
v0.9 stake; the account's address doesn't change.

`src/Staker.sol` is upstream's, vendored unchanged with the files it imports
and compiled with this project's `foundry.toml`, so its address differs from a
build of upstream's repository; nothing relies on that build, since the owner
is part of the init code. Its init code takes the owner as constructor argument
and goes to the CREATE2 deployer with salt `keccak256("slice.kernel.staker.v1")`,
so the Staker has one address on every chain for its owner, and one runtime
code hash for every owner. `test/SliceStaker/SliceStaker.t.sol` checks that
init code and the hashes `addresses.json` records.

- **Owner.** Slice's Safe, `0x49c037287Ee60231Ca049651c147c9eC5BAEc47F`, on
  every chain; `contracts.sliceStaker` in `addresses.json` records it with the
  Staker's address, `0x6A050D4D492735F8CDec62fdB118FDbeA59daAff`.
- **Counterfactual verification.** ERC-6492 signatures and account proofs
  carry the `KernelFactory` call itself (compressed through
  `Erc6492BootstrapFactory` where it is deployed), never the Staker, so
  verifiers simulate it without a stake on any chain with Kernel. Recovery
  operations also deploy through `KernelFactory` directly.
- **Deploying.** `script/DeploySliceStaker.s.sol` deploys it
  (`SLICE_STAKER_OWNER`, `SLICE_STAKER_STAKE_WEI`, and
  `SLICE_STAKER_UNSTAKE_DELAY_SEC` of at least a day). When the broadcaster is
  the owner it also approves `KernelFactory` and tops up the stake; otherwise
  it prints the two calls the owner must send.

## Development

```bash
forge soldeer install
forge build
forge test
```

The tests run every module on Kernel v4 through EntryPoint v0.9 `handleOps`,
and check ERC-7562's rules on the opcodes each validation executes
(`test/utils/Erc7562Trace.sol`): every storage slot a module reads or writes
must be associated with the account, and no module may read the environment.

- `test/AppGrant/AppPermissionErc7562.t.sol`: an app grant installed by its
  first operation (Kernel's enable mode) or at account creation, and a later
  operation.
- `test/TimelockPolicy/TimelockPolicyKernel.t.sol`: the recovery method's
  install, both ways.
- `test/SlicerRegistryHook/SlicerRegistryHookKernel.t.sol`: a store-management
  operation, whose validation runs no code of the hook, the Slicer or
  SliceCore.
- `test/WeightedOwners/WeightedOwnersKernel.t.sol` and
  `test/LeanSphincs/LeanSphincsKernel.t.sol`: the root's creation and
  validation, and key verifiers that read no storage.
- `ScopedCallPolicy`'s tests: a call rule at the 127-word bound, the largest
  `@slicekit/wallet` admits, and the next sizes refused.

`foundry.toml` pins the EVM version to `osaka`, which gives the tests the
P-256 precompile every supported chain has at `0x100`;
`test/Deployments/Opcodes.t.sol` keeps every deployed contract to Cancun's
opcodes. Forge records opcodes only when it traces, so `foundry.toml` sets
verbosity 3: at a lower one (`forge test -vv`) those tests skip themselves.

## Audits

Only Slice has reviewed these contracts so far, with AI auditors working in
separate contexts and every finding checked by a second model. No independent
firm has audited them yet.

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

### Review them in the open

These contracts aren't released for production use yet, so review them in the
open:

- Open an issue or a pull request for any finding, vulnerabilities included,
  ideally with a Foundry test that shows it.
- Publish reviews, gas savings and formal proofs wherever you like.
- Name what a review covers by its commit: the sources there, `foundry.toml`
  and `deployments/addresses.json` reproduce every address.

From the first production release on, report vulnerabilities privately to
security@slice.so, as the repository's security policy asks.

## License

The Solidity project is available under the [MIT License](./LICENSE). The
TypeScript package, `@slicekit/wallet`, keeps its MIT OR Apache-2.0 dual license.
