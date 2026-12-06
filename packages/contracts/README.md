# Slice Wallet Contracts

> [!WARNING]
> **Not for production use yet.** These contracts have not been independently audited, and their addresses change with every revision. Do not hold funds in accounts that rely on them until an audited release.

The onchain layer of Slice Wallet: Slice-owned Kernel v4 modules, ERC-7913 key verifiers, the revocation registry and ERC-8395 grant verifier, vendored upstream contracts, deployment manifests, and Foundry tests/scripts. `@slicekit/wallet` generates its chain manifests from [`deployments/addresses.json`](./deployments/addresses.json); see [`packages/wallet/README.md`](../wallet/README.md) for SDK usage.

## Architecture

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
    LSV[LeanSphincsVerifier]
    CKV["CompositeKeyVerifier · k of n"]
    V7913[Any ERC-7913 verifier]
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
  class EOA,P256,LSV,CKV,V7913 key
```

### Owner & parent configurations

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

### Permission compositions

Optional modules in parentheses:

| Permission | Signer | Policies | Hook | UserOps | ERC-1271 |
| --- | --- | --- | --- | --- | --- |
| Scoped calls | `WebAuthnSigner`, `WeightedSigner` | `ScopedCallPolicy`, `TimestampPolicy`, `GasPolicy`, `DenySignaturePolicy`, (`RateLimitPolicy`) | (`SpendingLimitHook`) | Call rules | — |
| Co-signed session | `CosignedSessionSigner` | `ScopedCallPolicy`, `TimestampPolicy` | (`SlicerRegistryHook`) | Call rules, co-signed | — |
| Recovery | `WeightedSigner` | `ScopedCallPolicy`, `TimelockPolicy` | — | Root rotation after delay | — |
| Typed data | Any | `DomainSignaturePolicy` | — | — | Listed EIP-712 domains |
| Sign-in | Any | `GrantSignaturePolicy` | — | — | Bounded ERC-8395 grants |

## Contracts

### Account modules

- **`WeightedValidator` & `WeightedSigner`:** Weighted root owners and permission signers. See [Weighted owners and signers](#weighted-owners-and-signers).
- **`CosignedSessionSigner`:** Fixed 2-of-2 signer for checkout and store-management keys (P-256 session key + Slice ECDSA policy co-signer). Each co-signer approval binds a deadline returned as `validUntil`. Refuses all ERC-1271 signatures.
- **`ScopedCallPolicy`:** Adapted from vendored ZeroDev call policy to unwrap Kernel v4's `executeUserOp` prefix for hooked permissions. Selector `0x00000000` authorizes empty calldata only (blocking fallback calls with data). Rejects self-calls, `delegatecall` (including wildcards), and rules > 127 words (keeping reads in associated storage). Emits rules on install and ID on removal.
- **`TimelockPolicy`:** Delayed, guardian-cancellable recovery proposals and execution windows (adapted from `kernel-7579-plugins` PR #61).
- **`GasPolicy`:** Adapted from PR #61. Deducts each self-funded UserOperation's worst-case cost (all gas limits including paymaster × max fee) from an install-time budget; refuses if exceeded. `period == 0` budgets the permission's lifetime; non-zero `period` resets per window, named by `block.timestamp / period` in nonce bytes 6–11. Paymaster-funded ops cost nothing unless `enforcePaymaster` is set (optionally pinned to `allowedPaymaster`). Install data: `abi.encode(uint128 allowed, bool enforcePaymaster, address allowedPaymaster, uint48 period)`. Refuses all signatures.
- **`SpendingLimitHook`:** Per-permission periodic budgets for native net outflow, ERC-20 transfers, and Permit2 allowances. Listed tokens may only `approve` Permit2 (`increaseAllowance`/`decreaseAllowance` refused); each Permit2 `approve` is charged in full to the current period, must expire within it, and cannot be max `uint160`. Standard ERC-20s only (exclude fee-on-transfer and rebasing tokens). Gas, EntryPoint prefund, and paymaster fees are separate—compose with `ScopedCallPolicy`, `GasPolicy`, and `DenySignaturePolicy`. Emits limits on install, ID on removal, and `Spent` on nonzero charges.
- **`SlicerRegistryHook`:** Scoped execution hook for store-management permissions. Runs in Kernel's `executeUserOp` (keeping validation ERC-7562 compliant; refused ops revert onchain). Restricts `_addCurrencies` and `release` to canonical Slicers registered in `SliceCore` under their reported `slicerId()`, and blocks calls to the account, Slicer `multicall`, and role functions. Install/removal data is the Kernel hook ID alone.
- **`DomainSignaturePolicy`:** Expiring ERC-1271 authority for ≤ 8 chain-bound EIP-712 domains, verifying Kernel's nested ERC-7739 digest. Authorizes all message types in listed domains; refuses UserOperations. Install data: `abi.encode(uint48 validUntil, SignatureDomain[] domains)`. Slot: `abi.encode(domainIndex, nestedTypeHash, contentsHash, replayable)`.
- **`GrantSignaturePolicy`:** `DomainSignaturePolicy` pinned to `DelegationVerifier`'s ERC-8395 grant domain for bounded sign-in keys. Install `GrantLimits` bound exact `audiences` / `scopes` (or `anyAudience` / `anyScope` with an empty list; empty `scopes` without `anyScope` means sign-in only), `maxSessionSeconds` (`0` = permission expiry only), `maxRequestValiditySeconds` (≥ 1), and `maxRemainingDelegations`. Grants must end after they start and within the permission's expiry. Rebuilds `DelegationVerifier.hashGrantStruct` from slot words. Refuses other message types and all UserOperations.
- **`DenySignaturePolicy`:** Stateless, unconfigured policy (inverted PR #61 `SudoPolicy`, salt `slice.kernel.deny-signature-policy.v1`) that passes all UserOperations and refuses every ERC-1271 signature. See [App grants sign no messages](#app-grants-sign-no-messages).
- **`ParentExecutor`:** Allows a parent account to execute through a child account (including owner changes). Install data: `abi.encode(parent, generation)` (`0` at creation; otherwise the child's current `generation(child)`, which hashes `(chain, child, prev)` on uninstall).

### Key verifiers

Non-EOA keys are verified via `IERC7913SignatureVerifier.verify(key, hash, signature)` (returns `0x024ad318` on success). All verifiers are stateless, ownerless, and refuse malformed inputs without reverting.

| Verifier | Key format | Signature format | Notes |
| --- | --- | --- | --- |
| **`P256KeyVerifier`** | `x(32) ‖ y(32)` | 64 B (`r ‖ s` over `SHA-256(hash)` for browser keys) or `r(32) ‖ s(32) ‖ authDataLen(2) ‖ authData ‖ clientDataSuffix` (passkeys with UV) | Rebuilds `{"type":"webauthn.get","challenge":"<base64url(hash)>"...}` to keep counterfactual proofs compact. Requires low-`s` (`s ≤ n/2`). |
| **`LeanSphincsVerifier`** | `PK.seed(16) ‖ PK.root(16)` (32 B) | 7,740 B over 32 B hash (~140k gas) | Reference verifier for leanSPHINCS's testnet variant; a new verifier replaces it once the final scheme lands. See [`src/verifiers/README.md`](./src/verifiers/README.md) and formal proofs in [`packages/formal`](../formal/README.md). |
| **`CompositeKeyVerifier`** | `threshold(1) ‖ count(1) ‖ count × (len(2) ‖ member) ‖ salt` | `threshold` entries of `index(1) ‖ len(2) ‖ sig` in ascending index order | Each member is a 20 B EOA or `verifier(20) ‖ key` (nestable). Members sign EIP-712 `CompositeKeyApproval(bytes32 hash)` under domain `CompositeKeyVerifier` v1 (no chain ID), checked in order, failing fast. |

A key's ID commits to its verifier's address, so multi-chain keys require the verifier at the same CREATE2 address on every chain (missing code refuses approvals). Adding a new key type requires only a new verifier and `addOwner`—no account or module upgrade (`test/LeanSphincs/LeanSphincsKernel.t.sol`, `test_aNewVerifierReplacesTheOldOneWithoutANewAccount`).

### Supporting contracts

- **`AuthorizationRevocationRegistry`:** Issuer-scoped revocation IDs and monotonic epochs for ERC-8128 delegation profiles.
- **`Erc6492BootstrapFactory`:** Stateless decompression/forwarding of pinned Kernel v4 deployment calldata for counterfactual ERC-6492 verification, alone or with one account call (`deployAndCall`).
- **`DelegationVerifier`:** Stateless ERC-8395 grant-proof verifier. See [`src/verification/README.md`](./src/verification/README.md).

## Weighted Owners and Signers

`WeightedValidator` (root) and `WeightedSigner` (permissions) adapt PR #61's weighted linked lists to verify EOAs directly via `ecrecover` and all other keys via ERC-7913 verifiers. Wire details also live in [`WeightedThresholdBase.sol`](./src/base/WeightedThresholdBase.sol).

### Members & approvals

- **Member IDs:** 20-byte EOA address, or low 20 bytes of `keccak256(verifier ‖ key)` for ERC-7913 keys (contract accounts must use a verifier). Composite keys represent multi-key devices or nested user groups.
- **Bounds:** Threshold ≤ total weight (≤ 256 root owners). Removals or weight reductions that would drop total weight below threshold—or remove the last root owner—revert. Read state via `WeightedValidator.owners(owner, account)` and `WeightedSigner.signers(signer, id, account)`.
- **Packed approval format** (strictly ascending signer ID):
  - `0x00 ‖ r(32) ‖ s(32) ‖ v(1)` — raw secp256k1 signature (no prefix); ID is recovered address.
  - `0x01 ‖ signerLen(2) ‖ signer ‖ sigLen(2) ‖ sig` — big-endian lengths; `signer` is `verifier(20) ‖ key` (> 20 bytes).
- **Failure handling:** A verifier is called only if the key ID holds weight; missing code, reverts, non-`0x024ad318` returns, or OOG fail verification. Malformed/unknown message approvals return invalid (allowing Kernel's replayable ERC-7739 fallback); invalid non-final UserOp approvals revert validation.
- **EIP-712 domains** (`WeightedValidator` or `WeightedSigner`, version `0.0.1`, verifying contract; chain ID omitted in Kernel replayable mode):
  - **Single UserOp:** Non-final approvers sign `Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 installHash)` (`id = 0` for root; `WeightedSigner` binds `permissionId` and `configurationHash`). Final approver signs `WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)` (binding fees).
  - **Messages:** All approvers sign `WeightedMessage(bytes32 hash,bytes32 installHash)` (or `WeightedMessage(bytes32 id,bytes32 hash,bytes32 configurationHash)` for `WeightedSigner`), chain-agnostic, stopping once threshold is reached.
  - **Multi-op Merkle batch (`WeightedValidator`):** `0xff ‖ root(32) ‖ count(1) ‖ proof ‖ proposalRoot(32) ‖ count(1) ‖ proof ‖ approvals` (sorted-pair hashing). Final approver signs `WeightedUserOperations(bytes32 root)`; others sign `WeightedProposals(bytes32 root)`, both chain-agnostic.

### Install, mutations & events

Install data is canonically encoded `abi.encode(address[] members, uint24[] weights, uint24 threshold, bytes32 salt)`. Every approval binds `installHash` (`WeightedValidator`) or `configurationHash` (`WeightedSigner`, keccak of install data). Always pick a fresh salt on reinstall to void prior approvals; reinstalling byte-identical data preserves them.

| Root mutation (`WeightedValidator`) | `installHash` | `configurationHash` | Events emitted |
| --- | --- | --- | --- |
| `onInstall` | `keccak256(installData)` | Reset to `installHash` | `OwnerAdded` × n, `ConfigurationInstalled` |
| `addOwner` | Preserved | Chained with callData hash | `OwnerAdded`, `ConfigurationInstalled` |
| `removeOwner` (permanent ID block) | Preserved | Chained with callData hash | `OwnerRemoved`, `ConfigurationInstalled` |
| `setWeight` (lower) | Preserved | Chained with callData hash | `OwnerAdded`, `ConfigurationInstalled` |
| `setWeight` (raise) | Rekeyed (voids prior approvals) | Chained with callData hash | `OwnerAdded`, `ConfigurationInstalled` |
| `setThreshold` | Rekeyed (voids prior approvals) | Chained with callData hash | `ConfigurationInstalled` |
| `onUninstall` (empty is no-op) | Cleared | Cleared | `OwnerRemoved` × n, `ConfigurationRemoved` |

- `WeightedSigner` has no in-place member mutations (reinstall to change) and also supports ERC-7579 stateless validation (`abi.encode(signers, weights, threshold)` over raw hash). Both `WeightedSigner` and `CosignedSessionSigner` reject permission IDs with any low 28 bytes set.
- **Event filtering (`src/utils/SliceAccount.sol`):** Slice modules log only when `msg.sender` has Solady's ERC-1967 proxy runtime code (used by `KernelFactory`, including during creation). Because any contract can copy that proxy code, indexers should verify the proxy's implementation and read onchain state for security decisions.

## Security Invariants

### One-time permission IDs

`ScopedCallPolicy`, `DomainSignaturePolicy`, `GrantSignaturePolicy`, `TimestampPolicy`, `RateLimitPolicy`, and `GasPolicy` allow each permission ID to be installed once and mark removed IDs permanently deprecated. Unspent off-chain enable signatures cannot re-enable a revoked grant, and live grants cannot have rules/budgets mutated in place. Re-enabling a configuration (such as recovery guardians) requires a new permission ID (e.g., next salt generation).

Because Kernel revokes module authority before calling `onUninstall` and ignores uninstall reverts, stale config can remain in `WebAuthnSigner`, `WeightedSigner`, `CosignedSessionSigner`, `TimelockPolicy`, `SpendingLimitHook`, and `SlicerRegistryHook`. Always read live authority from Kernel (`validationInfo`), never module storage, and install/uninstall signer, policies, and hook together (`test/AppGrant/AppPermissionRevocation.t.sol`, `test/TimelockPolicy/TimelockPolicyKernel.t.sol`).

### App grants sign no messages

Kernel accepts an ERC-1271 signature for a permission when its signer and all policies agree, and `ScopedCallPolicy`, `TimestampPolicy`, and `RateLimitPolicy` approve all signatures. Every app grant therefore appends `DenySignaturePolicy` (`@slicekit/wallet` refuses to build a grant without it):

- **Why not an upstream policy:** PR #61 `CallerPolicy` rejects empty lists and stores lists outside associated storage; `ThrottlePolicy` and newer `RateLimitPolicy` read `block.timestamp` (violating ERC-7562 OP-011); 2024 `SignaturePolicy` cannot distinguish an empty list onchain from one with callers.
- **Overhead & coverage:** `test/DenySignaturePolicy/DenySignaturePolicyKernel.t.sol` verifies rejection of personal, typed, chain-agnostic, and ERC-6492 signatures (~7,900 gas per op, ~35,500 gas on grant install). Recovery and `CosignedSessionSigner` refuse ERC-1271 natively.

## Upstream Sources & Pins

Exact vendored copies include an upstream path/commit header verified by `test/Vendored/UpstreamSources.t.sol` (SHA-256 checked); adapted files list intentional deviations in their headers. Wallets use ZeroDev's canonical CREATE2 deployments (`salt = 0`) on production chains.

| Upstream | Pinned commit / version | Why pinned (checked 2026-10-11; Kernel 2026-12-05) |
| --- | --- | --- |
| `zerodevapp/kernel` (v4 + `Staker`) | `437075d6fa371e123825a321f78f97c1161f84ac` (PR #156 on `c960b42`) | Matches EntryPoint v0.9.0 block-number validity-window bit semantics (`dev` / `release/v4` remain at `c960b42`). |
| `eth-infinitism/account-abstraction` | `v0.9.0` (`b36a1ed52ae00da6f8a4c8d50181e2877e4fa410`) | Selected by pinned Kernel v4 commit. |
| `zerodevapp/kernel-7579-plugins` | `a868ce8b83ec7022bed7e959453a17a12b2d4c4d` (PR #61) | Head of PR #61 (`WebAuthnSigner`, `WeightedECDSASigner` base); `master` (`332deed`, used for `CosignedSessionSigner` base) has older modules. |
| `TimestampPolicy` & `RateLimitPolicy` | `00746ff559ada1c730d0a860287c3f3b0dec31e4` (Kernel v3.1 base `379417c7`) | Last published source for `TimestampPolicy` (removed in `88a4d4c3`); newer `RateLimitPolicy`/`ThrottlePolicy` read `block.timestamp` during validation (ERC-7562 OP-011). |

## Deployment

All Slice contracts deploy via the canonical CREATE2 deployer (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) to identical addresses on every chain, recorded in [`deployments/addresses.json`](./deployments/addresses.json) with per-chain `runtimeCodeHashes` (`null` where undeployed). `CosignedSessionSigner` and `SlicerRegistryHook` deploy on Base only.

**Chain rollout order:**
1. **Upstream contracts:** EntryPoint v0.9, P-256 verifiers (`p256Verifier`, `soladyP256Verifier`), pinned Kernel v4 release, and ZeroDev modules (anyone can deploy missing Kernel/ZeroDev contracts by sending `salt(0) ‖ init_code` to CREATE2).
2. **Slice Staker:** `script/DeploySliceStaker.s.sol` (`SLICE_STAKER_OWNER`, `SLICE_STAKER_STAKE_WEI`, `SLICE_STAKER_UNSTAKE_DELAY_SEC ≥ 86400`), then owner calls `approveFactory(KernelFactory, true)` and stakes on EntryPoint v0.9.
3. **Slice contracts:** `script/DeploySliceWalletContracts.s.sol` (calls CREATE2 directly; individual scripts also exist for `AuthorizationRevocationRegistry`, `SlicerRegistryHook`, `TimelockPolicy`, `DelegationVerifier`, and `LeanSphincsVerifier`).

`@slicekit/wallet` (`scripts/lib/chainAdmission.ts`) admits a chain once all required runtime hashes are recorded (`LeanSphincsVerifier` is currently optional), both P-256 verifiers pass the canary check, and Slice Staker has its recorded owner, `KernelFactory` approval, and stake.

### Pinned upstream manifests

| Manifest | Contracts | Compiler / EVM settings |
| --- | --- | --- |
| [`deployments/kernel-v0.4.0.json`](./deployments/kernel-v0.4.0.json) | `KernelUUPS`, `KernelImmutableECDSA`, `KernelFactory` | solc 0.8.33, via-IR, 200 runs, Prague, no CBOR metadata (upstream `foundry.toml`) |
| [`deployments/zerodev-modules.json`](./deployments/zerodev-modules.json) | `WebAuthnSigner` | solc 0.8.30, via-IR, 20,000 runs, Osaka, CBOR metadata (must build from `a868ce8b` tree) |
| [`deployments/zerodev-modules.json`](./deployments/zerodev-modules.json) | `RateLimitPolicy`, `TimestampPolicy` | solc 0.8.24, via-IR, 200 runs, Paris, no CBOR metadata |

Foundry tests compile vendored sources with this project's `foundry.toml` settings, so test gas numbers reflect this build.

### Slice Staker

UserOperations deploy new accounts via Slice Staker (`deployWithFactory(KernelFactory, deploy(...))`) because ERC-7562 (STO-021) requires a staked factory when a first operation touches root-validator storage for a new account, and `KernelFactory` cannot stake. Counterfactual ERC-6492 proofs and recovery operations bypass the Staker and call `KernelFactory` directly.

- **Contract:** Unmodified upstream `src/Staker.sol`, compiled with this project's `foundry.toml` and deployed with salt `keccak256("slice.kernel.staker.v1")` (`test/SliceStaker/SliceStaker.t.sol` checks init code and hashes).
- **Production address & owner:** Staker `0x6A050D4D492735F8CDec62fdB118FDbeA59daAff`, owned by Slice's Safe `0x49c037287Ee60231Ca049651c147c9eC5BAEc47F`.

## Development

```bash
forge soldeer install
forge build
forge test
```

Tests run every module on Kernel v4 through EntryPoint v0.9 `handleOps` and enforce ERC-7562 validation opcodes via `test/utils/Erc7562Trace.sol` (associated storage only, no forbidden environment opcodes):

- `test/AppGrant/AppPermissionErc7562.t.sol` — app grant enable-mode, creation install, and subsequent ops.
- `test/TimelockPolicy/TimelockPolicyKernel.t.sol` — recovery install (both modes).
- `test/SlicerRegistryHook/SlicerRegistryHookKernel.t.sol` — store-management validation without reading hook/Slicer/SliceCore storage.
- `test/WeightedOwners/WeightedOwnersKernel.t.sol` & `test/LeanSphincs/LeanSphincsKernel.t.sol` — root creation, validation, and stateless key verifiers.
- `test/ScopedCallPolicy/ScopedCallPolicy.t.sol` — 127-word call-rule boundary.
- `test/Deployments/Opcodes.t.sol` — enforces Cancun-only opcodes in deployed bytecode (`foundry.toml` compiles for `osaka` to enable the `0x100` P-256 precompile in tests).

`foundry.toml` sets `verbosity = 3` because Forge records opcode traces only at `-vvv` and above; running with `-vv` skips ERC-7562 trace assertions.

## Audits & Open Review

No independent security firm has audited these contracts yet. Internal reviews so far used AI auditors in isolated contexts with findings verified by a second model:

| Date | Scope | Auditors & verification |
| --- | --- | --- |
| 2026-10-30 | Wallet SDK, contracts, and Kernel v4 integration | GPT-6.1 Sol |
| 2026-11-12 | Slice modules: `TimelockPolicy`, weighted signer, recovery | Claude Opus 5.5, Claude Fable 5.2 |
| 2026-11-15 | All wallet contracts, deploy scripts, weighted-owner contracts | GPT-6.1 Sol, GPT-6 Astra; Claude Opus 5.5, Claude Fable 5.2 |
| 2026-11-16 | Frozen weighted-owner contracts and `GrantSignaturePolicy` | Claude Opus 5.5, Claude Fable 5.2; GPT-6.1 Sol, GPT-6 Astra |
| 2026-11-17 | All `src/` Solidity files plus Kernel, EntryPoint, and Solady dependencies | GPT-6.1 & 6.2 Sol, GPT-6 & 6.2 Astra |
| 2026-11-18–19 | Full wallet: contracts and `@slicekit/wallet` | GPT-6.2 Sol, GPT-6.2 Astra; Claude Opus 5.5, Claude Fable 5.2 |
| 2026-11-20 | `SlicerRegistryHook` | GPT-6.2 Sol, GPT-6.2 Astra |
| 2026-11-22 | Passkeys as owners: `WeightedValidator` and base contracts | GPT-6.2 Sol, GPT-6.2 Astra |
| 2026-11-23 | Full wallet: contracts and `@slicekit/wallet` | Claude Opus 5.5, Claude Fable 5.2 |
| 2026-11-25 | `SpendingLimitHook` with Permit2, and `GasPolicy` periods | GPT-6.2 Sol, GPT-6.2 Astra |
| 2026-12-04 | Key verifiers (`P256KeyVerifier`, `LeanSphincsVerifier`, approval parsing/IDs, deploy scripts) | Claude Opus 5.5, Claude Fable 5.2 |

**Review in the open:** Until the first production release, open public issues or PRs for any finding (ideally with a Foundry test), publish reviews, gas improvements, or formal proofs freely, and cite the exact commit (`src/`, `foundry.toml`, and `deployments/addresses.json` reproduce every address). From the first production release onward, report vulnerabilities privately to `security@slice.so` per `SECURITY.md`.

## License

This Solidity project is licensed under the [MIT License](./LICENSE). The TypeScript package (`@slicekit/wallet`) is dual-licensed `MIT OR Apache-2.0`.
