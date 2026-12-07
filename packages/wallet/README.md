# `@slicekit/wallet`

Low-level TypeScript runtime for Slice Wallet: Kernel v4 smart accounts owned by weighted signers (passkey + leanSPHINCS composite keys, EOAs, or any ERC-7913 key), origin-isolated signing ceremonies, policy-scoped execution, a portable EIP-1193/EIP-5792 provider, multi-chain account syncing, and guardian recovery.

> [!WARNING]
> `@slicekit/wallet` is in beta and has not been audited. Do not use it in production or to secure funds you cannot afford to lose. Expect breaking changes before a stable release.

## Scope

- **Owns:** Kernel v4 account construction, chain manifests, deployment profiles, trusted signing ceremonies, origin-isolated P-256 session keys, policy-scoped execution, portable EIP-1193/EIP-5792 provider, generic app permissions, checkout/store-management clients, multi-chain account changes, guardian recovery, server-side verification/relaying, and credential-registry clients.
- **Does not own:** Wagmi connectors, application authentication, delegated API sessions, identity UI, or Solidity contracts (see [`packages/contracts`](../contracts/README.md)).

Install directly when building a wallet host, signer or recovery surface, custom EIP-1193/Viem integration, or wallet infrastructure.

```bash
npm install @slicekit/wallet
```

## Entry Points

Server and infrastructure consumers should import the narrow subpath they need (`/protocol`, `/kernel`, `/policy`, `/execution`, or `/server`). The package root is the client/account surface, not an umbrella server barrel.

| Subpath | Runtime | Purpose |
| --- | --- | --- |
| `@slicekit/wallet` | Client / shared | Account & credential construction, ceremony clients, signer-frame clients, P-256 keys, recovery codes, and wallet types |
| `@slicekit/wallet/protocol` | Runtime-neutral | Chain manifests, account prediction, permissions, authorization, factory validation, recovery values, and shared types |
| `@slicekit/wallet/kernel` | Runtime-neutral | Kernel v4 ABIs, constants, deployment profiles, nonce & permission encoding, factory derivation, and typed data |
| `@slicekit/wallet/policy` | Runtime-neutral | Canonical permission descriptors, hashes, serialization, validation, and call matching |
| `@slicekit/wallet/provider` | Browser | Portable EIP-1193/EIP-5792 provider, canonical configuration, errors, and provider protocol |
| `@slicekit/wallet/permissions` | Browser / shared | Generic permission request builders, EIP-1193 actions, and Viem wallet-client extension |
| `@slicekit/wallet/frame` | Browser | Origin-isolated signer-frame controller, wire protocol, and IndexedDB session store |
| `@slicekit/wallet/execution` | Shared | Kernel account clients, transports, execution admission policies, and checkout, management, bundler, and paymaster helpers |
| `@slicekit/wallet/recovery` | Shared | Timelock proposal, cancellation, and root-rotation operations |
| `@slicekit/wallet/recovery-runtime` | Browser / shared | Multi-chain recovery runtime (`createSliceWalletRecoveryRuntime`), unlock, session journaling, and guardian flows |
| `@slicekit/wallet/server` | Server | Account reconstruction, credential classification, registry proofs, off-chain target/stop verification, scoped & co-signed signers, and relay planning/batching (not an application HTTP request verifier) |
| `@slicekit/wallet/utils` | Shared | `leanSphincs` post-quantum keygen, signing, and verification matching `LeanSphincsVerifier`; pass `@slicekit/wallet/lean-sphincs/signer.wasm` as `{ wasm }` where runtime Wasm compilation is disallowed |
| `@slicekit/wallet/lean-sphincs/signer.wasm` | Wasm module | Prebuilt leanVM `lean_sphincs` WebAssembly binary (see [`lean-sphincs/README.md`](./lean-sphincs/README.md)) |
| `@slicekit/wallet/portfolio` | Shared | Multi-chain portfolio aggregation (`aggregateWalletPortfolio`), loader (`loadWalletPortfolio`), and schema |
| `@slicekit/wallet/ceremony-routes` | Shared | Canonical embedded-dialog and broker-required ceremony route sets |
| `@slicekit/wallet/service-origins` | Shared | `getSliceServiceOrigin` — fixed origins of the Slice services the package calls |
| `@slicekit/wallet/assets` | Shared | Static asset data (`ethereumLogo`) |
| `@slicekit/wallet/testing` | Tests only | `createAccountChain`, `checkoutCeremonyFixture`, `createTestOwner`, `testOwnerSigner`, `signTestOwnerApproval`, `testOwnerKey`, and `useTestLeanSphincsSigner` (non-Bun runtimes hand over a leanSPHINCS signer first) |

Contract ABIs for Slice's modules, vendored ZeroDev modules, Kernel Staker, and EntryPoint v0.9 are generated from source and exported by `@slicekit/abi/wallet`.

## Security Boundary

- **Visible root ceremonies:** Root passkey operations run only in a visible trusted ceremony.
- **Origin-isolated session keys:** Promptless session keys are non-extractable P-256 `CryptoKey` objects held inside the signer frame. Parent apps receive public metadata and signatures, never private-key bytes.
- **End-to-end policy checks:** Delegated calls are checked against the same canonical policy descriptor in the ceremony, signer frame, SDK, and onchain permission (except a store key's hook calls; see [Store management](#store-management)). Unsupported or opaque calls stay root-confirmed.
- **Separate API auth:** General [ERC-8128](https://github.com/slice-so/erc8128) API sessions use a separate delegated key (server-held P-256 by default in Slice ID, or an EOA; canonical delegate IDs may be case-sensitive JWK thumbprints). HTTP grants confer no onchain authority. Account ceremonies can pass one opaque extension value, which the host owns end to end.
- **Non-browser signers (`@slicekit/wallet/server`):** `signSliceWalletScopedUserOperation` checks a generic grant's policy before signing; `createSliceWalletCosignedSigner` pairs a checkout or store-management key with Slice's policy co-signer. Browser keys are never exported; unattended custody, installation, and revocation belong to the integrating connector.
- **Self-call protection:** App operations calling the account or any wallet contract are refused before any ceremony, except full uninstalls of installed app grants proven by each grant's own session key (`grantRevocationProofs`, signed promptlessly via `signGrantRevocationProof`).

## Slice Services & Transports

The package targets Slice's hosted services with no configuration override:

- **Slice ID (`https://id.slice.so`)** — ceremonies, signer frame, and credential registry.
- **ID Registry (`https://id-registry.slice.so`)** — public wallet bundler and paymaster transports.
- **Slice API (`https://api.slice.so`)** — checkout, store-management execution, and slicer validation.

Applications still choose their own RPC, bundler, and paymaster transports. Bundler and paymaster helpers accept fully resolved upstream URLs (Wallet does not select or authenticate hosted providers). Passing `fetchSlicer` admits calls to targets the Slice API recognizes as slicers; passing `acceptedTokenApprovalSpenders` admits auxiliary ERC-20 approvals for token-funded sponsorship only alongside an accepted Slice intent.

## Provider

Use `createSliceWalletProvider()` from `@slicekit/wallet/provider`. It locks all account security metadata to Slice ID; apps may choose admitted chains and override RPC or bundler transports:

- **Custom viem transports:** Pass `chainTransports` in the second argument (filled by Wagmi connectors) to override the default RPC per chain unless `rpcUrl` is explicitly set.
- **Paymaster sponsorship:** Requests may pass an ERC-7677 `paymasterService` URL with canonical JSON-compatible context, or omit the URL to request Slice ID's paymaster on chains exposing `sliceSponsorship`. Pass `fetchSponsorshipRequest` to route Slice ID paymaster requests through a same-origin authenticated session route; if refused, the account pays its own gas.
- **Methods:** Exposes standard root-confirmed account, signature, and EIP-5792 call methods plus Slice's versioned session-permission methods. Does not advertise ERC-7710 or ERC-7715. Unmatched calls fall back to the visible root ceremony; calls to the account or its wallet contracts are rejected before any ceremony.

**Chains:** The deployment manifest tracks **Ethereum (1)**, **OP Mainnet (10)**, **Base (8453)**, and **Arbitrum One (42161)**, with `CosignedSessionSigner` and `SlicerRegistryHook` on Base alone (commerce remains Base-only). A chain is marked admitted in the generated manifest only once all required contracts and Slice Staker's approval of `KernelFactory` are verified in `packages/contracts/deployments/addresses.json` and `bun run generate:chains` is run. Anvil is admitted only for local development.

## Deployment Profile & Account Creation

The persisted `factoryVersion` field is an exact deployment-profile selector (unknown values and raw Kernel versions are rejected). The current profile is **`slice-kernel-v4-ep09-r1`**:

- **Contracts:** Kernel `0.4.0` (`zerodevapp/kernel` commit `437075d6fa371e123825a321f78f97c1161f84ac`, pinned in `packages/contracts/deployments/kernel-v0.4.0.json`), EntryPoint `0.9`, and `WeightedValidator` as the root validator.
- **Install & signature encoding:** A permission's signer install data is `permissionId ‖ execute` (granting ERC-7579 `execute` alone). ERC-1271 signatures prefix a 1-byte validation type before any ERC-7739 appendix: `0x00 ‖ signature` for the root, `0x02 ‖ permissionId ‖ signatures` for a permission.
- **Validity windows:** Kernel and EntryPoint `0.9` accept timestamps strictly after `validAfter` and through `validUntil`; session signers refuse to sign at `validAfter`.
- **In-place profile & reconstruction:** Replacing a contract updates `slice-kernel-v4-ep09-r1` in place. Use the registered-account APIs with the stored `factoryVersion` for durable reconstruction (`createSliceKernelPasskeyAccount` is a current-profile convenience surface for `SliceAccountClient`). Recovery codes carry no selector and default to the current profile.

### Account deployment & Slice Staker

`KernelFactory` derives each account address from its root/recovery creation installs and account index. Deployment calldata travels in two forms:

| Context | Factory & calldata | Why |
| --- | --- | --- |
| **UserOperations** (`account.getFactoryArgs()`) | Chain's `SliceStaker` calling `deployWithFactory(KernelFactory, deploy(...))` (`getKernelStakerFactoryArgs`) | ERC-7562 requires a staked factory when a first op touches root-validator storage for a new account, and `KernelFactory` cannot stake. Slice's bundler, paymaster, simulation, and checkout policies require this form. Throws if the manifest has no Staker (`contracts.sliceStaker`, owned by Slice's Safe on production chains; seeded on Anvil). |
| **Counterfactual proofs** (`account.getCounterfactualFactoryArgs()`) | `KernelFactory` directly (`getKernelFactoryArgs`), compressed through `Erc6492BootstrapFactory` where deployed | Used in ERC-6492 signatures and registry/consent/checkout proofs (`assertSliceWalletFactoryArgs`). Verifiers simulate it without stake or Staker approval, so signatures verify on any chain with Kernel regardless of future Staker state. `getSliceWalletUserOperationFactoryArgs` converts a proof to the UserOperation form. |

Recovery deploys through `KernelFactory` directly as well: its EOA payer submits the deploy call and `handleOps` directly to EntryPoint, bypassing bundlers and the Staker.

## Generic App Permissions

Any HTTPS origin (or loopback HTTP in development) can request a generic permission with no Slice app registration, API key, or domain allowlist.

### Rules & limits

An app supplies **1–16 rules** built from three templates (naming *what*, never *how much*):

- **Native transfer** (`native-transfer`) — ETH transfer to one recipient.
- **ERC-20 transfer** (`erc20-transfer`) — `transfer` of one token to one recipient.
- **Permit2 allowance** (`permit2-allowance`) — at most one per grant: max-uint256 ERC-20 `approve` to Permit2 (never lowering existing allowances) plus Permit2's allowance for one spender expiring no later than the grant. Revocation zeroes the allowance via Permit2 `lockdown` in the uninstall operation.

A grant may name any token; Slice ID currently approves ETH, USDC, and (on Base) EURC (`getSliceWalletPermissionTokens`).

| Dimension | Enforced by | Behavior |
| --- | --- | --- |
| **`spendingLimits`** | `SpendingLimitHook` | One entry per token in the grant's rules: an amount per `day` (resets 00:00 UTC) or `week` (resets Thu 00:00 UTC), or `"unlimited"` (flagged in Slice ID review; omitted from hook; all-unlimited grants install no hook). Counts all calls in every op/batch: net ETH outflow, ERC-20 transfers, and Permit2 allowances in full (must expire within the period and cannot be max `uint160`). Exceeding reverts. |
| **`feeLimit`** | `GasPolicy` | `{ sponsor }` requires that paymaster. Otherwise, the account pays up to its Slice ID `networkFees` setting (`getSliceWalletGrantFeeLimit`): default `appPermissions.defaultFeeLimitWei` (0.001 ETH/week on rollups, 0.005 ETH/week on Ethereum), a user-set daily/weekly cap, or none (sponsor-only). Counts worst-case op cost (`gas limits × maxFeePerGas`) in the UTC day/week it is signed. |
| **`expiry`** | `TimestampPolicy` | Required, up to end of year 9999 (`sliceWalletGrantLatestEndSec`); Slice ID flags grants longer than 30 days. |
| **`rateLimit`** | `RateLimitPolicy` | Optional `{ count, intervalSec }` (`count` 1–100, `intervalSec` ≥ 60 s). Lifetime UserOperation budget (not per-period refill): 1 op available immediately, +1 every `intervalSec` from start until `count` total ops run. Keep `(count - 1) × intervalSec` under grant lifetime so all `count` become usable. Counts UserOperations, not inner batch calls; one-use is `count: 1` with `intervalSec` equal to lifetime. |
| **No message signing** | `DenySignaturePolicy` | Appended to every app grant (enforced by `assertWalletPermissionSignsNoMessages`). Passes all UserOperations and refuses every ERC-1271 signature (permits, off-chain orders); only the root signs messages. |

**Key & lifecycle:** Each browser holds one non-extractable P-256 key per `(origin, account, chain, grant kind)`. Grants on other devices stay active alongside it. Replacing this browser's active grant revokes the previous one onchain (two passkey prompts if used, one if never used — deleting its key ends an unused grant). Consent displays origin, chain, expiry, raw addresses, token limits, fee payer/cap, and operation rate limit. Apps never supply signers, permission IDs, policy hashes, enable signatures, or UserOperations. Installed grants hydrated locally continue working through registry outages.

### Capability discovery & errors

`wallet_getCapabilities` returns per supported chain:

```ts
{
  slicePermissions: {
    version: "1",
    supportedTemplates: [
      "native-transfer",
      "erc20-transfer",
      "permit2-allowance"
    ]
  },
  // Present where Slice ID's paymaster sponsors operations:
  sliceSponsorship: { supported: true }
}
```

`slicePermissions` is separate from EIP-5792's `atomic` capability. Typed permission actions throw `SliceWalletPermissionUnsupportedWalletError` (`code: "SLICE_PERMISSIONS_UNSUPPORTED"`) when it is absent. Provider errors keep standard numeric EIP-1193/Slice codes: `-32602` (invalid input), `4100` (disconnected account or forbidden account/wallet-contract call), `4200` (unsupported method), and `4901`/`4902` (chain errors).

### EIP-1193 example

```ts
import type { Address } from "viem"
import {
  createSliceWalletPermissionRequest,
  grantPermissions,
  nativeTransferPermission
} from "@slicekit/wallet/permissions"
import { createSliceWalletProvider } from "@slicekit/wallet/provider"

const provider = createSliceWalletProvider({ chainIds: [8453] })
const [account] = (await provider.request({
  method: "eth_requestAccounts"
})) as [Address]

const request = createSliceWalletPermissionRequest({
  expiry: Math.floor(Date.now() / 1_000) + 3_600,
  rules: [
    nativeTransferPermission({
      recipient: "0x1111111111111111111111111111111111111111"
    })
  ],
  // Up to 0.01 ETH a day.
  spendingLimits: [
    { token: "native", amount: 10_000_000_000_000_000n, period: "day" }
  ]
})

const grant = await grantPermissions(provider, request)

const submitted = await provider.request({
  method: "wallet_sendCalls",
  params: [
    {
      version: "2.0.0",
      from: account,
      chainId: "0x2105",
      atomicRequired: true,
      calls: [
        {
          to: "0x1111111111111111111111111111111111111111",
          data: "0x",
          value: "0x2386f26fc10000"
        }
      ]
    }
  ]
})
```

Underlying RPC methods: `wallet_grantPermissions`, `wallet_getSessionPermissions`, `wallet_rotateSessionPermission`, and `wallet_revokeSessionPermission`. `grantPermissions` can also be requested via `wallet_connect` capabilities (required aborts on failure; `{ optional: true }` connects without it). Reconnection only hydrates exact existing matches and never prompts or rotates implicitly.

### Viem example

```ts
import type { Address } from "viem"
import { createWalletClient, custom } from "viem"
import { base } from "viem/chains"
import {
  createSliceWalletPermissionRequest,
  erc20TransferPermission,
  sliceWalletPermissionActions
} from "@slicekit/wallet/permissions"
import { createSliceWalletProvider } from "@slicekit/wallet/provider"

const provider = createSliceWalletProvider({ chainIds: [base.id] })
const [account] = (await provider.request({
  method: "eth_requestAccounts"
})) as [Address]
const client = createWalletClient({
  account,
  chain: base,
  transport: custom(provider)
}).extend(sliceWalletPermissionActions)

const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

await client.grantPermissions(
  createSliceWalletPermissionRequest({
    expiry: Math.floor(Date.now() / 1_000) + 7 * 86_400,
    rateLimit: { count: 10, intervalSec: 3_600 },
    rules: [
      erc20TransferPermission({
        token: usdc,
        recipient: "0x3333333333333333333333333333333333333333"
      })
    ],
    spendingLimits: [{ token: usdc, amount: 5_000_000n, period: "week" }]
  })
)

const { id } = await client.sendCalls({
  calls: [
    {
      to: usdc,
      data: "0xa9059cbb000000000000000000000000333333333333333333333333333333333333333300000000000000000000000000000000000000000000000000000000000f4240"
    }
  ]
})
await client.getCallsStatus({ id })

const [current] = await client.getPermissions()
if (current) {
  const rotated = await client.rotatePermission(current.permissionId)
  await client.revokePermission(rotated.permissionId)
}
```

### EIP-5792 execution semantics

Applications send standard EIP-5792 `2.0.0` payloads (`from`, `chainId`, `atomicRequired`, `calls[{to, data, value}]`); Slice Wallet selects authority and builds the Kernel UserOperation:

- **Promptless path:** Used only when the batch is non-empty and *every* call matches an active generic descriptor. Executes as one atomic UserOperation (consuming one rate-limit unit if configured).
- **Fallback & rejection:** Empty batches and calls to the account or its wallet contracts are rejected before any ceremony. Any unmatched target/selector/recipient/spender, expired grant, or chain/rate mismatch falls back to visible root confirmation. Multi-call batches are never split across permissions and never fall through to checkout or management keys.
- **Paymasters:** A grant with a fee sponsor executes only with that paymaster; other grants may be sponsored or self-funded without widening scope. Deadlines apply equally to both.

Slice commerce surfaces (Shop, Dashboard, API, automation) use their dedicated checkout, management, API, or automation authorities rather than generic app grants.

## Co-signed Commerce Authorities

Both Faster checkout and Store management use 2-of-2 `CosignedSessionSigner` permissions (Base-only): a non-extractable browser P-256 key proposes each operation, and Slice's policy co-signer signs a ≤ 120-second deadline (`validUntil`, enforced onchain with or without a paymaster) only after validating sender, origin, nonce mode, calls, policy, gas bounds, and expiry. Keys on other browsers stay independent.

### Store management

- The browser P-256 key signs via `signManagementOperation` (policy-checked in the signer frame).
- `SlicerRegistryHook` restricts store calls onchain to canonical Slicers. Restricting hook configuration to product/variant hooks is checked by the frame, SDK, and Slice co-signer (not onchain).
- Revoking a key needs no transaction: Slice stops co-signing immediately; modules remain installed until uninstalled or expired.

### Faster checkout, budgets & reservations

- **Origin isolation:** Slice ID creates, holds, and uses the per-browser `(account, chain)` key; the signer frame admits only Slice's trusted checkout origin.
- **Deterministic ERC-20 batch:** Fresh aggregate approvals per checkout currency in deterministic token order, followed by one canonical `ProductsModule.buy` or `ProductsModule.pay`. Missing, duplicate, reordered, or under-approvals are rejected; buffered approvals reserve their full authorized amount against the budget.
- **Shared account budget:** All browser keys share one daily and monthly fiat limit (`sliceWalletCheckoutCurrencies`, half-open UTC days/months; payments priced in USD and converted at payment time; `0` disables a window). Connection checkout keys spend a lifetime allowance in USD micros instead.
- **Terms & commitment:** Terms live off-chain, signed once by the account without gas as EIP-712 `FasterCheckoutTerms(address account, string currency, uint64 daily, uint64 monthly, uint64 version, bytes32 salt)` (domain `Slice ID Faster checkout`, version `1`, chain-bound; `getSliceWalletCheckoutTermsTypedData`, verified via ERC-1271 or ERC-6492). Slice keeps the highest version. Key installs commit to `hashSliceWalletCheckoutTerms` (salted keccak256) or reference the existing `(version, termsHash)`.
- **Pending reservations:** Pending variants sharing one full Kernel nonce reserve only the maximum still-viable quote. Confirmed inclusion finalizes the quote; reverted inclusion releases allowance while consuming the nonce; only latest-block proof of non-inclusion frees a nonce. Evidence fails closed during RPC outages.

## Recovery

Recovery restores root control—installing the recovered passkey as `WeightedValidator`'s sole owner under a fresh salt, voiding all earlier approvals—through a timelocked `[onUninstall, onInstall]` lifecycle. It cannot make account self-calls, administer arbitrary modules, or upgrade implementations, and never reverses confirmed transactions.

### Guardians & recovery codes

Every guardian is a `WeightedSigner` member (`createSliceWalletRecoveryGuardians`):

- **Recovery code (`SLW-…`):** Crockford base32 payload (`encodeSliceWalletRecoveryCode`) carrying origin chain, account & index, 32-byte seed, creation passkey ID hash & public key, full guardian set (ids, weights, threshold), checksum, and (for existing accounts) creation installs. HKDF-SHA-256 derives a secp256k1 key (also the gas payer) and a leanSPHINCS key (`deriveSliceWalletRecoveryCodeKeys`, `createSliceWalletRecoveryCodeSigner`), combined as a 2-of-2 composite key (`getSliceWalletRecoveryCodeCompositeKey`).
- **Passkey guardian:** 2-of-2 composite of its P-256 key and PRF-derived leanSPHINCS key (`sliceWalletRecoveryGuardianPrfInput`), distinct from its owner key.
- **Wallet guardian:** Ethereum address (`getSliceWalletRecoveryGuardianId`). Any guardian set containing a wallet is not quantum-safe.

With a recovery code and `n` other guardians (choosing threshold `k`):
- **Code alone *or* `k` others:** code weight `k`, threshold `k`.
- **Code *plus* `k` others:** code weight `n − k + 1`, threshold `n + 1`.
- **Code alone:** weight `1`, threshold `1`.

### Multi-chain execution (`@slicekit/wallet/recovery-runtime`)

`createSliceWalletRecoveryRuntime` recovers the account across every environment chain where the guardians are active, authorization chain first, with one bounded state read per chain and no log queries or Slice backend calls:

- **Account input:** Recovery codes carry the account address; approving guardians read it from the request link; a wallet starting recovery takes the account address (`parseSliceWalletRecoveryAccountAddress`, `unlockSliceWalletRecoveryWallet`) and sibling recovery wallets (`getSliceWalletRecoveryWalletCandidates`), optionally prefilled from the ID registry (`lookupSliceWalletRecoveryWalletAccounts`).
- **Per-chain outcomes:** Chains without matching guardians, undeployable counterfactual accounts, or unreachable RPCs are reported in `status.leftOut` while remaining chains proceed. Recovery codes deploy missing accounts from their embedded creation installs; wallet/passkey guardians deploy only when given creation material. Unreachable chains retry until recovery starts.
- **Independent self-hosted recovery:** Slice ID's `/recover` page and the standalone, reproducible self-hosted recovery app run this same runtime against user-chosen RPCs without `id.slice.so` (needed only to bind the recovered account to a Slice ID passkey).

### Generations, nonces & approvals

- **Generations (0–7):** Because `ScopedCallPolicy` deprecates removed permission IDs permanently, re-adding a previous guardian set installs under the next salt generation (`sliceWalletRecoveryGenerationLimit = 8`). Setup reads all 8 generations in one call (`readSliceWalletRecoveryGenerations`) and picks the lowest usable everywhere (`selectSliceWalletRecoveryGeneration`). Every approval binds `configurationHash` (`getSliceWalletRecoveryConfigurationHash`).
- **Nonce keys & zero-fee ops:** Each request picks a random 2-byte Kernel nonce key (`1..65535`) unused on every chain (`getSliceWalletRecoveryNonceKey`). Proposal runs at sequence `0` (`buildRecoveryProposalCall`, starting the timelock onchain) and pre-signed execution at sequence `1`, both zero-fee with fixed gas limits (`sliceWalletRecoveryOperationGas`). An EOA payer (the recovery code's secp256k1 key or a host-held key) deploys missing accounts via `KernelFactory` and calls EntryPoint `handleOps` directly, paying gas on each chain. Chains on a different guardian generation need a separate request.
- **Guardian signatures:** Signed in `WeightedSigner`'s chain-agnostic EIP-712 domain (`WeightedSigner`, version `0.0.1`). All guardians except the last sign `Proposal` (excluding gas); the initiator signs last over `WeightedUserOperation`. Packed approvals lead with key type (`encodeSliceWalletSecp256k1Approval`, `encodeSliceWalletKeyApproval`, composite digest via `getSliceWalletCompositeKeyDigest`). Approval codes (`SLA2-`) bundle one guardian's approvals for both ops (`signSliceWalletRecoveryCodeApproval`, `signSliceWalletRecoveryPasskeyApproval`, `signSliceWalletRecoveryApproval`). Sessions journal requests before signing; a signed finish bundle can be submitted by anyone after the delay.
- **Stopping a request:** Any root passkey can burn the request's nonce key twice (`buildRecoveryRequestBurnCalls`, EntryPoint `incrementNonce`) and optionally cancel pending proposals. Reaching sequence ≥ 2 invalidates both signed ops permanently on that chain. Replacing guardians installs a new permission ID, voiding all prior signatures.

## Passkeys & Multi-Chain Account Changes

Each Slice ID device is one `WeightedValidator` owner (weight `1`, threshold `1`): a 97-byte key combining its uncompressed P-256 passkey (65 B) and derived leanSPHINCS key (32 B), wrapped in `CompositeKeyVerifier` (threshold `2`, both signing; while `LeanSphincsVerifier` is not yet deployed, a zeroed leanSPHINCS half builds a 1-of-1 composite key with the passkey alone).

Chains keep independent state and nonces; an account's desired configuration lives in one signed **target** row, and each chain catches up from its own state via one bounded read and no log queries.

### Root owners & hashes

- **Install data:** `abi.encode(address[] owners, uint24[] weights, uint24 threshold, bytes32 salt)` with owner IDs (`getSliceWalletOwnerId`, low 20 bytes of `keccak256(CompositeKeyVerifier ‖ compositeKey)`) strictly ascending (`encodeSliceWalletRootInstallData`, `readSliceWalletRootInstallData`). Creation uses zero salt; recovery installs the recovered owner alone under a fresh salt.
- **Mutations:** `addOwner(ownerId, 1)` and `removeOwner(ownerId)` called by the account. Removed owner IDs are permanently blocked; the last owner cannot be removed.
- **Approvals:** One ERC-7913 composite approval (`encodeSliceWalletRootApproval`) of `getSliceWalletCompositeKeyDigest(getSliceWalletRootApprovalHash)` from a single prompt.
- **`installHash(account)`:** Keccak256 of the latest install data (or creation install data when counterfactual, `getSliceWalletRootInstallHash`), signed by every approval (`WeightedUserOperation`, `Proposal`, `WeightedMessage`). Preserved by `addOwner`, `removeOwner`, and lowering weights; rekeyed by `setThreshold` or raising weights (voiding prior approvals).
- **`configurationHash(account)`:** Starts at `installHash`, chaining `keccak256(abi.encode(prev, keccak256(callData)))` on every owner change. Stored by the indexer.
- **Reads & utilities:** `readSliceWalletRoot` reads root, `installHash`, and requested owner weights in one call (total weight detects unlisted owners); `SliceWalletIndexedRootReader` reads `{ deployed, owners, signers }` from Slice's index. `getSliceWalletPasskeyCode` formats a passkey's 80-bit SHA-256 prefix in Crockford base32 (`XXXX-XXXX-XXXX-XXXX`) for cross-device comparison. `parseSliceWalletAccountSignature` and `readSliceWalletRootSignaturePasskeys` inspect raw or ERC-6492 root signatures off-chain.

### Multi-operation Merkle approvals

One passkey prompt can approve operations across multiple chains simultaneously (`WeightedValidator` prefix `0xff`):

`0xff ‖ root(32) ‖ count(1) ‖ proof ‖ proposalRoot(32) ‖ count(1) ‖ proof ‖ approvals`

Sorted-pair Merkle trees cover final operation hashes (`WeightedUserOperations(bytes32 root)`, signed by the last approver) and proposal hashes (`WeightedProposals(bytes32 root)`, signed by earlier approvers), both chain-agnostic. Single-approver operations omit the proposal proof (`getSliceWalletRootOperationsTree`, `getSliceWalletRootOperationsApprovalHash`, `encodeSliceWalletRootOperationsSignature`). Fees are priced using the tree's maximum proof depth beforehand (`getSliceWalletRootOperationsProofLevels`).

### Account changes & target row

A change adds a passkey (`add`), removes one (`remove`), or sets/replaces/disables recovery (`recovery`), producing a new `SliceWalletAccountTarget` via `applySliceWalletAccountTargetChange`:

| Field | Meaning |
| --- | --- |
| `account` | Smart account address |
| `version` | Strictly increments by 1 per target |
| `owners` | Active passkeys `{ credentialIdHash, publicKey }` in ascending owner ID (1–16) |
| `recovery` | `{ permissionId, recoveryGuardians }` or `null` |
| `removed` | Removed passkeys `{ credentialIdHash, publicKey, version }` (0–16; never in `owners`, pruned once no chain holds them via `selectSliceWalletAccountTargetRemoved`) |

1. **Per-chain op (`prepareSliceWalletAccountChange`):** Chain-bound on rotation nonce key `1` (`sliceWalletChainRotationNonceKey`; normal ops use key `0`), priced with 2× base-fee headroom, built from that chain's state (`buildSliceWalletAccountTargetCalls`), deploying via `SliceStaker` if counterfactual and the signer is a creation owner.
2. **Replayable catch-up copy:** Zero-fee, replayable op at `getSliceWalletAccountChangeCopyNonce` (`version - 1`). Advances rotation nonce key `1` (invalidating stale per-chain ops), applies the change, and writes the target markers (`buildSliceWalletAccountChangeCopyCalls`). Chains missing up to 16 copies can catch up in order and repay those copies plus deployment in their own op (`repaysGas`).
3. **Cross-chain fee cover:** `coverSliceWalletAccountChangeOperations` lets one funded chain's op cover another chain's zero-fee op when no paymaster or local ETH is available.
4. **One approval:** Merkle root over all per-chain ops + catch-up copy (`getSliceWalletAccountChangeApproval`, `signSliceWalletAccountChange`), after paymaster fields are attached. Gas is sized by call kind, owner count, and creation (`getSliceWalletAccountChangeGas`, accounting for EntryPoint 0.9's 10% unused-call-gas penalty).
5. **Zero-prompt target binding:** Each op ends with two `setNonce` marker calls (`buildSliceWalletAccountTargetMarkerCalls`): `sliceWalletAccountTargetVersionKey → version` and `getSliceWalletAccountTargetKey(hash) → 1`. A `SliceWalletAccountTargetProof` (`{ signer, chainId, userOperation }`, from `getSliceWalletAccountChangeProof`) proves off-chain (`verifySliceWalletAccountTargetProof`, `verifySliceWalletSignedOperation`) that `signer` signed this target at `idOrigin`—not that `signer` is an active owner on any chain.
6. **Client application:** `getSliceWalletAccountTargetScope` scopes `readSliceWalletAccountState`; `resolveSliceWalletAccountTargetAction` checks proof, zero install-nonce floor, monotonic version marker, and authority of both row signer and acting passkey (`hasSliceWalletAccountTargetAuthority`, `isSliceWalletAccountTargetOwner`), returning `{ apply: true, marked }` or a refusal reason (`proof_invalid`, `floor_raised`, `not_above_version`, `signer_without_authority`, `acting_without_authority`). `holdsSliceWalletAccountTarget` checks actual onchain state (never markers). `buildSliceWalletAccountTargetCalls` emits only diffs, in order: stop cancels/burns → owner additions → owner removals → recovery changes → caller calls → markers.

The relay call policy (`@slicekit/wallet/execution`) admits `setNonce` on key `0` (chain-bound), the version key, and a target key at `1`; `addOwner` (weight 1), `removeOwner`, root installs (≥ 1 owner), and copy rotation-key bumps. App calls never reach `WeightedValidator`.

### Stopped recovery requests

Signed stops are stored beside the target (not inside it), bounded by `sliceWalletRecoveryStopLimits`: **8 entries**, **4,096 bytes** of call data, and **32,768 bytes** of signature each (`parseSliceWalletRecoveryStopEntry`):

| | One-prompt stop | Evidence of a fee-paying stop |
| --- | --- | --- |
| **Shape** | `{ signer, userOperation }` | `{ chainId, signer, userOperation }` |
| **Calls** | Two burns of one request's nonce key only | Proposal cancels and request burns (≥ 1 key burned twice) |
| **Nonce** | Replayable root key under the request's stop nonce key (`getSliceWalletRecoveryStopNonceKey`) | Chain-bound rotation key (`1`) |
| **Fee** | Zero (relayer gas) | Signed fee |
| **Execution** | Any chain where account exists & signer is an owner; anyone can submit | Only on its signed chain; never re-sent |
| **Helpers** | `buildSliceWalletRecoveryStop`, `parseSliceWalletRecoveryStop`, `verifySliceWalletRecoveryStop` | `parseSliceWalletRecoveryStopEvidence`, `verifySliceWalletRecoveryStopEvidence` |

- `verifySliceWalletRecoveryStopEntry` verifies either form off-chain; `getSliceWalletRecoveryStopRequests` extracts all twice-burned request keys; `hashSliceWalletRecoveryStopEntry` identifies an entry by op hash + signer credential; `resolveSliceWalletRecoveryStopAction` returns `send`, `ended`, `spent`, `earlier_stop_missing`, `signer_without_authority`, or `no_code`.
- An entry's signature proves only that its named key signed it (not ownership). One-prompt stops rely on onchain validation; passkeys folding burns into their own ops require `hasSliceWalletAccountTargetAuthority` on that chain.
- A nonce sequence ≥ 2 ends only requests starting at sequence `0`; a fresh guardian request signed from the higher sequence requires another stop.

## Relaying (`@slicekit/wallet/server`)

`src/relay/` implements the chain-facing relayer that submits account changes via EntryPoint `handleOps` from a funded EOA holding none of the account's keys (the op beneficiary). It requires only stored account rows and one state read per chain.

### Admitted operations (`parseSliceWalletRelayOperation`)

Every op must target the account and be signed by an active, non-removed owner in the account's rows. Recovery proposals and executions are never relayed.

| Kind | Scope & fees | Gas caps (`sliceWalletRelayLimits`) |
| --- | --- | --- |
| **`change`** | Chain-bound rotation key (`1`); paid by account/paymaster (or zero-fee if covered by another chain); may deploy via `SliceStaker` | ≤ 1,600,000 verification, ≤ 1,300,000 call, ≤ 5,000,000 `preVerificationGas`; total + 200,000 overhead ≤ 2,500,000 (`gas_above_cap`) |
| **`copy`** | Replayable zero-fee catch-up copy (`getSliceWalletRelayStoredCopies`), ending with target markers | ≤ 800,000 verification, ≤ 1,300,000 call, `0` `preVerificationGas`; total + 200,000 ≤ 2,500,000 |
| **`stop`** | Zero-fee one-prompt recovery stop (`signedGas`) | 800,000 verification, 1,000,000 call, `0` `preVerificationGas` |

### Planning, pricing, simulation & bounds

- **Sponsorship:** Standalone copies, stops, or pre-change deployments without copies run only on chains the caller marks `sponsored` (`not_sponsored`, `no_code` otherwise). Copies and deployments paired with a paying change run on any chain. Slice's production relayer sponsors no chain.
- **Planning (`getSliceWalletRelayScope`, `planSliceWalletRelay`):** Determines `current` state from chain reads (never markers) and builds steps (`deploy` → ≤ 16 missing `copy` ops → `operation`). Checks ETH + EntryPoint deposit prefund (`getSliceWalletRelayShortfall`) before simulation. Never deploys for a stop.
- **Simulation (`simulateSliceWalletRelay`):** Single `eth_simulateV1`; passes only if every call succeeds and post-state shows each step's effect (`showsSliceWalletRelayEffect`, `UserOperationEvent`).
- **Pricing (`getSliceWalletRelayQuote`, `getSliceWalletRelayOperationGas`):** 15% margin above expected next-block base fee + tip (max fee = 2× base fee + priority fee). `preVerificationGas` covers `fixed + perByte × size` plus 15% above read L1 data fee (`readSliceWalletRelayDataFeePerByte`), topped up to a minimum margin of `0.000003 ETH` (rollups) or `0.00001 ETH` (Ethereum), raising fees if `preVerificationGas` hits its cap.
- **Batching (`cutSliceWalletRelayBatch`, `dryRunSliceWalletRelayBatch`):** Per-chain queue holds ≤ 64 ops; batches carry ≤ 8 ops (one per account) within 8,000,000 gas and the chain's cost ceiling. Dry-run via one `eth_simulateV1` drops EntryPoint AA failures and reverting calls (`calls_reverted`), keeping self-funded batches only while repayments cover cost (`getSliceWalletRelayWorth`, `fee_below_cost`).
- **Transaction gas limits (`getSliceWalletRelayGasLimit`, `getSliceWalletRelayBatchGasLimit`):** Deployments use simulated gas × 1.25 (≤ 1,500,000); ops use signed limits + 200,000 overhead. On Arbitrum, `l1Gas × 1.25` (`readSliceWalletRelayDataFee`) is added above the caps (`readSliceWalletRelayDataFees` batches via Multicall3 on OP Stack, direct calls to `NodeInterface` on Arbitrum).
- **Node RPC (`createSliceWalletRelayNode`, `readSliceWalletRelayFees`):** Single non-retried HTTP call returning result, refusal, or no answer.
- **Request bounds (`sliceWalletRelayLimits`):** 720,896-byte (704 KiB) relay request body, ≤ 8 chains, ≤ 8 ops/request, ≤ 16 copies/plan; 12,288-byte status read (≤ 18 step IDs/chain); 1,024-byte terms read.

## Testing

```bash
bun run build
bun run type-check
bun run test
```

`bun run test` runs the unit and integration test suite.

For real two-chain contract tests (Anvil chain IDs `10` and `8453`, seeded with `SeedKernel.s.sol`), run `bun run test:e2e:account-changes`. It exercises recovery by recovery code, by two wallet guardians, across guardian generations, and request cancellation across chains. Each run isolates ports (`--port 0`), temporary Foundry output/cache directories, and PID/start-time-tracked teardown (`scripts/lib/local-chain-run.sh`). Requires Foundry (`anvil`, `forge`, `cast`), Bun, `jq`, installed contract dependencies (`forge soldeer install` in `packages/contracts`), and `SEED_KERNEL_SOURCE_RPC` (any Base RPC URL) or `SLICEGLOBAL_INTERNAL_ALCHEMY_ID` in `.env` so seeding can copy EntryPoint and the P-256 verifiers from Base.
