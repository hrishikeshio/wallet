# `@slicekit/wallet`

The low-level Slice Wallet implementation. It constructs and operates
passkey-controlled Kernel v4 smart accounts, implements the trusted signing and
signer-frame protocols, routes policy-scoped execution, exposes a portable
EIP-1193/EIP-5792 provider, and implements wallet recovery.

> [!WARNING]
> `@slicekit/wallet` is in beta and has not been audited. Do not use it in
> production or to secure funds you cannot afford to lose. Expect breaking
> changes before a stable release.

## Package scope

`@slicekit/wallet` owns the full low-level Wallet domain:

- runtime-neutral account, permission, policy, deployment-profile, chain,
  Kernel encoding, hashing, recovery, and execution-admission behavior;
- Kernel v4 smart-account construction and client transports;
- passkey root, device, permission, recovery, and signer-frame ceremonies;
- non-extractable browser P-256 session keys and permission execution;
- the framework-neutral EIP-1193/EIP-5792 provider and low-level permission
  actions;
- checkout, store-management, bundler, paymaster, and recovery execution
  clients used by Slice-owned surfaces; and
- wallet credential-registry clients, proofs, and server-side account
  reconstruction helpers.

It deliberately does not own:

- Wagmi connectors, Wagmi permission actions, application authentication,
  delegated API sessions, or identity UI;
- Solidity modules and deployment facts — those live in the sibling
  [`contracts`](https://github.com/slice-so/wallet/tree/main/packages/contracts)
  project.

Install this package directly when building a wallet host, signer surface,
recovery surface, custom provider/Viem integration, or wallet infrastructure.

## Installation

```bash
npm install @slicekit/wallet
```

## Security Boundary

- Root passkey operations run only in a visible trusted ceremony.
- Promptless session keys are non-extractable P-256 `CryptoKey` objects owned by the origin-isolated signer frame.
- Parent applications receive public metadata and signatures, never private-key bytes.
- Delegated calls are checked against the same canonical policy descriptor in the ceremony, frame, SDK, and onchain permission.
- Unsupported or opaque calls stay root-confirmed.
- General ERC-8128 API sessions use a separate delegated signing key (server-held P-256 by default in Slice ID), with explicit EOA support. Their canonical delegate ID may be a case-sensitive JWK thumbprint. HTTP grants confer no onchain wallet authority.
- Non-browser integrations can use a dedicated scoped signing adapter through `@slicekit/wallet/server`. Store-management consent can restrict exact operations and one store per descriptor. Browser keys are never exported; unattended custody, permission installation and revocation must be implemented by the integrating connector. Checkout and store-management keys still require Slice's policy co-signing.
- The account ceremony can exchange one opaque extension value. The host owns
  preparation, parsing, binding, completion, and persistence of any
  [ERC-8128](https://github.com/slice-so/erc8128) session; Wallet does not
  understand authentication claims or delegations.

## Entry Points

- `@slicekit/wallet`: account and credential construction, ceremony clients,
  signer-frame clients, P-256 keys, recovery secret formats, and wallet types.
- `@slicekit/wallet/protocol`: runtime-neutral protocol values, chain
  manifests, account prediction, permissions, authorization, factory
  validation, recovery values, and shared types.
- `@slicekit/wallet/kernel`: Kernel v4 ABIs, constants, deployment profiles,
  nonce and permission encoding, factory derivation, and typed data.
- `@slicekit/wallet/policy`: canonical permission descriptors, hashes,
  serialization, validation, and call matching.
- `@slicekit/wallet/provider`: the portable EIP-1193/EIP-5792 provider,
  canonical configuration, errors, and provider protocol.
- `@slicekit/wallet/permissions`: generic permission request builders,
  EIP-1193 actions, and the Viem wallet-client extension.
- `@slicekit/wallet/frame`: the isolated signer-frame controller, wire
  protocol, and session store.
- `@slicekit/wallet/execution`: Kernel account clients and transports plus
  runtime-neutral admission policies and low-level checkout, management,
  bundler, and paymaster execution helpers.
- `@slicekit/wallet/recovery`: timelock proposal, cancellation, and root
  rotation operations.
- `@slicekit/wallet/server`: server-safe account reconstruction, wallet
  credential classification, registry proof, device, root, and recovery
  helpers plus the protocol server surface, and what verifies an account's
  target and its stored stops with no chain read and plans a relay of them.
  It is not an application request verifier.
- `@slicekit/wallet/ceremony-routes`: the canonical embedded-dialog and
  broker-required ceremony route sets.
- `@slicekit/wallet/service-origins`: `getSliceServiceOrigin`, the origins of
  the Slice services the package reaches.
- `@slicekit/wallet/testing`: `createAccountChain`, an in-memory account-chain
  simulator; `checkoutCeremonyFixture`, a checkout request and matching user
  operation; and `signTestPasskeyApproval`, a passkey's packed approval of a
  challenge, signed with a test P-256 key at a given origin. These fixtures
  are intended for tests and are not exported from the package root.

Server and infrastructure consumers should import only the explicit
`/protocol`, `/kernel`, `/policy`, `/execution`, or `/server` entry point they
need. The package root is the client/account surface and is not an umbrella
barrel for server runtimes.

The ABIs of the wallet's contracts (Slice's modules, the vendored ZeroDev
modules, the Kernel Staker and EntryPoint v0.9's interface) are generated from
their sources and exported by `@slicekit/abi/wallet`.

Bundler and paymaster helpers receive fully resolved upstream bundler and
paymaster URLs. Wallet does not select or authenticate hosted providers. Given
a `fetchSlicer`, they also admit calls to targets the Slice API recognizes as
slicers, asking it through that fetch. A host that supports token-funded
sponsorship may pass that provider's approval addresses through
`acceptedTokenApprovalSpenders`; Wallet treats those addresses as auxiliary
approval targets only when the same operation also contains an accepted Slice
intent.

## Slice services

The package always reaches Slice's hosted services: Slice ID
(`https://id.slice.so`) for ceremonies, the signer frame and the credential
registry; the ID registry (`https://id-registry.slice.so`) for Slice's public
wallet bundler/paymaster transports; and the Slice API (`https://api.slice.so`)
for checkout, store-management execution and slicer validation. Nothing
configures that: no option, parameter or environment variable points the package at another
deployment. Applications still choose their own RPC, bundler and paymaster
transports.

## Provider

Use `createSliceWalletProvider()` from `@slicekit/wallet/provider`. The canonical factory always uses Slice ID and fixes all account security metadata; applications may select admitted chains and override only RPC and bundler transports. The provider's second argument may hand it the app's own viem transport for each chain (`chainTransports`, which the Slice ID Wagmi connector fills from Wagmi's): the wallet reads that chain through it in place of the default RPC, unless the app names that chain's `rpcUrl`. A request may supply its own ERC-7677 paymaster URL and canonical JSON-compatible context, or ask for sponsorship with a `paymasterService` capability naming no URL: on a chain where Slice ID sponsors operations (`sliceSponsorship` below), Slice ID's own paymaster then sponsors what its policy covers. Applications using Wagmi can adapt this public provider through a custom connector.

The provider exposes root-confirmed account, signature, and call methods plus Slice's versioned session-permission methods. Slice does not advertise ERC-7710 or ERC-7715 compatibility. Calls that do not match an active Slice permission are sent through the visible root ceremony, except calls to the account or its wallet contracts, which are refused before any ceremony.

The generated manifests currently leave Ethereum, OP Mainnet, Base, and Arbitrum One **unadmitted**: the Kernel release, Slice's Staker and the earlier modules are recorded on all four, but the modules the SDK installs (`WeightedValidator`, `ScopedCallPolicy`, `TimelockPolicy`, `WeightedSigner`, `DevicePolicy` and, for checkout, `CosignedSessionSigner`) have no runtime recorded on any of them yet. Anvil is admitted only for Slice's own development against its local services. Configured chain IDs and intended address parity do not establish production support; resolve authoritative deployment inputs and regenerate/verify the profile before advertising it. Slice commerce contracts and policies remain Base-only.

## Deployment profiles

The retained `factoryVersion` field is a deployment-profile selector, not only a Kernel version label. The current profile is `slice-kernel-v4-ep09-r1`: Kernel `0.4.0` behind its pinned ERC-1967 proxy and factory, EntryPoint `0.9`, and `WeightedValidator` as the root validator. Only the exact profile ID is accepted; raw Kernel version labels and unknown values are rejected.

The Kernel contracts are built from `zerodevapp/kernel` commit `c960b42d2ed4adb0d5328f6e762962debdf8e57a` by `packages/contracts/scripts/build-kernel-release.sh`; see the wallet contracts README. Against that release, a permission's signer install data is `permissionId ‖ execute`, which grants the permission the ERC-7579 `execute` selector alone. ERC-1271 signatures lead with the one-byte validation type: `0x00 ‖ signature` for the passkey root and `0x02 ‖ permissionId ‖ signatures` for a permission, before any ERC-7739 appendix. Kernel and EntryPoint `0.9` accept a validity window strictly after `validAfter` and through `validUntil`, and the session signers refuse to sign at `validAfter`.

The profile is edited in place: a replaced contract changes `slice-kernel-v4-ep09-r1` itself, and earlier contracts are not supported. New credentials store the canonical profile ID. Recovery codes have no selector field and therefore default to the current profile; this is defaulting, not alias resolution.

Recovery restores passkey root authority (the recovered passkey as WeightedValidator's sole owner, under the recovery's own salt) through the existing timelocked uninstall/install lifecycle. It does not authorize account self-calls, arbitrary module administration, or implementation upgrades.

A recovery proposal is the account's own call to TimelockPolicy's `createProposal` (`buildRecoveryProposalCall`), inside the calldata the recovery signer signs, and its delay starts when the operation runs. Both the proposal and its execution carry no fee and fixed gas limits (`sliceWalletRecoveryOperationGas`): they charge the account nothing, and whoever sends them to EntryPoint pays for the transaction, so an execution signed with its proposal can be sent by anyone once the delay passes. The recovery permission's ScopedCallPolicy admits only that proposal and the root validator's uninstall and install.

`createSliceKernelPasskeyAccount` intentionally remains a current-profile convenience surface for `SliceAccountClient`. Durable credential reconstruction uses the registered-account APIs and passes the persisted `factoryVersion` selector explicitly.

### Account deployment and the Slice Staker

An account is created by `KernelFactory`, which derives its address from the root and recovery packages and the account index. Two forms of that deployment travel:

- **UserOperations** (`account.getFactoryArgs()`) name the chain's Slice Staker as factory and `deployWithFactory(KernelFactory, deploy(...))` as factory data (`getKernelStakerFactoryArgs`). Bundlers enforcing ERC-7562 accept a first operation that touches the root validator's storage for the new account only through a staked factory, and `KernelFactory` cannot stake; Slice's Staker forwards to it and holds the stake. Slice's bundler, paymaster, simulation and checkout policies admit only this form, and only with the chain's own Staker. The manifest's `contracts.sliceStaker` is null until Slice's multisig exists, and an account on such a chain cannot build a deployment operation (`getFactoryArgs` throws); the local Anvil manifest names the Staker seeding deploys.
- **Counterfactual proofs** (`account.getCounterfactualFactoryArgs()`) carry the `KernelFactory` call itself (`getKernelFactoryArgs`). ERC-6492 signatures wrap it (compressed through the ERC-6492 bootstrap factory where it is deployed), as do the `accountFactory`/`accountFactoryData` that registry, consent and checkout proofs send and `assertSliceWalletFactoryArgs` reads. A verifier simulates it without any stake or approval, so a counterfactual signature verifies on every chain with Kernel, including Ethereum (the authorization chain) before Slice stakes there, and stays valid whatever the Staker's owner approves later. `getSliceWalletUserOperationFactoryArgs` turns a proof into the operation's form.

Recovery deploys through `KernelFactory` directly too: its payer sends the deploy call itself before any recovery operation, and submits those operations to EntryPoint itself, so no bundler validates them and recovery never depends on the Staker being provisioned or approving `KernelFactory`.

## Generic app permissions

Any HTTPS application can request a generic permission. Loopback HTTP origins are accepted for local development. Integration requires no Slice app registration, API key, app ID, or domain approval; the wallet host handles the visible consent ceremony and metadata persistence.

The application supplies one to 16 rules built from four templates:

- native transfer;
- ERC-20 `transfer`;
- ERC-20 `approve`;
- ERC-20 `transferFrom`.

Every grant has one shared limit on its UserOperations, `rateLimit: { count, intervalSec }`, and an `expiry` no later than the end of year 9999 (`sliceWalletGrantLatestEndSec`); Slice ID's review says how long a grant lasts when that is more than 30 days. The name is the upstream policy's (`RateLimitPolicy`); what it enforces is a budget for the grant's whole life, not a rate per period. `count` (1–100) is how many UserOperations the grant can ever run. The first can run as soon as the grant is approved, and one more becomes available every `intervalSec` (60 seconds through the grant lifetime) after that, counted from the grant's start: one not used yet stays available, so several can run close together after a pause, and nothing refills once `count` have run. An operation whose turn comes after `expiry` never runs: keep `(count - 1) × intervalSec` shorter than the lifetime for all `count` to become available before the grant ends. The limit counts delegated UserOperations, not inner calls. One-use access is `count: 1` with an interval equal to the requested lifetime. Each browser keeps one active grant for each exact origin, account and chain. A new grant is added beside the ones other devices hold, which stay active. When it replaces this browser's own earlier grant, the provider revokes that one onchain: two passkey prompts, one when the old grant was never used (deleting its key ends it). Revocation uninstalls a grant that has been used; a grant never used ends when its key is deleted.

The browser key is a non-extractable P-256 key isolated by exact origin, account, chain, and grant kind. Generic execution requires its signature plus Slice's `ScopedCallPolicy` and the standard Kernel-compatible Timestamp and Rate Limit policies. ScopedCallPolicy validates every leg of an atomic batch against the granted rules; value and amount limits apply per inner call, while the limit on operations counts the batch as one UserOperation. The key signs UserOperations only: every app grant ends with `DenySignaturePolicy`, a Slice policy without state or configuration that passes every operation and refuses every signature request, so the account's ERC-1271 answer to any message or typed data signed with the key (a token permit, an off-chain order) is invalid. `assertWalletPermissionSignsNoMessages` refuses to build a grant whose policies would let a message through; messages are signed by the passkey. The consent ceremony displays the canonical origin, chain, expiry, raw target/token and recipient/spender addresses, maximum amount, operation, and the limit on operations: how many in total, and how often one more becomes available. The app never supplies a signer, permission ID, policy hash, enable signature, or UserOperation. Registry metadata is not execution authority, so an already installed, locally hydrated grant remains usable through an auth-registry outage.

Apps never change the account: Slice ID's root window refuses an app operation that calls the account or one of its wallet contracts, except whole uninstalls of installed app grants, each proven by that grant's own session key over the operation's call data (`grantRevocationProofs`, signed without a prompt by the signer frame's `signGrantRevocationProof`).

### Capability discovery and errors

`wallet_getCapabilities` returns a namespaced `slicePermissions` capability for each supported chain:

```ts
{
  slicePermissions: {
    version: "1",
    supportedTemplates: [
      "native-transfer",
      "erc20-transfer",
      "erc20-approve",
      "erc20-transfer-from"
    ]
  }
}
```

On a chain where Slice ID sponsors operations, it also returns `sliceSponsorship: { supported: true }`: a `paymasterService` request without a URL goes to Slice ID's own paymaster. Where that paymaster sponsors nothing, the operation goes unsponsored and the account pays its own gas; a paymaster the app names is never dropped.

This is separate from the `atomic` EIP-5792 capability. A wallet may support EIP-5792 without supporting Slice permissions or promptless execution. The typed actions check `slicePermissions` and throw `SliceWalletPermissionUnsupportedWalletError` with code `SLICE_PERMISSIONS_UNSUPPORTED` when it is absent, including when the wallet does not implement capability discovery. Provider errors otherwise retain their numeric EIP-1193/Slice codes, including `-32602` for invalid input, `4100` for a disconnected account or a call to the account or its wallet contracts, `4200` for an unsupported method, and `4901`/`4902` for chain errors.

### EIP-1193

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
  // Five operations in total: one at once, one more every 10 minutes.
  rateLimit: { count: 5, intervalSec: 600 },
  rules: [
    nativeTransferPermission({
      maximumValue: 10_000_000_000_000_000n,
      recipient: "0x1111111111111111111111111111111111111111"
    })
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

The lifecycle methods behind the typed actions are `wallet_grantPermissions`, `wallet_getSessionPermissions`, `wallet_rotateSessionPermission`, and `wallet_revokeSessionPermission`. `grantPermissions` may also be requested as a versioned `wallet_connect` capability. A required failure aborts a new connection; `{ optional: true }` may connect without returning the capability. Reconnection only hydrates an existing exact match and never repeats consent or rotates a grant implicitly.

### Viem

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

await client.grantPermissions(
  createSliceWalletPermissionRequest({
    expiry: Math.floor(Date.now() / 1_000) + 86_400,
    // Ten transfers in total: one at once, one more every hour.
    rateLimit: { count: 10, intervalSec: 3_600 },
    rules: [
      erc20TransferPermission({
        token: "0x2222222222222222222222222222222222222222",
        recipient: "0x3333333333333333333333333333333333333333",
        maximumAmount: 1_000_000n
      })
    ]
  })
)

// Execution and status use Viem's standard EIP-5792 wallet actions.
const { id } = await client.sendCalls({
  calls: [
    {
      to: "0x2222222222222222222222222222222222222222",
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

## EIP-5792 execution semantics

EIP-5792 is only the call envelope and status protocol. Applications send the standard version `2.0.0` fields—`from`, `chainId`, `atomicRequired`, and `calls[{to,data,value}]`—through EIP-1193, Viem, or Wagmi. Slice Wallet selects the authority and constructs the Kernel UserOperation internally.

A non-empty request executes without another prompt only when every call matches an active generic descriptor. Matching multi-call requests execute as one atomic UserOperation and consume one rate-limit unit. An empty list is rejected. An unmatched target, selector, recipient, spender, value or amount, an expired grant, or a chain/rate mismatch uses the existing visible root-confirmation path. A call to the account itself or to one of its wallet contracts is refused before any ceremony. The wallet never decomposes a multi-call request into separately permissioned operations and never falls through to a checkout or management key.

Paymaster sponsorship is optional and does not change permission scope or validity. A request may use the standard paymaster capability with a canonical JSON-compatible context. Permission deadlines apply equally to self-funded and sponsored operations.

Slice commerce applications do not consume generic grants. Shop, Dashboard, API, and automation flows use their dedicated checkout, management, API, or automation authorities.

## Store management

A store-management key is a 2-of-2 authority like Faster checkout's: its P-256 key proposes each operation (`signManagementOperation`, checked against the key's policy in the signer frame), and Slice's co-signer approves it for at most two minutes, only while the key is live, from the app origin it was made for, within the key's policy, the wallet's gas envelope and Slice's accepted operations. SlicerRegistryHook holds the key's store calls to canonical Slicers as they run. Removing a key needs no transaction: Slice stops co-signing it, and its modules stay installed until a later operation of the account uninstalls them or the key expires.

## Checkout, allowance, and reservations

Faster checkout is a separate 2-of-2 authority: one non-exportable browser P-256 key per browser, keyed by account and chain, initiates and signs each operation, and the Slice co-signer signs only after independently validating the exact sender, origin, nonce mode, calls, live product prices, payment totals, the budget, gas bounds, and expiry. Slice ID creates, holds and uses the key; the signer frame lets only Slice's trusted checkout origin reach it. Keys of other browsers stand beside it and never cancel it. The co-sign challenge lasts at most 120 seconds, and the weighted onchain signer enforces the resulting `validUntil` deadline with or without a paymaster.

ERC-20 checkout uses one atomic, deterministic batch: a fresh aggregate approval for each checkout currency in deterministic token order, then exactly one canonical `ProductsModule.buy` or `ProductsModule.pay`. The frame and co-signer reject missing, duplicate, reordered, or under-approvals. Buffered approvals above the current live requirement are allowed, and their full authorized amounts are reserved against the budget. If approval fails or leaves insufficient allowance, settlement reverts.

Every key spends the account's one budget: a daily and a monthly limit, in whole units of a fiat currency the person picks (`sliceWalletCheckoutCurrencies`, the currencies Slice's commerce supports), over half-open UTC calendar days and months. Slice prices each payment in dollars and counts it in the limits' currency at the exchange rate of the time of the payment, so what was spent stays what each payment cost then. A connection's checkout key spends its own lifetime allowance in USD micros instead. The limits are the account's terms, kept off chain. Each key's install commits to them as `keccak256(abi.encode(string currency, uint64 daily, uint64 monthly, uint64 version, bytes32 salt))` (`hashSliceWalletCheckoutTerms`), with a random salt so the limits can't be found by trying likely values; a key made under terms already held commits by their version and hash (`termsHash`). Pending variants sharing one full Kernel nonce reserve only the maximum still-viable quoted amount. A successful inclusion confirms the included quote; a reverted inclusion releases allowance but leaves the nonce consumed; only proof at the latest block that no variant was included releases the nonce for a new generation. Pending evidence remains fail-closed through RPC outages.

The account signs its terms itself, with no key's install, no gas and one prompt: the EIP-712 `FasterCheckoutTerms(address account, string currency, uint64 daily, uint64 monthly, uint64 version, bytes32 salt)` under the `Slice ID Faster checkout` domain, version 1, and the chain (`getSliceWalletCheckoutTermsTypedData`). It is checked as the account's own signature, through ERC-1271, or ERC-6492 where the account has no code. Slice keeps the highest version it was given; 0 disables a window.

## Recovery

A recovery key exists only in the recovery code its owner keeps (`encodeSliceWalletRecoveryCode`): `SLW-` and base32 groups holding the chain it was made on, the account and its number, the key, the id hash and public key of the passkey the account was created with, a checksum, and, for a key made for an existing account, the account's creation installs. A recovery wallet keeps its own key. Recovery can rotate control after its timelock even when hosted wallet services and their databases are unavailable; it does not reverse confirmed transactions. After control is restored, the recovered root can revoke both generic and Slice service permissions onchain, and registry reconciliation records the resulting lifecycle state when services return.

### Every chain at once

The recovery runtime (`createSliceWalletRecoveryRuntime`) recovers the account on every chain of its environment where its guardians are the account's recovery, the authorization chain first. It reads each chain's current state through one bounded call (the timelock, the guardians' configuration hash, which generation of the recovery permission the account holds) and nothing from any Slice service: no log is queried, and no read grows with the account's age. Histories may differ between chains.

Recovery takes the account as an input. A recovery key's backup names it. A guardian approving someone else's request reads it from the request link. A wallet starting a recovery is given the account's address (`parseSliceWalletRecoveryAccountAddress`, `unlockSliceWalletRecoveryWallet`), and the account's other recovery wallets when it has any (`getSliceWalletRecoveryWalletCandidates`): nothing on a chain lists the accounts a wallet guards. A host may fill the address in from the ID registry (`lookupSliceWalletRecoveryWalletAccounts`), which also tells how the account was created; recovery never needs it.

A chain where the guardians aren't the account's recovery, one where the account has no code and can't be deployed from what is at hand, and one that doesn't answer are each left out and reported with their reason (`status.leftOut`): the others go ahead, and the result is verified and reported chain by chain. A recovery key deploys the account where it is missing, from the creation its backup carries, when that creation installs the key. A wallet does so only when it was told how the account was created. A chain that didn't answer is read again on every retry until the recovery has started.

### Generations

The recovery permission is ScopedCallPolicy (the root's rotation alone), TimelockPolicy and `WeightedSigner` holding the guardians: keys by their signer id (for an Ethereum key, its address), their weights and the threshold, with a generation number as the install data's salt. Its id is the first 4 bytes of a hash of those modules and their install data, and every guardian approval binds the configuration hash, the keccak of the guardians' install data (`getSliceWalletRecoveryConfigurationHash`), so the same setup takes the same approvals on every chain and a new setup of the same guardians voids every earlier one. ScopedCallPolicy marks a removed permission id deprecated for good, so a configuration that returns (a wallet removed and added back) could never be installed again under the same id: it installs under its next generation. An account is created with generation 0; setting a recovery up reads each generation's state on every chain in one call (`readSliceWalletRecoveryGenerations`) and takes the lowest that every chain either holds or never used (`selectSliceWalletRecoveryGeneration`), so the id, and the signed change, are the same everywhere. A configuration has 8 generations (`sliceWalletRecoveryGenerationLimit`): the bound keeps every read small and fixed, and past it setup asks for a different configuration. Recovery finds the installed id the same way, by reading all 8 in the call it already makes: nothing lists a Kernel account's permissions.

Each request runs on a nonce key of its own. Kernel's nonce is `[1 byte mode | 1 byte type | 20 bytes validation id | 2 bytes nonce key | 8 bytes sequence]`: every 2-byte nonce key is a separate sequence of the recovery permission, starting at 0. A request draws a few random keys (1 to 65,535), reads where each stands on every chain in that same batch and takes the first one unused everywhere (`getSliceWalletRecoveryNonceKey`). Its proposal is then at sequence 0 and its pre-signed execution at 1 on every chain, so one signed proposal and one signed execution serve them all, whatever each chain ran before, and no other request's operations share their nonces. Random keys keep requests prepared apart from colliding; the read is what makes a key usable. Both operations are signed when recovery starts, so finishing asks no guardian again.

One thing can still ask for more signatures. Both operations name the permission id, in their nonce and in the proposal they record, and every approval names the configuration hash its generation gives, so chains that hold the guardians under another generation (set up again on some chains only) take a request of their own: another key, another pair of operations.

Guardians approve in `WeightedSigner`'s EIP-712 domain (`WeightedSigner`, version `0.0.1`, without the chain for a replayable operation). Every guardian but the last signs a `Proposal` of the operation (the account, the permission id, its calls and nonce, and the configuration hash), never its gas; the guardian who asked signs last, a `WeightedUserOperation` over the operation's chain-agnostic hash and the configuration hash. Each signature travels as the signer's packed approval, its key type first (`encodeSliceWalletSecp256k1Approval` for an Ethereum key), so approval codes and assembled signatures carry another key type the same way.

The payer, the recovery key itself or a key the host keeps in the page for a wallet guardian, deploys missing accounts from their original creation material and sends each operation with `handleOps`. The session journals every request before signing it, so retries and approval collections reuse the original hashes on unfinished chains. A guardian below the threshold collects the others' approvals through `approve`. Each chain keeps its own proposal and waiting period; a step completes when every chain the recovery runs on has completed it. A signed finish can be shared for anyone to send after the delay.

Recovery operations charge the account nothing, so an EOA payer sends `handleOps` directly and pays transaction fees on each chain. Ordinary bundlers cannot collect an operation fee from these operations. Recovery does not replay history or equalize nonce counters.

Any of the account's passkeys can stop a request during its waiting period. A stop burns the request's key twice (`buildRecoveryRequestBurnCalls`, EntryPoint's `incrementNonce`) and may cancel its proposal where one is pending. A chain the proposal never reached stands at sequence 0 and ends at 2; one it reached stands at 1 and ends at 3. Past 1, neither signed operation can validate on that chain again, whatever TimelockPolicy still records. The proposal's nonce names the key, so a listing of pending proposals is all a stop needs to know which keys to burn. Stopping one request leaves any other the guardians signed untouched; replacing the guardians installs another permission, and voids every signature made for the one before. [Stopped recovery requests](#stopped-recovery-requests) describes the two forms a signed stop takes. Different guardian sets on different chains are an authority mismatch, which recovery reports chain by chain: resolving one requires a passkey or guardians currently authorized on that chain.

Slice ID's `/recover` page and the self-hosted recovery application
(`apps/recovery`) run this same runtime. The application is downloaded as a
reproducible, checksummed release artifact and served from localhost: it
recovers the account on the RPCs its user enters, without `id.slice.so`, which
it needs only to hand the recovered account to a Slice ID passkey. It is for
someone who would rather not enter a recovery key on a hosted page, which can
read what is typed into it, or for when that page is unavailable.

## Passkeys and account changes

An account has one main passkey (Kernel's root validator), any number of
additional passkeys (device passkeys: a Kernel permission of `WebAuthnSigner`
under `DevicePolicy`, with full authority) and a recovery method or none.
Every chain holds its own copy of those settings, and chains need not share a
history or stand at the same nonces. What the settings should be is one
signed row for the account, its target, and each chain is brought to it from
that chain's own state, by an operation built for that state. A chain is read
with one bounded request and no log query.

### Device approvals

A device passkey is added with one signature of the main passkey and no
transaction.

- **The approval.** The main passkey signs
  `getSliceWalletDeviceApprovalChallenge`
  (`{ account, approvalIndex, configuration, credential }`): the EIP-712
  digest of `buildSliceWalletDeviceApprovalTypedData`, Kernel's
  `InstallPackages` of the device's permission under the account's domain
  with the chain id left out, on an install-nonce key of the device's own
  (`getSliceWalletDeviceInstallNonceKey`: `0x01`, the permission id, fifteen
  zero bytes, the approval index), wrapped with the root's configuration
  hash as WeightedValidator checks a Kernel install approval. App grants are
  approved on key 0, so neither touches the other. A
  `SliceWalletDeviceApproval` is `{ index, configuration, root, signature }`,
  with `signature` the main passkey's packed approval of that challenge. It
  is plain JSON (`serializeSliceWalletDeviceApproval`,
  `parseSliceWalletDeviceApproval`), and `verifySliceWalletDeviceApproval`
  checks one with no chain read.
  A passkey has four approval keys, indexes 0 to 3
  (`sliceWalletDeviceApprovalLimit`); any other index is refused.
- **Comparing a key.** `getSliceWalletPasskeyCode(publicKey)` is exported
  from the root and `/server`. It validates an uncompressed P-256 key and
  writes the first 80 bits of its SHA-256 digest in Crockford base32, as
  `XXXX-XXXX-XXXX-XXXX`. A client confirming an uninstalled passkey can
  compare this with the code the other device computes from its own saved
  credential.
  A chain-held key should instead be checked against that chain's state.
- **Where it counts.** On every chain whose root holds the configuration it
  was signed under; where the account has no code, that is the creation's
  passkey under the creation salt. A new main passkey, or the same one under
  a new salt, is another configuration: approvals signed under the earlier
  one install nothing there. A passkey may hold one approval for each
  configuration that signed one, and a client picks the one whose
  `configuration` the chain holds.
- **The device installs itself.** `createSliceWalletDeviceKernelAccount`
  reads the chain once before each operation (`readSliceWalletDeviceState`,
  one Multicall3 request) and `resolveSliceWalletDeviceAction` decides:
  - installed: a plain operation;
  - not installed, with an unused approval signed under the chain's root
    configuration: an enabling operation (nonce mode `0x0c`), Kernel's
    enable envelope around the device's own signature, with the account's
    deployment through Slice's Staker where it has no code. It is bound to
    its chain, and a paymaster can pay for it;
  - otherwise `SliceWalletDeviceUnavailableError`, before anything is
    signed: `no_approval`, `approval_spent` or `approval_of_another_root`.
- **Used once on each chain.** Only use spends an approval. Anyone who holds
  one can hand it to the account (`encodeSliceWalletDeviceApprovalHandIn`),
  after which the device sends plain operations. The account's own
  `setNonce` on the approval's key ends it unused
  (`encodeSliceWalletDeviceApprovalBurnCall`). A removal spends all four approval keys, so that
  passkey cannot be approved again. Kernel's install-nonce floor
  (`setValidNonceFrom`) is never raised: it would end every unused approval
  of the account at once.
- **Another device installs it.** Slice ID's explicit add by a device with
  full chain authority consumes the chain-selected unused install key in
  the same operation as the direct install. Chains already holding the
  device consume nothing, and the current main passkey is
  never installed as a device. This operation creates no main-passkey
  approval for first use on another chain.
- **Signing in from an approval.** A device a chain does not hold yet signs
  for the account with no transaction: its own ERC-1271 signature inside an
  ERC-6492 wrapper whose preparation hands the account the approval
  (`buildSliceWalletDeviceSignInProof`; the device account's `sign`,
  `signMessage` and `signTypedData` build it where it is needed). A verifier
  runs the preparation in simulation, and the same bytes keep verifying once
  the device is installed. `parseSliceWalletAccountSignature` tells a
  verifier which passkey a signature names, from its bytes alone, so a
  service can refuse a removed passkey before it checks anything on a chain.
- **Relays.** `parseSliceWalletDeviceEnablingUserOperation`
  (`@slicekit/wallet/execution`) reads a device's enabling operation from
  the operation alone and answers null for anything wider.

### The account's target

A `SliceWalletAccountTarget` says where the account's settings should stand
on every chain:

| Field | Meaning |
| --- | --- |
| `account` | The account |
| `version` | Grows by exactly 1 with each target |
| `root` | The main passkey, `{ credentialIdHash, publicKey }` |
| `rootSalt` | The salt the main passkey's root is installed under, the same on every chain: zero (the creation's) while the account keeps the passkey it was created with, the recovery's for a passkey a recovery installed (the registration and the handover to Slice ID carry it), and a fresh random one from the target that names any other |
| `recovery` | The recovery method, `{ permissionId, recoveryGuardians }`, or null |
| `removed` | Device passkeys removed, `{ credentialIdHash, version }` each, at most 16; the same passkey is never listed twice |

It lists no active device (a device installs itself from its approval), no
app grant, no stopped recovery request and nothing that differs by chain.
`parseSliceWalletAccountTarget` returns its canonical form and refuses any
other key; `hashSliceWalletAccountTarget` is its one hash. A removal depends
on no approval list: each chain's state decides whether to uninstall the
passkey and which of its four approval keys remain unused and must be burned.
A removed passkey cannot be approved again. A chain with the account's code
shows a removal only when it holds the passkey neither as its root nor as a
device and all four install keys are spent. A former main passkey can become
a device again only with the current main passkey's approval at its lowest
install index unused on every reached home chain. There are four indexes:
a passkey first installed as a device can return at most three more times;
one that started as the main passkey can return four times. Then a new
passkey is needed. An entry stays in the target
until every home chain holds no such device and has spent all four keys,
except that overflow drops the oldest entries held back only by chains
without the account, retaining the current write's entries.
Where the account has no code, the operation that deploys it applies the
target.

**It costs no prompt.** A change already is an operation a passkey signs.
The target is bound into that operation by the last two calls of its batch,
both the account's own `setNonce` on install-nonce keys reserved for them
(`buildSliceWalletAccountTargetMarkerCalls`): the version key
(`sliceWalletAccountTargetVersionKey`) set to the version, and the target's
own key (`getSliceWalletAccountTargetKey(hash)`) set to 1. The passkey's
signature of the operation is then its signature of that version and hash. A
`SliceWalletAccountTargetProof` is one such signed operation with who signed
it, `{ signer, chainId, userOperation }`.

**What a verifier checks, with no chain read.** A registry does this before
it stores a row, and every client before it acts on one
(`verifySliceWalletAccountTargetProof`, `{ target, proof, idOrigin }`):

1. the operation's sender is the target's account;
2. its call data is the account's batch, and its last two calls are the
   markers of this version and this hash, with no other call setting a
   version or a target key;
3. the signer's passkey assertion, made at `idOrigin`, covers the
   operation's hash (Kernel's chain-agnostic hash when `chainId` is null,
   EntryPoint's otherwise) under the validation its nonce names: the root's,
   a device permission's, or a device's enabling operation.

That proves the signer signed this target. It says nothing of whether the
signer has any say on a chain, which is read from the chain.

**What a client reads.** One request for each chain:
`getSliceWalletAccountTargetScope`
(`{ target, passkeys?, recoveryMethods?, proposals?, stops?, targetHashes? }`)
is what `readSliceWalletAccountState` must cover, and
`readSliceWalletDeviceState` takes `accountTarget: { hash }` for a device's
own read. Nothing lists a Kernel account's permissions, so a recovery method
the caller does not name goes unseen.

**What a client checks.** `resolveSliceWalletAccountTargetAction`
(`{ row, state, acting, creationRoot, idOrigin, … }`) says whether the
passkey about to act applies a row to a chain. All of these must hold:

1. the row's proof verifies;
2. the chain's install-nonce floor is 0 and its version marker is not above
   the row's, nor at it with another target;
3. the row's signer has authority on that chain now: it is the chain's root,
   a device the chain holds, or a device with an unused approval the chain's
   root signed (`getSliceWalletAccountTargetAuthority`);
4. the acting passkey has authority there, by the same reading;
5. only the target's own root sets a chain's root
   (`getSliceWalletAccountTargetRootStanding`). Where the chain's root is
   the one the account was created with, any other passkey applies the rest
   and leaves the root. Where it is neither the target's nor the creation's,
   nobody but the target's root applies anything.

It answers `{ apply: true, marked }`, or why not: `proof_invalid`,
`floor_raised`, `not_above_version` (with `inLine`),
`signer_without_authority`, `acting_without_authority` or `root_replaced`.
Authority is read from the chain being changed, so a row never carries a
passkey's wishes to a chain where that passkey has no power.

**The markers never say a chain is in line.** They bind the signature to the
target, and the version marker keeps an older row out. Anyone can send a
chain another chain's batch, which marks it without its own steps.
`holdsSliceWalletAccountTarget` (`{ state, target, … }`) is the one answer,
from the chain's state: its root is the target's, no removed passkey is
still held or holds an unused approval, and it holds the target's recovery
method and no other one named.

**What a client builds.** `buildSliceWalletAccountTargetCalls`
(`{ chainId, state, target, acting?, installsActing?, own?, stops?, creation?, recoveryMethods?, factoryVersion?, limit? }`)
builds the calls that take a chain from its state to the target, in this
order and only where the chain differs:

| Step | Calls |
| --- | --- |
| Each removed passkey the chain holds as a device | Its permission's uninstall |
| Each unused approval key 0 to 3 of a removed passkey | `setNonce` on that approval's key |
| Each request of `stops` not ended there | A cancel where its proposal is pending, and EntryPoint's `incrementNonce` of its key twice |
| The root differs and `acting` is the target's root | The root validator's uninstall and install, then its own device permission's uninstall |
| The root is already the target's and has a device permission | Its device permission's uninstall |
| The recovery method differs | Each other named method's uninstall, then the install |
| The chain is below the target's version | The two markers, last |

It answers `{ calls, markers, operations, final, marked, rootLeft }`. The
main passkey holds no device permission: promotion uninstalls its own after
changing the root, in the same operation. Guardian recovery changes only the
root, so the main passkey it replaces holds nothing afterwards, including
when it was a device before promotion. Where validation first installs the
acting passkey (an enabling operation or an approval hand-in), callers set
`installsActing: true`: the root's step then includes that expected device
permission's uninstall, including on a chain without code. Root change and
uninstall stay together even across partial batches. This option describes
how the operation is sent and confers no authority. The caller's own calls
(`own`) go between the steps and the markers, so a passkey
that reaches a chain to do something else brings it to the target in that
same operation: one signature, a device's enabling operation included. When
everything fits one batch, `operations` is that batch and `final` is true.
When it does not, `operations` holds the steps alone as plain batches and
`final` is false: send them, read the chain again and build again, so the
markers are only ever sent from a read that shows the steps applied.
`marked` says the chain already carries the markers and no batch ends with
them; `rootLeft` that the root was left for the target's own root.
`buildSliceWalletDeviceRemovalSteps` builds a removal alone, with no target.

**What a client writes.** The next target is the stored one with the change
applied and its version plus 1 (`selectSliceWalletAccountTargetRemoved`
keeps `removed` bounded: an entry leaves once no chain's state still needs
it, while `retainingVersion` keeps the current change's requested entries;
past sixteen, entries only chains without the account hold back leave
oldest first, except those of `retainingVersion`;
`getSliceWalletAccountTargetSettings` reads what an account's first
target starts from). Each chain's calls are built from its state and signed,
`buildSliceWalletAccountTargetProof` takes the proof from one signed
operation, and the row, `{ target, proof }` as
`serializeSliceWalletAccountTarget` and
`serializeSliceWalletAccountTargetProof` write them, is stored before
anything is sent. The package stores nothing itself: Slice ID keeps the row
in its ID registry, which takes a version only as the stored one plus 1.

The relays' call policy (`@slicekit/wallet/execution`) admits the account's
own `setNonce` on four kinds of key and no other: key 0 in an operation
bound to its chain, the version key, a target's key at exactly 1 and a
device approval's key at exactly 1.

### Stopped recovery requests

A stop is no part of the target. An account's signed stops are kept beside
it as a bounded list (`sliceWalletRecoveryStopLimits`: 8 entries, 4,096
bytes of call data and 2,048 of signature each). An entry is
`{ signer, userOperation }`, signed once for every chain, and exactly one of
two forms, told apart by the nonce key it runs on
(`parseSliceWalletRecoveryStopEntry`):

| | One-prompt stop | Evidence of a fee-paying stop |
| --- | --- | --- |
| Calls | The two burns of one request's key and nothing else | The account's own proposal cancels and request burns, at least one key burned twice |
| Nonce | The signer's replayable key under the request's own nonce key (`getSliceWalletRecoveryStopNonceKey`) | The signer's change key, nonce key 0 |
| Fee | None, with the relayer's gas | Whatever the stop was signed with |
| Where its bytes run | On every chain that has the account and holds its signer, whatever the chain ran before. Anyone can send it | Only where it was signed for. It is never sent again |
| Built and read by | `buildSliceWalletRecoveryStop`, `parseSliceWalletRecoveryStop`, `verifySliceWalletRecoveryStop` | `parseSliceWalletRecoveryStopEvidence`, `verifySliceWalletRecoveryStopEvidence` |

- The stop's key is used by nothing else of the account: every account
  change runs on nonce key 0, a device's enabling operation in another
  mode, a recovery request under the recovery permission's id. So one
  signed stop is at the same nonce on every chain.
- `verifySliceWalletRecoveryStopEntry` verifies either form with no chain
  read, and `getSliceWalletRecoveryStopRequests` reads the requests an entry
  ends from its call data alone: each request's key the batch burns at
  least twice. Those are what `getSliceWalletAccountTargetScope` takes as
  `stops`, and what `buildSliceWalletAccountTargetCalls` takes once the
  chain has said yes to the entry's signer.
- An entry's signature is no authority. It shows that the key written in the
  entry signed it, and anyone can make a key and sign a stop of any request
  for an account, the service that stores the entries included. Two readers
  act on an entry, and neither on its signature alone:
  - whoever sends a one-prompt stop's own bytes leaves it to the chain,
    which validates the signature against the passkeys it holds;
  - a passkey that takes an entry's burns into an operation of its own
    signs them itself, so it takes them only where the chain it is about to
    act on answers to the entry's signer: the chain's root, a device the
    chain holds with that key, or a device holding an approval that root
    signed, unused there (`getSliceWalletAccountTargetAuthority`, the
    reading a target's signer gets; where the account has no code, the
    creation's root and the devices it approved). An entry whose signer has
    no say on a chain adds nothing there.
- So a stop whose signer was since removed from a chain, or signed by a main
  passkey that chain no longer answers to, is not carried to that chain by
  another passkey's operation: it takes a new stop there.
- `hashSliceWalletRecoveryStopEntry` names an entry: the operation's
  chain-agnostic hash with its signer's credential. Two main passkeys of one
  account sign the same operation of a stop, and each one's entry is its own.
- `resolveSliceWalletRecoveryStopAction` says what a one-prompt stop comes
  to on one chain: `send`, `install_then_send`, `ended`, `spent`,
  `earlier_stop_missing`, `signer_without_authority` or `no_code`.
- A request's key at 2 or more means the request is over only for a request
  that starts at its key's first sequence, which every request of the
  recovery runtime does. Guardians can sign another request on the same key
  from where it stands, and that one takes another stop.

### Relaying for an account

An account change signed once for every chain uses Kernel's replayable mode,
which public bundlers drop. Slice's relayer sends it instead, with
EntryPoint's `handleOps` from a funded account that holds none of the
account's keys and is the operation's beneficiary. `@slicekit/wallet/server`
holds the relayer's chain-facing code (`src/relay/`): what it admits, what it
plans and sends on a chain, at what price, and the reads behind them. It
needs no passkey and no session: the account's stored rows and one read of
each chain.

- **Three kinds of operation** (`parseSliceWalletRelayOperation`), each
  replayable, the account's own, with no deployment or paymaster, signed by
  a passkey the account's rows hold and did not remove:
  - an account change the account pays for (`change`): fees, a change's
    nonce key, and calls the account-change policy admits. EntryPoint repays
    the relayer from the account's ETH and deposit in the same transaction.
    Up to 800,000 verification gas, 1,300,000 call gas and 500,000
    `preVerificationGas`, and with EntryPoint's 200,000 no more than the
    2,000,000 a transaction executes with (`gas_above_cap`);
  - a zero-fee proof of the account's stored target (`target`), ending with
    its markers, signed with 800,000 verification gas, 1,000,000 call gas
    and no `preVerificationGas` on every chain;
  - a zero-fee one-prompt stop of a recovery request (`stop`). A chain-only
    request may send a stored one-prompt stop whose signer was since
    removed: the chain still has to accept those exact bytes.

  Never a recovery request's own proposal or execution.
- **Sponsorship**: only on a chain the caller names `sponsored` does the
  relayer deploy the account, hand an approval in
  (`parseSliceWalletRelayPasskey`) or send a zero-fee operation. Elsewhere a
  chain without the account's code is `no_code`, and a passkey to install or
  a zero-fee operation is `not_sponsored`. Slice's production relayer
  sponsors no chain.
- **The plan for a chain** (`getSliceWalletRelayScope`,
  `planSliceWalletRelay`): `current`, the steps to send (`deploy`,
  `install`, `operation`, in that order), or why nothing is sent there.
  Whether a chain is in line is read from its state, never from its markers.
  A target operation, or the stored proof that ends with its markers, is
  sent only where its calls are what that chain's state needs for its
  signer, in one operation, leaving the chain with the target's main
  passkey. A change asks only for the account's code, its signer's hold and
  its nonce; where the account's ETH and EntryPoint deposit don't cover its
  prefund, what it lacks (`getSliceWalletRelayShortfall`) refuses it before
  any simulation. An account is
  never deployed alone under a main passkey it moved on from, and nothing is
  deployed for a stop. On a chain a request names alone, the first stored
  one-prompt stop with something to do there is sent, before the stored
  proof.
- **The simulation** (`simulateSliceWalletRelay`): one `eth_simulateV1`, and
  a plan passes only when every call succeeds and the state read after them
  shows each step's effect (`showsSliceWalletRelayEffect`); a change shows it
  when its `UserOperationEvent` says its calls ran.
- **The price** (`getSliceWalletRelayQuote`, `getSliceWalletRelayOperationGas`):
  a change is priced 15% above what the relayer expects to pay (the next
  block's base fee and its tip): its priority fee is the tip and 15% of that
  price, its most twice the base fee and that priority fee.
  `preVerificationGas` is `fixed + perByte × size`, the chain's data fee
  taken 15% above its read (`readSliceWalletRelayDataFeePerByte`). Where 15%
  comes to less than 0.000003 ETH on a rollup or 0.00001 ETH on Ethereum, the
  difference is added to `preVerificationGas`, and what its cap leaves out
  raises both fees; a chain whose fee caps leave no room is not priced. Its
  call and verification gas are fixed by its shape
  (`getSliceWalletAccountChangeGas`).
- **Batches** (`cutSliceWalletRelayBatch`, `dryRunSliceWalletRelayBatch`): a
  chain's queue holds 64 operations, and a batch at most 8 of them, one an
  account, within 8,000,000 gas and the chain's cost ceiling. Before it is
  signed, the batch runs as one `eth_simulateV1` of its `handleOps`: an
  operation EntryPoint refuses leaves with its AA code, one whose calls
  revert leaves (`calls_reverted`), and a batch the accounts pay for is kept
  only while their repayments cover its cost (`getSliceWalletRelayWorth`,
  `fee_below_cost`). It runs at most once for each operation, and answers
  the gas limit the batch is sent with.
- **Gas limits** (`getSliceWalletRelayGasLimit`,
  `getSliceWalletRelayBatchGasLimit`): a deployment or an installation is
  sent with its simulated gas and a quarter more, within 1,500,000 and
  900,000; an operation with its signed limits and EntryPoint's 200,000.
  Arbitrum takes the cost of a transaction's data on Ethereum out of its gas
  limit before it runs (`readSliceWalletRelayDataFee`'s `l1Gas`): that gas
  and a quarter more go on top, outside the caps.
- **The node** (`createSliceWalletRelayNode`, `readSliceWalletRelayFees`):
  one HTTP request for each call, never repeated, answering the node's
  result, its refusal, or no answer.
- **Bounds** (`sliceWalletRelayLimits`): a 98,304-byte request body, 8
  chains, 4 passkeys and 4 operations a request; an 8,192-byte status read
  of 7 step ids a chain, and a 1,024-byte terms read.

## Chain-backed tests

Three suites run the wallet against real contracts on local chains. They are
part of the default `bun run test`, and each has its own script:

| Script | Starts | Covers |
| --- | --- | --- |
| `test:e2e:account-changes` | Two Anvil chains, ids 10 and 8453 | Recovery by a key, by two wallets given the account's address, and of guardians set up again on one chain under their next generation, with a request stopped on both chains |
| `test:e2e:two-chain` (monorepo only) | Two Anvil chains, ids 31337 and 10, and an Alto bundler for each | One account at the same address on both chains, its deployment through Slice's Staker, and an app grant's UserOperation; device passkeys that install themselves on each chain from one approval and bring it to the account's target; and the relay's transactions, a one-prompt stop among them, for an account that holds no ETH on either; then accounts that pay for their own changes, with no chain sponsored: a paid stop on both chains, and one batch of two accounts' stops whose dry run leaves out a change whose call reverts |
| `test:fork` (monorepo only) | One Anvil fork of Base and an Alto bundler | The Kernel passkey suite against Base's state |

Two chains are needed because the subject is what happens across chains: one
signature that more than one chain accepts, an account missing on one chain
and deployed on the other, and a chain behind the account's target brought to
it from its own state. A single chain shows none of these. The chain ids differ, so a signature bound to one
chain would not pass on the other.

Every run seeds its chains with Slice's Kernel v4 contracts
(`SeedKernel.s.sol`) and shares nothing with another run, another checkout or
the dev stack (`scripts/lib/local-chain-run.sh`):

- Anvil and Alto bind ports the system assigns (`--port 0`) and the run reads
  them from their logs. No port is fixed, so runs started at the same moment
  do not meet.
- Foundry compiles and broadcasts into the run's own temporary directory, which
  also holds chain state and logs. The contracts' `out`, `cache` and
  `broadcast` directories are not written, so a `forge test` can run alongside.
- When the run ends, by success, failure, `SIGINT`, `SIGTERM` or `SIGHUP`, it
  stops the processes it started and removes its directory. Each process is
  identified by PID and start time, never by name or port. A watcher does the
  same when the runner itself is killed outright.

They need Foundry (`anvil`, `forge`, `cast`), Bun, Node.js, `jq`, the
contracts' Solidity dependencies (`forge soldeer install` in
`packages/contracts/wallet`) and `SLICEGLOBAL_INTERNAL_ALCHEMY_ID` in the
repository's `.env`: seeding copies EntryPoint and the P-256 verifiers from
Base, and the fork suite forks Base. The two-chain suites also accept
`SEED_KERNEL_SOURCE_RPC`, any Base RPC URL, in place of the key.
