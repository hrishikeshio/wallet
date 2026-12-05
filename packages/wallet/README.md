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
- passkey root, passkey, permission, recovery, and signer-frame ceremonies;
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
- Delegated calls are checked against the same canonical policy descriptor in the ceremony, frame, SDK, and onchain permission. A store key's hook calls are the exception (see [Store management](#store-management)).
- Unsupported or opaque calls stay root-confirmed.
- General ERC-8128 API sessions use a separate delegated signing key (server-held P-256 by default in Slice ID), with explicit EOA support. Their canonical delegate ID may be a case-sensitive JWK thumbprint. HTTP grants confer no onchain wallet authority.
- Non-browser integrations sign with keys they hold through `@slicekit/wallet/server`: `signSliceWalletScopedUserOperation` for a generic grant's key, which checks the operation against the key's policy before it signs, and `createSliceWalletCosignedSigner` for a checkout or store-management key, whose operations Slice's policy co-signer must also approve. Store-management consent can restrict exact operations and one store per descriptor. Browser keys are never exported; unattended custody, permission installation and revocation must be implemented by the integrating connector.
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
- `@slicekit/wallet/utils`: `leanSphincs`, post-quantum key generation,
  signing and verification that agree with the leanSPHINCS verifier contract.
  Where WebAssembly can't be compiled at run time, pass
  `@slicekit/wallet/lean-sphincs/signer.wasm` imported as a module.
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
  credential classification, registry proof, root, and recovery helpers
  plus the protocol server surface, and what verifies an account's target,
  its changes and its stored stops with no chain read and plans a relay of
  them.
  It is not an application request verifier.
- `@slicekit/wallet/ceremony-routes`: the canonical embedded-dialog and
  broker-required ceremony route sets.
- `@slicekit/wallet/service-origins`: `getSliceServiceOrigin`, the origins of
  the Slice services the package reaches.
- `@slicekit/wallet/testing`: `createAccountChain`, an in-memory account-chain
  simulator; `checkoutCeremonyFixture`, a checkout request and matching user
  operation; and `createTestOwner`, `testOwnerSigner` and
  `signTestOwnerApproval`, a test owner (a P-256 key and a leanSPHINCS key)
  and its approval of the root's hash at a given origin, with `testOwnerKey`,
  an owner's key from a passkey's key alone. Test owners sign with leanVM's
  signer, which Bun loads by itself; a runtime that compiles no WebAssembly
  from bytes (a Worker) hands over its own module with
  `useTestLeanSphincsSigner` first. These fixtures are intended for tests and
  are not exported from the package root.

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

Use `createSliceWalletProvider()` from `@slicekit/wallet/provider`. The canonical factory always uses Slice ID and fixes all account security metadata; applications may select admitted chains and override only RPC and bundler transports. The provider's second argument may hand it the app's own viem transport for each chain (`chainTransports`, which the Slice ID Wagmi connector fills from Wagmi's): the wallet reads that chain through it in place of the default RPC, unless the app names that chain's `rpcUrl`. A request may supply its own ERC-7677 paymaster URL and canonical JSON-compatible context, or ask for sponsorship with a `paymasterService` capability naming no URL: on a chain where Slice ID sponsors operations (`sliceSponsorship` below), Slice ID's own paymaster then sponsors what its policy covers. The second argument's `fetchSponsorshipRequest` sends Slice ID's paymaster requests through the app's same-origin session route, which signs them for the signed-in account (the Slice ID SDK passes its own); where that route refuses, the account pays its own gas. Applications using Wagmi can adapt this public provider through a custom connector.

The provider exposes root-confirmed account, signature, and call methods plus Slice's versioned session-permission methods. Slice does not advertise ERC-7710 or ERC-7715 compatibility. Calls that do not match an active Slice permission are sent through the visible root ceremony, except calls to the account or its wallet contracts, which are refused before any ceremony.

The generated manifests admit Ethereum, OP Mainnet, Base, and Arbitrum One: the Kernel release, Slice's Staker, the root the SDK installs (`WeightedValidator`), `ScopedCallPolicy`, `TimelockPolicy`, `WeightedSigner` and the other modules are recorded on all four, and app permissions run on each. Checkout and store management are admitted on Base alone, the one chain where `CosignedSessionSigner` and `SlicerRegistryHook` are recorded. Anvil is admitted only for Slice's own development against its local services. Configured chain IDs and intended address parity do not establish production support; resolve authoritative deployment inputs and regenerate/verify the profile before advertising another chain. Slice commerce contracts and policies remain Base-only.

## Deployment profiles

The retained `factoryVersion` field is a deployment-profile selector, not only a Kernel version label. The current profile is `slice-kernel-v4-ep09-r1`: Kernel `0.4.0` behind its pinned ERC-1967 proxy and factory, EntryPoint `0.9`, and `WeightedValidator` as the root validator. Only the exact profile ID is accepted; raw Kernel version labels and unknown values are rejected.

The Kernel contracts are built from `zerodevapp/kernel` commit `c960b42d2ed4adb0d5328f6e762962debdf8e57a` by `packages/contracts/scripts/build-kernel-release.sh`; see the wallet contracts README. Against that release, a permission's signer install data is `permissionId ‖ execute`, which grants the permission the ERC-7579 `execute` selector alone. ERC-1271 signatures lead with the one-byte validation type: `0x00 ‖ signature` for the passkey root and `0x02 ‖ permissionId ‖ signatures` for a permission, before any ERC-7739 appendix. Kernel and EntryPoint `0.9` accept a validity window strictly after `validAfter` and through `validUntil`, and the session signers refuse to sign at `validAfter`.

The profile is edited in place: a replaced contract changes `slice-kernel-v4-ep09-r1` itself, and earlier contracts are not supported. New credentials store the canonical profile ID. Recovery codes have no selector field and therefore default to the current profile; this is defaulting, not alias resolution.

Recovery restores passkey root authority (the recovered passkey as WeightedValidator's only owner, under the recovery's own salt, which voids every earlier approval) through the existing timelocked uninstall/install lifecycle. It does not authorize account self-calls, arbitrary module administration, or implementation upgrades.

A recovery proposal is the account's own call to TimelockPolicy's `createProposal` (`buildRecoveryProposalCall`), inside the calldata the recovery signer signs, and its delay starts when the operation runs. Both the proposal and its execution carry no fee and fixed gas limits (`sliceWalletRecoveryOperationGas`): they charge the account nothing, and whoever sends them to EntryPoint pays for the transaction, so an execution signed with its proposal can be sent by anyone once the delay passes. The recovery permission's ScopedCallPolicy admits only that proposal and the root validator's uninstall and install.

`createSliceKernelPasskeyAccount` intentionally remains a current-profile convenience surface for `SliceAccountClient`. Durable credential reconstruction uses the registered-account APIs and passes the persisted `factoryVersion` selector explicitly.

### Account deployment and the Slice Staker

An account is created by `KernelFactory`, which derives its address from the root and recovery packages and the account index. Two forms of that deployment travel:

- **UserOperations** (`account.getFactoryArgs()`) name the chain's Slice Staker as factory and `deployWithFactory(KernelFactory, deploy(...))` as factory data (`getKernelStakerFactoryArgs`). Bundlers enforcing ERC-7562 accept a first operation that touches the root validator's storage for the new account only through a staked factory, and `KernelFactory` cannot stake; Slice's Staker forwards to it and holds the stake. Slice's bundler, paymaster, simulation and checkout policies admit only this form, and only with the chain's own Staker. Every production manifest names its chain's Staker (`contracts.sliceStaker`), owned by Slice's Safe; an account on a chain whose manifest names none cannot build a deployment operation (`getFactoryArgs` throws). The local Anvil manifest names the Staker seeding deploys.
- **Counterfactual proofs** (`account.getCounterfactualFactoryArgs()`) carry the `KernelFactory` call itself (`getKernelFactoryArgs`). ERC-6492 signatures wrap it (compressed through the ERC-6492 bootstrap factory where it is deployed), as do the `accountFactory`/`accountFactoryData` that registry, consent and checkout proofs send and `assertSliceWalletFactoryArgs` reads. A verifier simulates it without any stake or approval, so a counterfactual signature verifies on every chain with Kernel, including Ethereum (the authorization chain) before Slice stakes there, and stays valid whatever the Staker's owner approves later. `getSliceWalletUserOperationFactoryArgs` turns a proof into the operation's form.

Recovery deploys through `KernelFactory` directly too: its payer sends the deploy call itself before any recovery operation, and submits those operations to EntryPoint itself, so no bundler validates them and recovery never depends on the Staker being provisioned or approving `KernelFactory`.

## Generic app permissions

Any HTTPS application can request a generic permission. Loopback HTTP origins are accepted for local development. Integration requires no Slice app registration, API key, app ID, or domain approval; the wallet host handles the visible consent ceremony and metadata persistence.

The application supplies one to 16 rules built from three templates. Each names what the key may do, never how much:

- native transfer to one recipient;
- ERC-20 `transfer` of one token to one recipient;
- a spender's Permit2 allowance on one token (`permit2-allowance`): approving Permit2 on the token for the largest amount only, which lets no one take anything on its own and never lowers what other Permit2 spenders rely on, and the spender's allowance in Permit2, whose expiry can't pass the grant's end. Revoking the grant sets the allowance to zero with Permit2's `lockdown`, in the operation that uninstalls it. The spender pulls with Permit2's `transferFrom`. A grant holds one such allowance.

A grant may name any token. Slice ID approves ETH, USDC and, on Base, EURC for now (`getSliceWalletPermissionTokens`).

How much is the grant's `spendingLimits`: one for each token its rules name, either an amount per `day` or `week`, or `"unlimited"`. `SpendingLimitHook` counts a limited token across every call of every operation, batches included: transfers out of the account, each Permit2 allowance in full, and ETH as the account's net outflow. A Permit2 allowance on a limited token must expire by the end of the period it is set in, and may not be Permit2's unlimited amount (the largest uint160), so a spender takes at most a period's limit in that period, and nothing once the grant ends. A day resets at 00:00 UTC, a week on Thursday at 00:00 UTC. An operation that would go past a limit reverts. An unlimited token is left out of the hook, and Slice ID's review flags it; a grant whose tokens are all unlimited installs no hook.

Who pays the grant's network fees is its `feeLimit`, which `GasPolicy` enforces. `{ sponsor }` names the app's paymaster: send the calls with a `paymasterService` at that address. Where it doesn't pay, and without a sponsor where Slice ID's paymaster doesn't, the account pays up to the allowance its Slice ID settings give each grant, which the wallet reads with the account's registry record (`networkFees`) and composes into the grant (`getSliceWalletGrantFeeLimit`): by default the chain's weekly allowance (`appPermissions.defaultFeeLimitWei`), 0.001 ETH a week on rollups and 0.005 ETH on Ethereum; or the person's own amount, a day or a week; or none, where only a sponsor pays and a grant without one is refused. Each operation counts at the most it can cost (all its gas limits × `maxFeePerGas`). A day starts at 00:00 UTC and a week on Thursday at 00:00 UTC; an operation the account pays counts in the period it is signed and runs only within it. Once a period's allowance is spent, operations the account would pay are refused until the next one.

Every grant has an `expiry` no later than the end of year 9999 (`sliceWalletGrantLatestEndSec`); Slice ID's review says how long a grant lasts when that is more than 30 days. A grant may also limit its UserOperations with `rateLimit: { count, intervalSec }`, which counts operations, never amounts. The name is the upstream policy's (`RateLimitPolicy`); what it enforces is a budget for the grant's whole life, not a rate per period. `count` (1–100) is how many UserOperations the grant can ever run. The first can run as soon as the grant is approved, and one more becomes available every `intervalSec` (60 seconds through the grant lifetime) after that, counted from the grant's start: one not used yet stays available, so several can run close together after a pause, and nothing refills once `count` have run. An operation whose turn comes after `expiry` never runs: keep `(count - 1) × intervalSec` shorter than the lifetime for all `count` to become available before the grant ends. The limit counts delegated UserOperations, not inner calls. One-use access is `count: 1` with an interval equal to the requested lifetime. Each browser keeps one active grant for each exact origin, account and chain. A new grant is added beside the ones other devices hold, which stay active. When it replaces this browser's own earlier grant, the provider revokes that one onchain: two passkey prompts, one when the old grant was never used (deleting its key ends it). Revocation uninstalls a grant that has been used; a grant never used ends when its key is deleted.

The browser key is a non-extractable P-256 key isolated by exact origin, account, chain, and grant kind. Generic execution requires its signature plus Slice's `ScopedCallPolicy`, the standard Kernel-compatible Timestamp policy and `GasPolicy`, the Rate Limit policy where the grant has one, and `SpendingLimitHook` where it limits a token. ScopedCallPolicy validates every leg of an atomic batch against the granted rules; the hook counts the whole batch against each limit, and the limit on operations counts it as one UserOperation. The key signs UserOperations only: every app grant ends with `DenySignaturePolicy`, a Slice policy without state or configuration that passes every operation and refuses every signature request, so the account's ERC-1271 answer to any message or typed data signed with the key (a token permit, an off-chain order) is invalid. `assertWalletPermissionSignsNoMessages` refuses to build a grant whose policies would let a message through; messages are signed by the passkey. The consent ceremony displays the canonical origin, chain, expiry, raw target/token and recipient/spender addresses, each token's limit and period or that it is unlimited, who pays fees and up to how much, and any limit on operations: how many in total, and how often one more becomes available. The app never supplies a signer, permission ID, policy hash, enable signature, or UserOperation. Registry metadata is not execution authority, so an already installed, locally hydrated grant remains usable through an auth-registry outage.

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
      "permit2-allowance"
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

// USDC on Base.
const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

await client.grantPermissions(
  createSliceWalletPermissionRequest({
    expiry: Math.floor(Date.now() / 1_000) + 7 * 86_400,
    // Ten transfers in total: one at once, one more every hour.
    rateLimit: { count: 10, intervalSec: 3_600 },
    rules: [
      erc20TransferPermission({
        token: usdc,
        recipient: "0x3333333333333333333333333333333333333333"
      })
    ],
    // Up to 5 USDC a week.
    spendingLimits: [{ token: usdc, amount: 5_000_000n, period: "week" }]
  })
)

// Execution and status use Viem's standard EIP-5792 wallet actions.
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

## EIP-5792 execution semantics

EIP-5792 is only the call envelope and status protocol. Applications send the standard version `2.0.0` fields—`from`, `chainId`, `atomicRequired`, and `calls[{to,data,value}]`—through EIP-1193, Viem, or Wagmi. Slice Wallet selects the authority and constructs the Kernel UserOperation internally.

A non-empty request executes without another prompt only when every call matches an active generic descriptor. Matching multi-call requests execute as one atomic UserOperation and consume one rate-limit unit where the grant has a rate limit. An empty list is rejected. An unmatched target, selector, recipient or spender, an expired grant, or a chain/rate mismatch uses the existing visible root-confirmation path. A call to the account itself or to one of its wallet contracts is refused before any ceremony. The wallet never decomposes a multi-call request into separately permissioned operations and never falls through to a checkout or management key.

A request may use the standard paymaster capability with a canonical JSON-compatible context. A grant with a fee sponsor executes only with that sponsor's paymaster; any other grant's operations may be sponsored or self-funded, and sponsorship never changes their scope. Permission deadlines apply equally to self-funded and sponsored operations.

Slice commerce applications do not consume generic grants. Shop, Dashboard, API, and automation flows use their dedicated checkout, management, API, or automation authorities.

## Store management

A store-management key is a 2-of-2 authority like Faster checkout's: its P-256 key proposes each operation (`signManagementOperation`, checked against the key's policy in the signer frame), and Slice's co-signer approves it for at most two minutes, only while the key is live, from the app origin it was made for, within the key's policy, the wallet's gas envelope and Slice's accepted operations. SlicerRegistryHook holds the key's store calls to canonical Slicers as they run. The key configures the hooks of products and variants only, which the signer frame, the SDK and Slice's co-signer check, not the onchain rule. Removing a key needs no transaction: Slice stops co-signing it, and its modules stay installed until a later operation of the account uninstalls them or the key expires.

## Checkout, allowance, and reservations

Faster checkout is a separate 2-of-2 authority: one non-exportable browser P-256 key per browser, keyed by account and chain, initiates and signs each operation, and the Slice co-signer signs only after independently validating the exact sender, origin, nonce mode, calls, live product prices, payment totals, the budget, gas bounds, and expiry. Slice ID creates, holds and uses the key; the signer frame lets only Slice's trusted checkout origin reach it. Keys of other browsers stand beside it and never cancel it. The co-sign challenge lasts at most 120 seconds, and the weighted onchain signer enforces the resulting `validUntil` deadline with or without a paymaster.

ERC-20 checkout uses one atomic, deterministic batch: a fresh aggregate approval for each checkout currency in deterministic token order, then exactly one canonical `ProductsModule.buy` or `ProductsModule.pay`. The frame and co-signer reject missing, duplicate, reordered, or under-approvals. Buffered approvals above the current live requirement are allowed, and their full authorized amounts are reserved against the budget. If approval fails or leaves insufficient allowance, settlement reverts.

Every key spends the account's one budget: a daily and a monthly limit, in whole units of a fiat currency the person picks (`sliceWalletCheckoutCurrencies`, the currencies Slice's commerce supports), over half-open UTC calendar days and months. Slice prices each payment in dollars and counts it in the limits' currency at the exchange rate of the time of the payment, so what was spent stays what each payment cost then. A connection's checkout key spends its own lifetime allowance in USD micros instead. The limits are the account's terms, kept off chain. Each key's install commits to them as `keccak256(abi.encode(string currency, uint64 daily, uint64 monthly, uint64 version, bytes32 salt))` (`hashSliceWalletCheckoutTerms`), with a random salt so the limits can't be found by trying likely values; a key made under terms already held commits by their version and hash (`termsHash`). Pending variants sharing one full Kernel nonce reserve only the maximum still-viable quoted amount. A successful inclusion confirms the included quote; a reverted inclusion releases allowance but leaves the nonce consumed; only proof at the latest block that no variant was included releases the nonce for a new generation. Pending evidence remains fail-closed through RPC outages.

The account signs its terms itself, with no key's install, no gas and one prompt: the EIP-712 `FasterCheckoutTerms(address account, string currency, uint64 daily, uint64 monthly, uint64 version, bytes32 salt)` under the `Slice ID Faster checkout` domain, version 1, and the chain (`getSliceWalletCheckoutTermsTypedData`). It is checked as the account's own signature, through ERC-1271, or ERC-6492 where the account has no code. Slice keeps the highest version it was given; 0 disables a window.

## Recovery

A recovery key exists only in the recovery code its owner keeps (`encodeSliceWalletRecoveryCode`): `SLW-` and base32 groups holding the chain it was made on, the account and its number, the key's 32-byte seed, the id hash and public key of the passkey the account was created with, the account's whole guardian set (each guardian's id and weight, and the threshold), a checksum, and, for a key made for an existing account, the account's creation installs. The seed gives two keys, each by HKDF-SHA-256 under its own label (`deriveSliceWalletRecoveryCodeKeys`): a secp256k1 key, which also pays the recovery's gas, and a leanSPHINCS key, signed with leanVM's signer the host hands over (`createSliceWalletRecoveryCodeSigner`). A recovery wallet keeps its own key.

Every guardian Slice ID sets up is one guardian of `WeightedSigner`, at its own weight, under one threshold (`createSliceWalletRecoveryGuardians`). A recovery code is a composite key of its two keys, both signing (`getSliceWalletRecoveryCodeCompositeKey`); a passkey, the composite key of its P-256 key and the leanSPHINCS key its PRF gives under the guardian input (`sliceWalletRecoveryGuardianPrfInput`), built as an owner's is, though not the same passkey's owner key; a wallet, its address (`getSliceWalletRecoveryGuardianId`). With a code and n other guardians, k of them chosen, Slice ID sets the code at weight k and the threshold at k, so the code alone or any k others recover; or, to require the code, sets it at n − k + 1 and the threshold at n + 1, so only the code with k others does. A code alone is weight 1, threshold 1. A recovery started from the code runs with the set it carries, and collects the others' approvals where its weight doesn't reach the threshold, with no Slice service. A set with a wallet in it isn't quantum safe. Recovery can rotate control after its timelock even when hosted wallet services and their databases are unavailable; it does not reverse confirmed transactions. After control is restored, the recovered root can revoke both generic and Slice service permissions onchain, and registry reconciliation records the resulting lifecycle state when services return.

### Every chain at once

The recovery runtime (`createSliceWalletRecoveryRuntime`) recovers the account on every chain of its environment where its guardians are the account's recovery, the authorization chain first. It reads each chain's current state through one bounded call (the timelock, the guardians' configuration hash, which generation of the recovery permission the account holds) and nothing from any Slice service: no log is queried, and no read grows with the account's age. Histories may differ between chains.

Recovery takes the account as an input. A recovery key's backup names it. A guardian approving someone else's request reads it from the request link. A wallet starting a recovery is given the account's address (`parseSliceWalletRecoveryAccountAddress`, `unlockSliceWalletRecoveryWallet`), and the account's other recovery wallets when it has any (`getSliceWalletRecoveryWalletCandidates`): nothing on a chain lists the accounts a wallet guards. A host may fill the address in from the ID registry (`lookupSliceWalletRecoveryWalletAccounts`), which also tells how the account was created; recovery never needs it.

A chain where the guardians aren't the account's recovery, one where the account has no code and can't be deployed from what is at hand, and one that doesn't answer are each left out and reported with their reason (`status.leftOut`): the others go ahead, and the result is verified and reported chain by chain. A recovery key deploys the account where it is missing, from the creation its backup carries, when that creation installs its guardians. A wallet or a passkey guardian does so only when it was told how the account was created. A chain that didn't answer is read again on every retry until the recovery has started.

### Generations

The recovery permission is ScopedCallPolicy (the root's rotation alone), TimelockPolicy and `WeightedSigner` holding the guardians: keys by their signer id (for an Ethereum key, its address), their weights and the threshold, with a generation number as the install data's salt. Its id is the first 4 bytes of a hash of those modules and their install data, and every guardian approval binds the configuration hash, the keccak of the guardians' install data (`getSliceWalletRecoveryConfigurationHash`), so the same setup takes the same approvals on every chain and a new setup of the same guardians voids every earlier one. ScopedCallPolicy marks a removed permission id deprecated for good, so a configuration that returns (a wallet removed and added back) could never be installed again under the same id: it installs under its next generation. An account is created with generation 0; setting a recovery up reads each generation's state on every chain in one call (`readSliceWalletRecoveryGenerations`) and takes the lowest that every chain either holds or never used (`selectSliceWalletRecoveryGeneration`), so the id, and the signed change, are the same everywhere. A configuration has 8 generations (`sliceWalletRecoveryGenerationLimit`): the bound keeps every read small and fixed, and past it setup asks for a different configuration. Recovery finds the installed id the same way, by reading all 8 in the call it already makes: nothing lists a Kernel account's permissions.

Each request runs on a nonce key of its own. Kernel's nonce is `[1 byte mode | 1 byte type | 20 bytes validation id | 2 bytes nonce key | 8 bytes sequence]`: every 2-byte nonce key is a separate sequence of the recovery permission, starting at 0. A request draws a few random keys (1 to 65,535), reads where each stands on every chain in that same batch and takes the first one unused everywhere (`getSliceWalletRecoveryNonceKey`). Its proposal is then at sequence 0 and its pre-signed execution at 1 on every chain, so one signed proposal and one signed execution serve them all, whatever each chain ran before, and no other request's operations share their nonces. Random keys keep requests prepared apart from colliding; the read is what makes a key usable. Both operations are signed when recovery starts, so finishing asks no guardian again.

One thing can still ask for more signatures. Both operations name the permission id, in their nonce and in the proposal they record, and every approval names the configuration hash its generation gives, so chains that hold the guardians under another generation (set up again on some chains only) take a request of their own: another key, another pair of operations.

Guardians approve in `WeightedSigner`'s EIP-712 domain (`WeightedSigner`, version `0.0.1`, without the chain for a replayable operation). Every guardian but the last signs a `Proposal` of the operation (the account, the permission id, its calls and nonce, and the configuration hash), never its gas; the guardian who asked signs last, a `WeightedUserOperation` over the operation's chain-agnostic hash and the configuration hash. Each signature travels as the signer's packed approval, its key type first: a wallet's (`encodeSliceWalletSecp256k1Approval`), or a key's under its verifier (`encodeSliceWalletKeyApproval`), a composite key's composite signature among them, whose members each sign the hash's composite digest (`getSliceWalletCompositeKeyDigest`). An approval code (`SLA2-`) carries one guardian's approvals of both operations: a recovery code's (`signSliceWalletRecoveryCodeApproval`), a passkey's from one prompt each (`signSliceWalletRecoveryPasskeyApproval`, checked at Slice ID's origin), a wallet's (`signSliceWalletRecoveryApproval`).

The payer, the recovery key's secp256k1 key or a key the host keeps in the page for a wallet or passkey guardian, deploys missing accounts from their original creation material and sends each operation with `handleOps`. The session journals every request before signing it, so retries and approval collections reuse the original hashes on unfinished chains. A guardian below the threshold, a recovery code, a passkey or a wallet, collects the others' approvals through `approve`, then signs last. Each chain keeps its own proposal and waiting period; a step completes when every chain the recovery runs on has completed it. A signed finish can be shared for anyone to send after the delay.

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

Every passkey of an account, with the leanSPHINCS key derived from it, is
one owner of its root (Kernel's root validator, `WeightedValidator`): a
composite key both of whose keys must sign (`CompositeKeyVerifier`), at
weight 1 and threshold 1. Any owner signs for the account alone, in Slice
ID's own flows and in what apps ask for. An account also has a recovery method or none. Every chain holds its
own copy of those settings, and chains need not share a history or stand at
the same nonces. What the settings should be is one signed row for the
account, its target, and each chain is brought to it from that chain's own
state. A chain is read with one bounded request and no log query.

### The root's owners

- **Installs.** A root's install data is
  `abi.encode(address[] owners, uint24[] weights, uint24 threshold, bytes32 salt)`,
  its owners each owner's id (`getSliceWalletOwnerId`, the low 20 bytes of
  keccak(CompositeKeyVerifier ‖ its composite key), the key
  `threshold 2 ‖ count 2 ‖` the passkey's signer (P256KeyVerifier ‖ x ‖ y)
  and the leanSPHINCS key's, each after its 2-byte length, with no salt) in
  strictly ascending order, every weight 1 and threshold 1
  (`encodeSliceWalletRootInstallData({ owners, salt })`,
  `readSliceWalletRootInstallData`). An account is created with the passkey
  that creates it under the zero salt; a recovery installs the recovered
  passkey alone under a fresh salt.
- **Owner changes.** The account adds a passkey with WeightedValidator's
  `addOwner(ownerId, 1)` and removes one with `removeOwner(ownerId)`, calling
  the validator itself. A removed owner is marked and never added or
  installed back, and the last owner is never removed.
- **Approvals.** An owner's approval is one ERC-7913 approval of its
  composite key (`encodeSliceWalletRootApproval`): its passkey's assertion,
  then its leanSPHINCS key's signature, both of the composite digest of what
  the root checks (`getSliceWalletCompositeKeyDigest` of
  `getSliceWalletRootApprovalHash`), from one prompt. Being an operation's
  only approval, it signs the operation's final hash, its fees included.
- **The install hash** (`installHash(account)`) is the keccak of the root's
  last install data, and every approval signs it: operations
  (`WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)`), every
  approval of an operation but the last
  (`Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 installHash)`)
  and messages and Kernel install approvals
  (`WeightedMessage(bytes32 hash,bytes32 installHash)`). Adding or removing
  an owner and lowering a weight keep it, so the other owners' signatures
  survive an addition or a removal; a removed owner's stop counting because
  its weight is gone. Setting the threshold or raising a weight rekeys it
  (the previous install hash hashed with that call), voiding every earlier
  approval. Where the account has no code, it is the creation's: its owners
  under the zero salt (`getSliceWalletRootInstallHash`).
- **The configuration hash** (`configurationHash(account)`) is the root's
  state: the install hash at install, then
  `keccak256(abi.encode(previous, keccak256(callData of the change)))` after
  each owner change. The index stores it, and chains that applied the same
  changes in the same order hold the same one.
- **Reads.** `readSliceWalletRoot` reads, in one call, Kernel's root, the
  install hash and which of the owners it names hold weight. Nothing on
  chain lists the owners: a state read names the ones it asks about
  (`SliceWalletAccountChangeScope.owners`) and the root's total weight tells
  whether it holds another. `SliceWalletIndexedRootReader` answers
  `{ deployed, owners, signers }` from Slice's index, `signers` the owners
  whose weight alone reaches the threshold; the chain then answers the
  install hash alone.
- **Comparing a key.** `getSliceWalletPasskeyCode(publicKey)` validates an
  uncompressed P-256 key and writes the first 80 bits of its SHA-256 digest
  in Crockford base32, as `XXXX-XXXX-XXXX-XXXX`, for two devices to compare a
  passkey before it is added.
- **Signatures.** `parseSliceWalletAccountSignature` tells a verifier the
  account's root signature from its bytes alone, bare or out of an ERC-6492
  wrapper that only creates the account, and
  `readSliceWalletRootSignaturePasskeys` the passkeys its approvals name, so
  a service can refuse a removed passkey before it checks anything on a
  chain.

### One approval for several operations

`validateUserOp` takes a signature
`0xff ‖ root ‖ uint8 count ‖ count × bytes32 proof ‖ proposalRoot ‖
uint8 count ‖ count × bytes32 proof ‖ approvals`. In the first tree each leaf
is an operation's final hash, the EIP-712 digest of its
`WeightedUserOperation` in the validator's domain (with the chain unless the
nonce is replayable); in the second, its proposal hash
(`getSliceWalletRootProposalHash`), which binds its calls and nonce but not
its fees. Pairs hash as `keccak256(abi.encode(min, max))`. As for one
operation, the last approval signs `WeightedUserOperations(bytes32 root)`
and every other `WeightedProposals(bytes32 root)` of `proposalRoot`, both
without the chain, so the last approver chooses the fees. With one approval
the proposal root is the operation's own proposal hash, with no proof
(`getSliceWalletRootOperationsTree`,
`getSliceWalletRootOperationsApprovalHash`,
`encodeSliceWalletRootOperationsSignature`). An operation is priced with
the deepest proof of its tree before the tree is built
(`getSliceWalletRootOperationsProofLevels`). So one passkey prompt covers
the same change on every chain, each operation with its own fees, paymaster
and nonce.

### Account changes

A change is a passkey's addition (`add`), its removal (`remove`) or the
recovery method set up, replaced or turned off (`recovery`):
`applySliceWalletAccountTargetChange` gives the target it leads to. It
takes one passkey prompt for every chain, whatever each chain's fees or
state:

- **Each chain's own operation** (`prepareSliceWalletAccountChange`), bound
  to that chain, on the root's chain-bound rotation key
  (`sliceWalletChainRotationNonceKey`, nonce key 1; everyday operations take
  key 0) where the chain stands, priced at the chain's quote with room for
  its base fee to double, so an operation for a chain skipped for lack of
  ETH can still be sent later. Its calls are built from the chain's own
  state (`buildSliceWalletAccountTargetCalls`). Where the account has no code
  and the signer is one of its creation's owners, it deploys the account
  through the chain's Slice Staker.
- **One catch-up copy**: the change itself, replayable, charging nothing, at
  the change's index in the account's copies
  (`getSliceWalletAccountChangeCopyNonce`, the replayable rotation key at the
  target's version less one). Its calls
  (`buildSliceWalletAccountChangeCopyCalls`) move the chain-bound rotation
  key on (so an operation built from a chain's state before the copy never
  runs after it), make the change and set the target's markers, and its
  gas is what they take. A chain brought up from its creation by copies
  alone takes them in order; where the signer is no owner there yet, its
  own operation is the change on top of the copies it lacks, at most 16,
  and repays them, each priced as the change, with the relayer's deployment
  at the creation's budget where the account has no code (`repaysGas`). A
  chain that lacks more, or whose operation the relayer's transaction can't
  execute or price within its chain's envelope, is left out before the
  prompt.
- **Paid from another chain**: where neither a paymaster nor the account
  pays a chain's operation, `coverSliceWalletAccountChangeOperations` has
  another chain's pay for it: that chain's operation charges nothing, and
  the payer's is priced again with its cost on top.
- **One approval** of the Merkle root of every chain's operation and the
  copy (`getSliceWalletAccountChangeApproval`), each operation then carrying
  its proof (`signSliceWalletAccountChange`). A paymaster's fields are added
  to an operation before the approval is asked.
- **Gas** is sized by each call's kind and the number of owners the root
  holds, and by a deployment's creation
  (`getSliceWalletAccountChangeGas`): EntryPoint 0.9 charges a tenth of the
  call gas an operation leaves unused.

### The account's target

A `SliceWalletAccountTarget` says where the account's settings should stand
on every chain:

| Field | Meaning |
| --- | --- |
| `account` | The account |
| `version` | Grows by exactly 1 with each target |
| `owners` | Every passkey of the account, `{ credentialIdHash, publicKey }`, in ascending owner id, 1 to 16 |
| `recovery` | The recovery method, `{ permissionId, recoveryGuardians }`, or null |
| `removed` | Passkeys removed, `{ credentialIdHash, publicKey, version }` each, at most 16; never an owner |

`parseSliceWalletAccountTarget` returns its canonical form and refuses any
other key; `hashSliceWalletAccountTarget` is its one hash. A removed passkey
leaves `removed` once no chain still holds it as an owner
(`selectSliceWalletAccountTargetRemoved`).

**It costs no prompt.** The target is bound into each operation of the
change that sets it by the last two calls of its batch, both the account's
own `setNonce` on install-nonce keys reserved for them
(`buildSliceWalletAccountTargetMarkerCalls`): the version key
(`sliceWalletAccountTargetVersionKey`) set to the version, and the target's
own key (`getSliceWalletAccountTargetKey(hash)`) set to 1. A
`SliceWalletAccountTargetProof` is one such signed operation with who signed
it, `{ signer, chainId, userOperation }`, the signer
`{ credentialIdHash, installHash, publicKey }`
(`getSliceWalletAccountChangeProof` takes the copy's).

**What a verifier checks, with no chain read**
(`verifySliceWalletAccountTargetProof`, `{ target, proof, idOrigin }`): the
operation's sender is the target's account; its call data is the account's
batch ending with this version's and this hash's markers; and its signature
is the signer's packed passkey approval, made at `idOrigin`, of the
operation's final hash under the signer's install hash, or of a Merkle root
the operation's proof leads to (`verifySliceWalletSignedOperation`). That
proves the signer signed this target, not that it is an owner anywhere.

**What a client reads and checks.** `getSliceWalletAccountTargetScope`
(`{ target, passkeys?, recoveryMethods?, proposals?, stops?, targetHashes? }`)
is what `readSliceWalletAccountState` must cover.
`resolveSliceWalletAccountTargetAction` (`{ row, state, acting, creation, idOrigin, … }`)
says whether a passkey applies a row to a chain: the proof verifies,
Kernel's install-nonce floor is 0, the chain's version marker is not above
the row's (nor at it with another target), the row's signer is an owner
there whose weight alone reaches the threshold, under the install hash it
signed under, and so is the acting passkey
(`hasSliceWalletAccountTargetAuthority`; `isSliceWalletAccountTargetOwner`
says only whether the root holds the passkey). It answers
`{ apply: true, marked }`, or `proof_invalid`, `floor_raised`,
`not_above_version` (with `inLine`), `signer_without_authority` or
`acting_without_authority`. The markers never say a chain is in line:
`holdsSliceWalletAccountTarget` does, from the chain's state (its root holds
exactly the target's owners, and the target's recovery method and no other
one named).

**What a client builds.** `buildSliceWalletAccountTargetCalls` builds, only
where the chain differs and in this order: each stop's cancel and burns, each
target owner's addition, each other owner's removal, the recovery method's
change, then the passkey's own calls and the markers. It answers
`{ calls, final, marked, markers, operations }`. The row is stored before
anything is sent; Slice ID keeps it in its ID registry, with each change's
copy.

The relays' call policy (`@slicekit/wallet/execution`) admits the account's
own `setNonce` on three kinds of key: key 0 in an operation bound to its
chain, the version key and a target's key at exactly 1. It admits an
owner's `addOwner` at weight 1 and its `removeOwner`, a root install of one
or more owners, and the copies' move of the chain-bound rotation key. Calls
an app asks for never reach the root validator.

### Stopped recovery requests

A stop is no part of the target. An account's signed stops are kept beside
it as a bounded list (`sliceWalletRecoveryStopLimits`: 8 entries, 4,096
bytes of call data and 2,048 of signature each). An entry is exactly one of
two forms, told apart by its shape (`parseSliceWalletRecoveryStopEntry`):

| | One-prompt stop | Evidence of a fee-paying stop |
| --- | --- | --- |
| Shape | `{ signer, userOperation }` | `{ chainId, signer, userOperation }` |
| Calls | The two burns of one request's key and nothing else | The account's own proposal cancels and request burns, at least one key burned twice |
| Nonce | The root's replayable key under the request's own nonce key (`getSliceWalletRecoveryStopNonceKey`) | The chain-bound rotation key, as a change's own operation |
| Fee | None, with the relayer's gas | Whatever the stop was signed with |
| Where its bytes run | On every chain that has the account and holds its signer as an owner, whatever the chain ran before. Anyone can send it | Only where it was signed for. It is never sent again |
| Built and read by | `buildSliceWalletRecoveryStop`, `parseSliceWalletRecoveryStop`, `verifySliceWalletRecoveryStop` | `parseSliceWalletRecoveryStopEvidence`, `verifySliceWalletRecoveryStopEvidence` |

- The stop's key is used by nothing else of the account: copies run under
  nonce key 0 and a recovery request under the recovery permission's id.
  So one signed stop is at the same nonce on every chain, and every owner
  signs the same operation for it.
- `verifySliceWalletRecoveryStopEntry` verifies either form with no chain
  read, and `getSliceWalletRecoveryStopRequests` reads the requests an entry
  ends from its call data alone: each request's key the batch burns at
  least twice. Those are what `getSliceWalletAccountTargetScope` takes as
  `stops`, and what `buildSliceWalletAccountTargetCalls` takes once the
  chain has said yes to the entry's signer.
- An entry's signature is no authority. It shows that the key written in the
  entry signed it, and anyone can make a key and sign a stop of any request
  for an account, the service that stores the entries included. Whoever
  sends a one-prompt stop's own bytes leaves it to the chain, which
  validates the signature against its owners; a passkey that takes an
  entry's burns into an operation of its own signs them itself, so it takes
  them only where the entry's signer is an owner of the chain it acts on
  whose weight alone reaches the threshold, under the install hash it signed
  under (`hasSliceWalletAccountTargetAuthority`).
- `hashSliceWalletRecoveryStopEntry` names an entry: the operation's hash
  with its signer's credential, so two owners' entries of one stop are each
  their own.
- `resolveSliceWalletRecoveryStopAction` says what a one-prompt stop comes
  to on one chain: `send`, `ended`, `spent`, `earlier_stop_missing`,
  `signer_without_authority` or `no_code`.
- A request's key at 2 or more means the request is over only for a request
  that starts at its key's first sequence, which every request of the
  recovery runtime does. Guardians can sign another request on the same key
  from where it stands, and that one takes another stop.

### Relaying for an account

Slice's relayer sends an account's changes with EntryPoint's `handleOps`
from a funded account that holds none of the account's keys and is the
operation's beneficiary. `@slicekit/wallet/server` holds the relayer's
chain-facing code (`src/relay/`): what it admits, what it plans and sends on
a chain, at what price, and the reads behind them. It needs no passkey and
no session: the account's stored rows and one read of each chain.

- **Three kinds of operation** (`parseSliceWalletRelayOperation`), each the
  account's own, signed by an owner the account's rows hold and did not
  remove:
  - a chain's own operation of a change (`change`), bound to its one chain
    on the chain-bound rotation key, with fees, or none where another
    chain's operation pays for it, calls the account-change policy admits
    and, where the account has no code, its deployment through the chain's
    Slice Staker; it may name a paymaster. EntryPoint repays the relayer
    from the account's ETH and deposit (or the paymaster's) in the same
    transaction. Up to 1,600,000 verification gas, 1,300,000 call gas
    and 5,000,000 `preVerificationGas`, and with EntryPoint's 200,000 no more
    than the 2,500,000 a transaction executes with (`gas_above_cap`);
  - a change's catch-up copy (`copy`), replayable and zero-fee at its index,
    ending with its target's markers, signed on every chain with the gas
    its calls take (`getSliceWalletAccountChangeGas`, its approval checked
    without the precompile): up to 800,000 verification gas, 1,300,000 call
    gas and no `preVerificationGas`, within the 2,500,000 a transaction
    executes with (`getSliceWalletRelayStoredCopies` reads the stored ones);
  - a zero-fee one-prompt stop of a recovery request (`stop`), signed with
    800,000 verification gas, 1,000,000 call gas and no
    `preVerificationGas` (`sliceWalletRelayLimits.signedGas`).

  Never a recovery request's own proposal or execution.
- **Sponsorship**: only on a chain the caller names `sponsored` does the
  relayer send copies alone, a stop, or a deployment before a change that
  needs no copy (`not_sponsored`, `no_code` elsewhere). Copies and a
  deployment before a chain's own change go on every chain: the change
  repays them, or another chain's operation does, which the caller checks.
  Slice's production relayer sponsors no chain.
- **The plan for a chain** (`getSliceWalletRelayScope`,
  `planSliceWalletRelay`): `current`, the steps to send (its `deploy` where
  needed, the stored copies it lacks in order where copies alone brought it
  up, then its own `operation`, whose nonce must be where those copies leave
  the chain-bound rotation key, no more than 16 copies on), or why nothing
  is sent there. Whether a chain is in line is read from its state, never
  from its markers. Where the account's ETH and EntryPoint deposit don't
  cover an operation's prefund, what it lacks
  (`getSliceWalletRelayShortfall`) refuses it before any simulation.
  Nothing is deployed for a stop.
- **The simulation** (`simulateSliceWalletRelay`): one `eth_simulateV1`, and
  a plan passes only when every call succeeds and the state read after them
  shows each step's effect (`showsSliceWalletRelayEffect`): an operation's
  `UserOperationEvent` says its calls ran.
- **The price** (`getSliceWalletRelayQuote`, `getSliceWalletRelayOperationGas`):
  a change is priced 15% above what the relayer expects to pay (the next
  block's base fee and its tip): its priority fee is the tip and 15% of that
  price, its most twice the base fee and that priority fee.
  `preVerificationGas` is `fixed + perByte × size`, the chain's data fee
  taken 15% above its read (`readSliceWalletRelayDataFeePerByte`). Where 15%
  comes to less than 0.000003 ETH on a rollup or 0.00001 ETH on Ethereum, the
  difference is added to `preVerificationGas`, and what its cap leaves out
  raises both fees; a chain whose fee caps leave no room is not priced. Its
  call and verification gas come from its calls
  (`getSliceWalletAccountChangeGas`).
- **Batches** (`cutSliceWalletRelayBatch`, `dryRunSliceWalletRelayBatch`): a
  chain's queue holds 64 operations, and a batch at most 8 of them, one for
  each account, within 8,000,000 gas and the chain's cost ceiling. Before it is
  signed, the batch runs as one `eth_simulateV1` of its `handleOps`: an
  operation EntryPoint refuses leaves with its AA code, one whose calls
  revert leaves (`calls_reverted`), and a batch the accounts pay for is kept
  only while their repayments cover its cost (`getSliceWalletRelayWorth`,
  `fee_below_cost`). It runs at most once for each operation, and answers
  the gas limit the batch is sent with.
- **Gas limits** (`getSliceWalletRelayGasLimit`,
  `getSliceWalletRelayBatchGasLimit`): a deployment is sent with its
  simulated gas and a quarter more, within 1,500,000; an operation with its
  signed limits and EntryPoint's 200,000. Arbitrum takes the cost of a
  transaction's data on Ethereum out of its gas limit before it runs
  (`readSliceWalletRelayDataFee`'s `l1Gas`): that gas and a quarter more go
  on top, outside the caps. `readSliceWalletRelayDataFees` reads several
  transactions' fees at once: one Multicall3 read on OP Stack, one read each
  on Arbitrum, whose node answers its `NodeInterface` to a direct call
  alone.
- **The node** (`createSliceWalletRelayNode`, `readSliceWalletRelayFees`):
  one HTTP request for each call, never repeated, answering the node's
  result, its refusal, or no answer.
- **Bounds** (`sliceWalletRelayLimits`): a 98,304-byte request body, 8
  chains and 8 operations a request, 16 copies a chain's plan; a
  12,288-byte status read of 18 step ids a chain (a deployment, 16 copies
  and an operation), and a 1,024-byte terms read.

## Chain-backed tests

Three suites run the wallet against real contracts on local chains. They are
part of the default `bun run test`, and each has its own script:

| Script | Starts | Covers |
| --- | --- | --- |
| `test:e2e:account-changes` | Two Anvil chains, ids 10 and 8453 | Recovery by a key, by two wallets given the account's address, and of guardians set up again on one chain under their next generation, with a request stopped on both chains |
| `test:e2e:two-chain` (monorepo only) | Two Anvil chains, ids 31337 and 10, and an Alto bundler for each | One account at the same address on both chains, its deployment through Slice's Staker, and an app grant's UserOperation; a second passkey added on both chains and the first removed, each with one prompt for both, a message the first signed still verifying after the addition and not after its removal; and the relay's transactions: copies that bring a chain up, a chain deployed with them, paid changes, a removal and a one-prompt stop; and changes a paymaster pays for an account with no ETH, a chain it never used caught up behind the relayer's deployment and two copies, repaid by the change that runs behind them |
| `test:fork` (monorepo only) | One Anvil fork of Base and an Alto bundler | The Kernel passkey suite against Base's state |

Two chains are needed because the subject is what happens across chains: one
approval that more than one chain's operation carries, an account missing on
one chain and deployed on the other, and a chain behind the account's target
brought to it from its own state. A single chain shows none of these. The chain ids differ, so a signature bound to one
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
