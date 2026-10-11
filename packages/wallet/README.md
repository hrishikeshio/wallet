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
- WebAuthn root, device, permission, recovery, and signer-frame ceremonies;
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
- Non-browser integrations can use a dedicated scoped signing adapter through `@slicekit/wallet/server`. Store-management consent can restrict exact operations and one store per descriptor. Browser keys are never exported; unattended custody, permission installation and revocation must be implemented by the integrating connector. Checkout still requires its independent policy co-signing flow.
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
  helpers plus the protocol server surface. It is not an application request
  verifier.
- `@slicekit/wallet/ceremony-routes`: the canonical embedded-dialog and
  broker-required ceremony route sets.
- `@slicekit/wallet/service-origins`: `getSliceServiceOrigin`, the origins of
  the Slice services the package reaches.

Server and infrastructure consumers should import only the explicit
`/protocol`, `/kernel`, `/policy`, `/execution`, or `/server` entry point they
need. The package root is the client/account surface and is not an umbrella
barrel for server runtimes.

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
registry, and the Slice API (`https://api.slice.so`) for checkout and
store-management execution and slicer validation. Nothing configures that: no
option, parameter or environment variable points the package at another
deployment. Applications still choose their own RPC, bundler and paymaster
transports.

## Provider

Use `createSliceWalletProvider()` from `@slicekit/wallet/provider`. The canonical factory always uses Slice ID and fixes all account security metadata; applications may select admitted chains and override only RPC and bundler transports. A request may supply its own ERC-7677 paymaster URL and canonical JSON-compatible context. Applications using Wagmi can adapt this public provider through a custom connector.

The provider exposes root-confirmed account, signature, and call methods plus Slice's versioned session-permission methods. Slice does not advertise ERC-7710 or ERC-7715 compatibility. Calls that do not match an active Slice permission are sent through the visible root ceremony.

The generated manifests currently leave Ethereum, OP Mainnet, Base, and Arbitrum One **unadmitted** while their Kernel deployment facts and required hashes are pending, and while Slice's Staker, owned by a Slice multisig that does not exist yet, has no address. Anvil is admitted only for Slice's own development against its local services. Configured chain IDs and intended address parity do not establish production support; resolve authoritative deployment inputs and regenerate/verify the profile before advertising it. Slice commerce contracts and policies remain Base-only.

The public provider remains a beta surface until the signer contract audit, Base deployment canary, real-browser bridge matrix, API security review, and external-origin rollout gate are complete.

## Deployment profiles

The retained `factoryVersion` field is a deployment-profile selector, not only a Kernel version label. The current immutable profile is `slice-kernel-v4-ep09-r1`: Kernel `0.4.0` behind its pinned ERC-1967 proxy and factory, EntryPoint `0.9`, and the current WebAuthn root validator. Only the exact profile ID is accepted; raw Kernel version labels and unknown values are rejected.

The Kernel contracts are built from `zerodevapp/kernel` commit `c960b42d2ed4adb0d5328f6e762962debdf8e57a` by `packages/contracts/scripts/build-kernel-release.sh`; see the wallet contracts README. Against that release, a permission's signer install data is `permissionId ‖ execute`, which grants the permission the ERC-7579 `execute` selector alone. ERC-1271 signatures lead with the one-byte validation type: `0x00 ‖ signature` for the passkey root and `0x02 ‖ permissionId ‖ signatures` for a permission, before any ERC-7739 appendix. Kernel and EntryPoint `0.9` accept a validity window strictly after `validAfter` and through `validUntil`, and the session signers refuse to sign at `validAfter`.

Profiles are immutable. A future deployment is added under a new profile ID and new manifest facts; it does not edit r1 or reinterpret a persisted credential. New credentials store the canonical profile ID. Recovery codes have no selector field and therefore default to the current profile; this is defaulting, not alias resolution.

Recovery restores WebAuthn root authority through the existing timelocked uninstall/install lifecycle. It does not authorize account self-calls, arbitrary module administration, or implementation upgrades. Any future implementation upgrade requires a separate root-authorized ceremony and an independently audited, code-hash-pinned admission target.

A recovery proposal is the account's own call to TimelockPolicy's `createProposal` (`buildRecoveryProposalCall`), inside the calldata the recovery signer signs, and its delay starts when the operation runs. Both the proposal and its execution carry no fee and fixed gas limits (`sliceWalletRecoveryOperationGas`): they charge the account nothing, which TimelockPolicy requires of a proposal without a paymaster, and whoever sends them to EntryPoint pays for the transaction, so an execution signed with its proposal can be sent by anyone once the delay passes. The recovery permission's CallPolicy admits only that proposal and the root validator's uninstall and install.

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

Every grant has one shared limit on its UserOperations, `rateLimit: { count, intervalSec }`, and expires within 30 days. The name is the upstream policy's (`RateLimitPolicy`); what it enforces is a budget for the grant's whole life, not a rate per period. `count` (1–100) is how many UserOperations the grant can ever run. The first can run as soon as the grant is approved, and one more becomes available every `intervalSec` (60 seconds through the grant lifetime) after that, counted from the grant's start: one not used yet stays available, so several can run close together after a pause, and nothing refills once `count` have run. An operation whose turn comes after `expiry` never runs: keep `(count - 1) × intervalSec` shorter than the lifetime for all `count` to become available before the grant ends. The limit counts delegated UserOperations, not inner calls. One-use access is `count: 1` with an interval equal to the requested lifetime. The wallet keeps one active grant for each exact origin, account, and chain; rotation replaces that grant and revocation disables it onchain.

The browser key is a non-extractable P-256 key isolated by exact origin, account, chain, and grant kind. Generic execution requires its signature plus the standard Kernel-compatible Call, Timestamp, and Rate Limit policies. The Call Policy validates every leg of an atomic batch against the granted rules; value and amount limits apply per inner call, while the limit on operations counts the batch as one UserOperation. The key signs UserOperations only: every app grant ends with `DenySignaturePolicy`, a Slice policy without state or configuration that passes every operation and refuses every signature request, so the account's ERC-1271 answer to any message or typed data signed with the key (a token permit, an off-chain order) is invalid. `assertWalletPermissionSignsNoMessages` refuses to build a grant whose policies would let a message through; messages are signed by the passkey. The consent ceremony displays the canonical origin, chain, expiry, raw target/token and recipient/spender addresses, maximum amount, operation, and the limit on operations: how many in total, and how often one more becomes available. The app never supplies a signer, permission ID, policy hash, enable signature, or UserOperation. Registry metadata is not execution authority, so an already installed, locally hydrated grant remains usable through an auth-registry outage.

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

This is separate from the `atomic` EIP-5792 capability. A wallet may support EIP-5792 without supporting Slice permissions or promptless execution. The typed actions check `slicePermissions` and throw `SliceWalletPermissionUnsupportedWalletError` with code `SLICE_PERMISSIONS_UNSUPPORTED` when it is absent, including when the wallet does not implement capability discovery. Provider errors otherwise retain their numeric EIP-1193/Slice codes, including `-32602` for invalid input, `4100` for a disconnected account, `4200` for an unsupported method, and `4901`/`4902` for chain errors.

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

A non-empty request executes without another prompt only when every call matches an active generic descriptor. Matching multi-call requests execute as one atomic UserOperation and consume one rate-limit unit. An empty list is rejected. An unmatched target, selector, recipient, spender, value or amount, an expired grant, or a chain/rate mismatch uses the existing visible root-confirmation path. The wallet never decomposes a multi-call request into separately permissioned operations and never falls through to a checkout or management key.

Paymaster sponsorship is optional and does not change permission scope or validity. A request may use the standard paymaster capability with a canonical JSON-compatible context. Permission deadlines apply equally to self-funded and sponsored operations.

Slice commerce applications do not consume generic grants. Shop, Dashboard, API, and automation flows use their dedicated checkout, management, API, or automation authorities.

## Checkout, allowance, and reservations

Promptless Slice checkout is a separate 2-of-2 authority: the origin-bound browser P-256 key initiates and signs each operation, and the Slice co-signer signs only after independently validating the exact sender, origin, nonce mode, calls, live product prices, payment totals, USD allowance, gas bounds, and expiry. The co-sign challenge lasts at most 120 seconds, and the weighted onchain signer enforces the resulting `validUntil` deadline with or without a paymaster.

ERC-20 checkout uses one atomic, deterministic batch: a fresh aggregate approval for each checkout currency in deterministic token order, then exactly one canonical `ProductsModule.buy` or `ProductsModule.pay`. The frame and co-signer reject missing, duplicate, reordered, or under-approvals. Buffered approvals above the current live requirement are allowed, and their full authorized amounts are reserved against the USD permission. If approval fails or leaves insufficient allowance, settlement reverts.

Checkout allowances use canonical unsigned 128-bit micro-USD strings and either one grant-lifetime window or fixed half-open UTC daily windows. Pending variants sharing one full Kernel nonce reserve only the maximum still-viable quoted amount. A finalized successful inclusion confirms the included quote; a finalized reverted inclusion releases allowance but leaves the nonce consumed; only finalized proof that no variant was included releases the nonce for a new generation. Pending evidence remains fail-closed through RPC or finality outages.

## Recovery

A recovery key exists only in the recovery code its owner keeps (`encodeSliceWalletRecoveryCode`): `SLW-` and base32 groups holding the chain it was made on, the account and its number, the key, the id hash and public key of the passkey the account was created with, a checksum, and, for a key made for an existing account, the account's creation installs. A recovery wallet keeps its own key. Recovery can rotate control after its timelock even when hosted wallet services and their databases are unavailable; it does not reverse confirmed transactions. After control is restored, the recovered root can revoke both generic and Slice service permissions onchain, and registry reconciliation records the resulting lifecycle state when services return.

### Every chain at once

The recovery runtime (`createSliceWalletRecoveryRuntime`) recovers the account on every chain of its environment where its guardians are the account's recovery, the authorization chain first. It reads each chain's current state through one bounded call (the guardians, the timelock, the signer's epoch, which generation of the recovery permission the account holds) and nothing from any Slice service: no log is queried, and no read grows with the account's age. Histories may differ between chains.

Recovery takes the account as an input. A recovery key's backup names it. A guardian approving someone else's request reads it from the request link. A wallet starting a recovery is given the account's address (`parseSliceWalletRecoveryAccountAddress`, `unlockSliceWalletRecoveryWallet`), and the account's other recovery wallets when it has any (`getSliceWalletRecoveryWalletCandidates`): nothing on a chain lists the accounts a wallet guards. A host may fill the address in from the ID registry (`lookupSliceWalletRecoveryWalletAccounts`), which also tells how the account was created; recovery never needs it.

A chain where the guardians aren't the account's recovery, one where the account has no code and can't be deployed from what is at hand, and one that doesn't answer are each left out and reported with their reason (`status.leftOut`): the others go ahead, and the result is verified and reported chain by chain. A recovery key deploys the account where it is missing, from the creation its backup carries, when that creation installs the key. A wallet does so only when it was told how the account was created. A chain that didn't answer is read again on every retry until the recovery has started.

### Generations

The recovery permission's id is the first 4 bytes of a hash of its configuration (the call policy, the timelock, the guardians) and a generation number. ZeroDev's CallPolicy marks a removed permission id deprecated for good, so a configuration that returns (a wallet removed and added back) could never be installed again under the same id: it installs under its next generation. An account is created with generation 0; setting a recovery up reads each generation's state on every chain in one call (`readSliceWalletRecoveryGenerations`) and takes the lowest that every chain either holds or never used (`selectSliceWalletRecoveryGeneration`), so the id, and the signed change, are the same everywhere. A configuration has 8 generations (`sliceWalletRecoveryGenerationLimit`): the bound keeps every read small and fixed, and past it setup asks for a different configuration. Recovery finds the installed id the same way, by reading all 8 in the call it already makes: nothing lists a Kernel account's permissions.

Each request runs on a nonce key of its own. Kernel's nonce is `[1 byte mode | 1 byte type | 20 bytes validation id | 2 bytes nonce key | 8 bytes sequence]`: every 2-byte nonce key is a separate sequence of the recovery permission, starting at 0. A request draws a few random keys (1 to 65,535), reads where each stands on every chain in that same batch and takes the first one unused everywhere (`getSliceWalletRecoveryNonceKey`). Its proposal is then at sequence 0 and its pre-signed execution at 1 on every chain, so one signed proposal and one signed execution serve them all, whatever each chain ran before, and no other request's operations share their nonces. Random keys keep requests prepared apart from colliding; the read is what makes a key usable. Both operations are signed when recovery starts, so finishing asks no guardian again.

Two things can still ask for more signatures. Both operations name the permission id, in their nonce and in the proposal they record, so chains that hold the guardians under another generation (set up again on some chains only) take a request of their own: another key, another pair of operations. And a guardian signature names its signer's configuration epoch, which the signer raises at each install, so chains at another epoch take the same two operations, on the same key, under signatures of their own. CallPolicy installs a permission id once per chain, so an installed recovery permission stands at epoch 1 on every chain and nothing Slice ID does leads to this second case; the runtime handles it all the same.

The payer, the recovery key itself or a key the host keeps in the page for a wallet guardian, deploys missing accounts from their original creation material and sends each operation with `handleOps`. The session journals every request before signing it, so retries and approval collections reuse the original hashes on unfinished chains. A guardian below the threshold collects the others' approvals through `approve`. Each chain keeps its own proposal and waiting period; a step completes when every chain the recovery runs on has completed it. A signed finish can be shared for anyone to send after the delay.

Recovery operations charge the account nothing, so an EOA payer sends `handleOps` directly and pays transaction fees on each chain. Ordinary bundlers cannot collect an operation fee from these operations. Recovery does not replay history or equalize nonce counters.

Any of the account's passkeys can stop a request during its waiting period. A stop burns the request's key twice on every chain (`buildRecoveryRequestBurnCalls`, EntryPoint's `incrementNonce`) and cancels its proposal where one is pending. A chain the proposal never reached stands at sequence 0 and ends at 2; one it reached stands at 1 and ends at 3. Past 1 everywhere, neither signed operation can validate on any chain again. The proposal's nonce names the key, so a listing of pending proposals is all a stop needs to know which keys to burn. Stopping one request leaves any other the guardians signed untouched; replacing the guardians installs another permission, and voids every signature made for the one before. Different guardian sets on different chains are an authority mismatch, which recovery reports chain by chain: resolving one requires an owner or guardians currently authorized on that chain, or a previously signed change that still validates there.

An owner's own account changes (`syncSliceWalletAccountChanges`) reach a lagging chain from kept signed operations: a replay simulation reports each operation and skips what EntryPoint refuses, and a chain the kept operations don't bring to the reference is `pending`, never `diverged`.

Slice ID's `/recover` page and the self-hosted recovery application
(`apps/recovery`) run this same runtime. The application is downloaded as a
reproducible, checksummed release artifact and served from localhost: it
recovers the account on the RPCs its user enters, without `id.slice.so`, which
it needs only to hand the recovered account to a Slice ID passkey. It is for
someone who would rather not enter a recovery key on a hosted page, which can
read what is typed into it, or for when that page is unavailable. Production
releases that change the root ceremony, signer frame, co-signer, or recovery
application require independent two-person approval.

## Chain-backed tests

Three suites run the wallet against real contracts on local chains. They are
part of the default `bun run test`, and each has its own script:

| Script | Starts | Covers |
| --- | --- | --- |
| `test:e2e:account-changes` | Two Anvil chains, ids 10 and 8453 | A device aligning an account from current chain state and stored signed changes, and recovery by a key, by two wallets given the account's address, and of guardians set up again on one chain under their next generation |
| `test:e2e:two-chain` (monorepo only) | Two Anvil chains, ids 31337 and 10, and an Alto bundler for each | One account at the same address on both chains, its deployment through Slice's Staker, and an app grant's UserOperation |
| `test:fork` (monorepo only) | One Anvil fork of Base and an Alto bundler | The Kernel passkey suite against Base's state |

Two chains are needed because the subject is what happens across chains: one
signature that more than one chain accepts, an account missing on one chain
and deployed on the other, and one chain catching up with another. A single
chain shows none of these. The chain ids differ, so a signature bound to one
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
