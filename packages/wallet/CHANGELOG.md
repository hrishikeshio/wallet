# @slicekit/wallet

## 0.3.1

### Patch Changes

- Depends on ox 1.
- Depends on viem 2.58.10 or later.

## 0.3.0

### Minor Changes

- Each Slice ID device is one root owner, a composite key of its passkey and its leanSPHINCS key that both sign every approval, and `@slicekit/wallet/protocol` gains helpers to encode, sign and verify composite keys of any members.
- Slice accounts deploy on Kernel v4 built at zerodevapp/kernel `437075d`, which reads a validity window in block numbers exactly when EntryPoint v0.9.0 does, through its KernelFactory `0x0b114d517D58D47085D74F78B7F47c862a06D53b` and the ERC-6492 bootstrap factory `0x44c4910510C26E84670478d3538eCc1a810C3B7b`.
- An owner's key whose leanSPHINCS half is zero is a composite key of its passkey alone, which approves without a leanSPHINCS signature, and a chain is admitted without LeanSphincsVerifier. Where LeanSphincsVerifier has no runtime on record, Slice ID makes new passkeys that way, its dashboard shows them without the quantum-safe badge, and sign-up skips the backup step: recovery keys and guardian codes aren't available there.
- `@slicekit/wallet/utils` exports `leanSphincs`, whose `generateKey`, `sign` and `verify` make and check post-quantum signatures of any data that the leanSPHINCS verifier contract accepts for its keccak-256 hash, and `@slicekit/wallet/lean-sphincs/signer.wasm` is the signer to pass where WebAssembly can't be compiled at run time.
- Recovery guardians are weighted signers under one threshold, and a recovery code or a passkey guardian is a composite key of an elliptic-curve key and a leanSPHINCS key that sign together. A recovery code holds one seed for both keys and the account's whole guardian set, so it can start a recovery that other guardians approve; approval codes, finish links and the recovery runtime carry composite approvals, and the runtime takes a passkey guardian as a source.
- A recovery takes at most 7 signatures, as many as one recovery operation carries (`sliceWalletRecoveryApprovalLimit`): recovery setup offers up to 7 guardians needed, or 6 with the recovery key required, and says so once more guardians are added.
- An owner's approval asks fixed verification gas (`getSliceWalletRootVerificationGas`): its leanSPHINCS check, its passkey's P-256 check by the chain, and, where the operation deploys the account, its creation and recovery install.

### Patch Changes

- The Slice relayer sends a transaction with up to 2,500,000 gas, and an operation the account pays for carries up to 5,000,000 pre-verification gas.
- Relayed operations, stored recovery stops and account targets' proofs take signatures of up to 32,768 bytes, three owners' approvals by both of their keys, and a relay request's body up to 720,896 bytes.
- The package ships leanVM's MIT license beside `lean-sphincs/signer.wasm`, the leanVM code it carries.
- `@slicekit/wallet` declares no side effects, so a bundle keeps only the modules its imports use.
- A recovered passkey's registration says Slice ID's own error when Slice ID stops before asking for the root's signature.

## 0.2.0

### Minor Changes

- A change to an account's passkeys or its recovery method takes one passkey
  prompt for every chain the account lives on, whatever each chain's fees or
  state. A change is a passkey's addition (`add`), its removal (`remove`), or
  the recovery method set up, replaced or turned off (`recovery`). Each chain's
  current state is what counts: it is read with one call, chains need not share
  a history or the same nonces, and no log is queried. Unless an entry is
  named, everything here is exported from the package root.

  - **The operations** (`prepareSliceWalletAccountChange`, also from
    `@slicekit/wallet/server`):
    - each chain's own operation, bound to that chain, on the root's
      chain-bound rotation key (`sliceWalletChainRotationNonceKey`, nonce key
      1, from `@slicekit/wallet/protocol` and `@slicekit/wallet/server`;
      everyday operations take key 0) where the chain stands
      (`getSliceWalletAccountChangeNonce`). Its calls are built from the
      chain's own state (`buildSliceWalletAccountTargetCalls`), it is priced at
      the chain's quote with room for its base fee to double, and where the
      account has no code and the signer is one of its creation's owners, it
      deploys the account through the chain's Slice Staker;
    - one catch-up copy: the change itself, replayable and charging nothing,
      at the change's index in the account's copies
      (`getSliceWalletAccountChangeCopyNonce`: the replayable rotation key,
      `sliceWalletReplayableRotationNonceKey`, at the target's version less
      one; both from the same two entries). Its calls
      (`buildSliceWalletAccountChangeCopyCalls`) move the chain-bound rotation
      key on, so an operation built from a chain's state before the copy never
      runs after it, then make the change, the same calls on every chain
      (`getSliceWalletAccountTargetChangeCalls`), and set the target's markers.
      A chain brought up from its creation by copies alone takes them in
      order; where the signer is no owner there yet, its own operation is the
      change on top of the copies it lacks. A copy is needed only while a
      chain lacks its change: once every chain is marked at its version or
      past it (`getSliceWalletAccountTargetMarkers`, from
      `@slicekit/wallet/server`), it and every earlier copy can go.

    A chain without an operation says why (`skipped`: `current`,
    `signer_not_owner`, `no_staker`, `too_many_calls` or `not_priced`).
  - **One approval.** `getSliceWalletAccountChangeApproval`
    (`{ installHash, operations }`) answers the Merkle root of every chain's
    operation and the copy, the challenge the passkey approves once, each
    operation's proof and each one's proposal hash; `signSliceWalletAccountChange`
    gives each operation that approval with its own proof and proposal hash. A paymaster's fields are added to an operation before the
    approval is asked. `getSliceWalletAccountChangeProof` is the target's proof
    from the signed copy.
  - **Gas.** `getSliceWalletAccountChangeGas`
    (`{ calls, chainId, owners, proofLevels?, deploys? }`, also from
    `@slicekit/wallet/server`) is fixed by each call's kind, the owners the
    root holds, the levels of the approval's proof and, for an operation that
    deploys the account, the guardians it is created with, so a change needs
    no chain and no bundler before it is signed. A chain's own operation makes
    1 to 10 calls; a catch-up copy (`chainId: null`) is sized for however many
    it makes, up to the change call cap.
  - **Nonce keys and hashes** (`@slicekit/wallet/kernel`).
    `getKernelReplayableRootNonceKey` is the root's replayable EntryPoint key,
    apart from its ordinary key 0, and `getKernelPermissionNonceKey` and
    `getKernelValidatorNonceKey` take an optional `replayable`.
    `getKernelChainAgnosticUserOperationHash` is the hash Kernel checks in that
    mode, EntryPoint v0.9's with the chain id left out of the domain, and
    `getKernelUserOperationSigningHash` returns it or the chain-bound hash, by
    the operation's nonce. `splitKernelNonce` and
    `isKernelReplayableValidationMode` read a nonce.
  - **Replayable operations.** A `SliceWalletReplayableUserOperation` is
    `sender`, `nonce`, `callData`, the gas fields and `signature`. It never
    deploys the account or names a paymaster, because those bytes differ by
    chain (`assertSliceWalletReplayableUserOperation`).
    `serializeSliceWalletReplayableUserOperation` writes one as JSON with its
    quantities as hex strings, and `parseSliceWalletReplayableUserOperation`
    reads it back; these three are also exported from
    `@slicekit/wallet/server`. `getSliceWalletReplayableOperationHash`,
    `getSliceWalletReplayableEntryPointHash`,
    `toSliceWalletReplayableViemUserOperation` and
    `getSliceWalletRotationEntryBurns` (the EntryPoint keys an operation's
    calls burn with `incrementNonce`) read one.
  - **The state read.** `readSliceWalletAccountState`
    (`{ account, blockNumber?, chainId, client, scope }`) is one `eth_call` of
    Multicall3's `aggregate3` at one block, of at most 192 views. It fails with
    `SliceWalletAccountStateError` unless every view answered, and
    `SliceWalletAccountStateScopeError` refuses a larger scope. It returns a
    `SliceWalletAccountState`: `deployed`, `nonces` (EntryPoint's next sequence
    on every key read), `installNonces` and `installNonceFloor` (Kernel's, for
    the target's markers), `pendingProposals`, `permissions`, `root` and
    `digest`.
    - `root` is Kernel's root validation and what WeightedValidator holds: its
      configuration hash and install hash, which of the owners the scope names
      hold weight or were removed for good, its threshold, and its total
      weight, which tells whether it holds an owner the scope didn't name.
    - `digest` is a hash of the settings that decide who signs: Kernel's root
      and what WeightedValidator holds for it, each installed permission with
      its signer, policies and key, each guardian, and whether each recovery
      proposal can still run. Sequences and module epochs are left out, so two
      chains with one digest take the same new change, whatever each ran to get
      there.
    - `getSliceWalletAccountChangeScope`
      (`{ account, creation?, entries?, owners?, permissionIds? }`) returns what
      to read (`SliceWalletAccountChangeScope`: keys, install-nonce keys, owners
      by owner id, permissions, guardians and proposals) from what is known: the
      account's creation, the signed changes known for it, and any owner or
      permission named besides. An operation on a key none of these names, and
      an owner none names, go unseen.
    - `compareSliceWalletAccountNonces` (`equal`, `behind`, `ahead` or
      `forked`) and `isSameSliceWalletAccountState` work on its result, and
      `encodeSliceWalletAccountStateRead` is the call itself.
  - **Payers.** A `SliceWalletRotationPayer` includes an operation: `submit`
    resolves once it is mined (`SliceWalletRotationInclusion`), `deploy`
    creates the account, and `find` returns the inclusion of an operation whose
    confirmation was lost. `createSliceWalletEoaRotationPayer` deploys the
    account, tops up its EntryPoint deposit and sends `handleOps` from an EOA,
    after running it (`eth_call`): an operation EntryPoint would refuse is
    never sent, and the refusal names its AA code.
    `SliceWalletRotationUnfundedError` and
    `SliceWalletRotationPayerRefusalError` are the other refusals.
  - **The creation.** A `SliceWalletAccountCreation` is the KernelFactory call
    that creates the account (`account`, `factory`, `factoryData`).
    `getSliceWalletAccountCreation` builds it from the passkey, index and
    installs the account was created with, `assertSliceWalletAccountCreation`
    refuses one that does not derive the account or whose root is not
    WeightedValidator (`SliceWalletAccountCreationError`), and
    `getSliceWalletRegistryAccountCreation` derives it from the ID registry's
    rows of the account's passkeys with no chain read.
  - **Admission** (`@slicekit/wallet/protocol` and
    `@slicekit/wallet/execution`). `isAcceptedSliceRotationUserOperation`
    (`{ chainId, userOperation }`) admits a replayable operation that has no
    deployment, no EIP-7702 authorization and no paymaster:
    - on the root's replayable key under nonce key 0, one to ten calls, each
      one a change signed once for every chain may make
      (`isAcceptedSliceRotationCall`): an owner's `addOwner` at weight 1 or its
      `removeOwner`, WeightedValidator's install of one or more owners or its
      uninstall, a recovery permission's install or removal, the cancel of the
      account's own recovery proposal, the burn of a recovery request's key,
      the move of the chain-bound rotation key, or the target's two markers;
    - on a recovery request's key, the proposal alone at sequence 0
      (`isAcceptedSliceRecoveryProposalCall`) and the root's rotation alone at
      sequence 1 (`isAcceptedSliceRecoveryExecutionCalls`).

    `isKernelReplayableNonce` and `isKernelReplayableRootValidationNonce`
    classify a nonce.
- An account change's operation on each chain can be paid for by a paymaster
  while it is still signed once for every chain.

  - **`@slicekit/wallet`:** `sponsorSliceWalletAccountChangeOperation`
    (`{ operation, paymaster, proofLevels, quote }`) gives a chain's own
    operation of an account change a paymaster's fields before its approval
    (ERC-7677): the stub's fields, its gas priced again at the chain's quote
    for their size, and the paymaster's data for the operation as priced
    unless the stub is final. It answers null where those fields would take
    the operation past its chain's safety envelope or the relayer's gas for
    one operation. `prepareSliceWalletAccountChange` answers the
    `proofLevels` its operations were priced with.
  - **Slice ID:** every account change asks Slice ID's paymaster for each
    chain's operation, all at once, before its one prompt. Where the paymaster
    pays, the account needs no ETH on that chain: Slice's relayer sends the
    operation, deploying the account where it has no code, and EntryPoint
    repays the relayer from the paymaster's deposit. Where the paymaster
    refuses, fails or is paused, the account pays through the operation's fees.
- Authorize Slice ID gas sponsorship with the account's session, preserve detached paymaster signatures through signing and submission, and reconcile sponsorship holds against finalized EntryPoint events and signed validity windows. Slice ID caps each operation's maximum prefund at $0.50 and each account's daily budget at $1 per UTC day across its chains, using the ETH/USD quote of each authorization. Apps sign their accounts' paymaster requests through their own sessions: `@slicekit/id` has the `wallet-paymaster` route (`forwardSliceIdWalletSponsorship`, the `sponsorUserOperation` action), which needs a session with `base` at the ID registry, and `@slicekit/wallet` takes `fetchSponsorshipRequest` in the provider and the transport. Slice ID's dashboard offers an earlier session the update it needs.
- An account's settings are described by one signed target: the passkeys that
  own its root, its recovery method and the passkeys it removed, under a
  version that only grows. A change names the target it leads to in the
  operation the passkey already signs, and each chain records the version and
  the target an operation named there, which keeps an older row out. Whether a
  chain is in line with the target is read from its state. Unless an entry is
  named, everything is exported from the package root.

  - **The target.** A `SliceWalletAccountTarget` is
    `{ account, version, owners, recovery, removed }`, plain JSON.
    `parseSliceWalletAccountTarget` reads one, returns its canonical form and
    throws on anything else: a version outside 1 to 2^53 − 1, no owner or more
    than 16, a recovery whose permission id is no setup of its guardians, more
    than 16 removed passkeys, a removal dated after the target, a passkey
    listed twice or both an owner and removed, or any other key.
    `serializeSliceWalletAccountTarget` writes the same form, and
    `hashSliceWalletAccountTarget` is its one hash, whatever order its lists
    are given in. `parseSliceWalletAccountTargetRecovery` reads a recovery
    method alone. A stopped recovery request is no part of it.
    `applySliceWalletAccountTargetChange`
    (`{ account, change, creation, current, removed? }`) gives the target an
    `add`, `remove` or `recovery` change leads to, at the next version.
  - **The markers.** A change's batch ends with two of the account's own
    `setNonce` calls on install-nonce keys reserved for them
    (`buildSliceWalletAccountTargetMarkerCalls`,
    `{ account, targetHash, version }`): `sliceWalletAccountTargetVersionKey`
    (`0x02` and 23 zero bytes) set to the version, and
    `getSliceWalletAccountTargetKey(targetHash)` (`0x03`, then the first 23
    bytes of the hash) set to 1. Kernel reverts the whole batch for a version
    that is not above the chain's. `readSliceWalletAccountTargetMarkers`
    (`{ account, callData }`) finds them at the end of a batch, or answers null.
    `readSliceWalletInstallNonceKey` tells what an install-nonce key is for:
    app grants (key 0), the version or a target.
  - **The proof.** A `SliceWalletAccountTargetProof` is
    `{ signer, chainId, userOperation }`: one signed operation of the change,
    its signer `{ credentialIdHash, installHash, publicKey }`, and the chain it
    is signed for (null for one signed in Kernel's replayable mode).
    `buildSliceWalletAccountTargetProof` takes it from a signed operation,
    `serializeSliceWalletAccountTargetProof` writes it as plain JSON and
    `parseSliceWalletAccountTargetProof` reads it back, refusing anything else.
    `verifySliceWalletAccountTargetProof` (`{ target, proof, idOrigin }`) says
    whether the signer signed that target, with no chain read: the operation is
    the account's, its calldata ends with the target's markers, and its
    signature is the signer's packed approval, under its install hash, of the
    operation's final hash or of a Merkle root the operation's proof leads to
    (`verifySliceWalletSignedOperation`, `{ idOrigin, operation }`). That
    proves the signer signed the target, not that it is an owner anywhere.
  - **A chain.** `getSliceWalletAccountTargetScope`
    (`{ target, passkeys?, recoveryMethods?, proposals?, stops?, targetHashes? }`)
    is what `readSliceWalletAccountState` must cover to apply a target, and
    `getSliceWalletAccountTargetMarkers` (`{ state, targetHash }`) reads the
    markers from the state: the version, whether the chain holds that target,
    and Kernel's floor, which means the version cannot be trusted unless it is
    0. `getSliceWalletAccountTargetRoot` (`{ creation, state }`) is the root a
    chain holds, and `isSliceWalletAccountTargetOwner`
    (`{ creation, credential, installHash?, state }`) whether a passkey is one
    of its owners, under that install hash when given;
    `hasSliceWalletAccountTargetAuthority` (the same arguments, also from
    `@slicekit/wallet/server`) whether it is an owner whose weight alone
    reaches the threshold, which the rule, a change's signer, the relay's plan
    and stops ask.
    `getSliceWalletAccountTargetSettings`
    (`{ state, recoveryMethods, creation? }`) reads the owners and the recovery
    methods a chain holds, which an account's first target starts from.
  - **The rule.** `resolveSliceWalletAccountTargetAction`
    (`{ row, state, acting, idOrigin, creation?, recoveryMethods? }`) says
    whether a passkey applies a target's row to a chain:
    `{ apply: true, marked }`, or why not (`proof_invalid`, `floor_raised`,
    `not_above_version` with `inLine`, `signer_without_authority`,
    `acting_without_authority`). It checks the row's proof and then asks the
    chain, which `resolveSliceWalletAccountTargetOnChain` does alone for a
    passkey that writes a new target: the floor is 0, the chain's version is
    not above the row's (nor at it with another target), and both the row's
    signer, under the install hash it signed under, and the acting passkey are
    owners there.
    - The markers bind a signature to a target and keep an older row out. They
      never say a chain is in line: `holdsSliceWalletAccountTarget`
      (`{ state, target, creation?, recoveryMethods? }`) does, from the chain's
      state: its root holds exactly the target's owners, and it holds the
      target's recovery method and no other one named.
    - `marked` says the chain already carries this target's markers while its
      state is not in line (anyone can send a chain another chain's batch): its
      missing steps then go with no markers.
  - **The calls.** `buildSliceWalletAccountTargetCalls`
    (`{ chainId, state, target, creation?, own?, stops?, recoveryMethods?, factoryVersion?, limit? }`)
    builds the calls that bring a chain to a target from that chain's state
    alone, as `{ calls, final, marked, markers, operations }`, only where the
    chain differs and in this order: each stopped request's cancel and burns,
    each target owner's `addOwner`, each other owner's `removeOwner`, the
    recovery method's change, then the passkey's own calls and the markers.
    - `stops` (`SliceWalletRecoveryStopRequest[]`) are requests to end there:
      each one's proposal is cancelled where pending and its key burned while
      it stands below 2.
    - When everything fits one batch, `operations` is that one batch and
      `final` is true. When it does not, `operations` holds the steps alone, as
      plain changes, and `final` is false: the markers are built from a read
      made after those landed.
    - It throws for a chain no owner change brings to the target: its root is
      not WeightedValidator, it holds an owner the read didn't name, or a target
      owner was removed there.
  - **A send.** `getSliceWalletSendTransferCall`
    (`{ callData, chainId, sender }`, also from `@slicekit/wallet/server`) reads
    the one transfer of a send's batch, or null: the transfer alone, or account
    administration with no value, the transfer, and a target's two markers.
    `createSliceWalletTransferIdentity` takes both shapes, so a send can bring a
    chain to the account's target in the operation that is reviewed and signed.
  - **Relays** (`@slicekit/wallet/execution`). The call policy admits the
    account's own `setNonce` on three kinds of key and no other: key 0 at any
    sequence above 0, only in an operation bound to its chain; the target's
    version key at any sequence above 0; and a target's own key at exactly 1.
  - **`@slicekit/wallet/server`** exports what a server needs to verify a row
    and to work out, from stored rows and one read of a chain, what brings that
    chain to the target. None of it takes a browser, a signer or a session:
    `parseSliceWalletAccountTarget`, `serializeSliceWalletAccountTarget`,
    `hashSliceWalletAccountTarget`, `parseSliceWalletAccountTargetProof`,
    `serializeSliceWalletAccountTargetProof`,
    `verifySliceWalletAccountTargetProof`, the four marker exports,
    `readSliceWalletAccountState`, `getSliceWalletAccountTargetScope`,
    `getSliceWalletAccountTargetMarkers`, `getSliceWalletAccountTargetRoot`,
    `getSliceWalletAccountTargetSettings`, `isSliceWalletAccountTargetOwner`,
    `hasSliceWalletAccountTargetAuthority`,
    `holdsSliceWalletAccountTarget`, `resolveSliceWalletAccountTargetAction`,
    `resolveSliceWalletAccountTargetOnChain`,
    `applySliceWalletAccountTargetChange`, `buildSliceWalletAccountTargetCalls`
    and `selectSliceWalletAccountTargetRemoved`, and their types.
  - **`@slicekit/wallet/protocol`** exports the target, marker and proof
    functions and their types.
- Add money is one ceremony: the account dialog's. The connect button's menu
  opens it there, with the account dialog's window, close control and Back to
  the account. `SliceIdAccountDialog` takes `view="funding"` and an optional
  `amount` ("12.40") to open on Add money from what a payment is short of, and
  `SliceIdFundingDialog` is removed. For an external wallet the app isn't
  signed in to, the account dialog marks the account "Not signed in" with its
  `onSignIn` (the provider's dialog signs in, then opens again where it was),
  and Add money and Receive ask to check the address. The `fund` route is no
  longer a dialog ceremony (`sliceWalletDialogCeremonyRoutes`), and the embedded
  checkout frame no longer has a funding variant.
- Generic app transaction grants sign no account messages (ERC-1271): every
  generic grant ends with Slice's `DenySignaturePolicy`, which passes every
  UserOperation and refuses every account message signature. It keeps no state
  and takes no configuration, so its address among a permission's policies,
  which Kernel reports, is the whole boundary. No ZeroDev policy offers it:
  `CallerPolicy` refuses an empty allowlist, and the older `SignaturePolicy`'s
  empty list is configuration the chain cannot show.

  - `toWalletPermissionPolicies` ends a `generic` grant's policies with
    `{ address: sliceWalletKernelAddresses.denySignaturePolicy, data: "0x", kind: "deny-signature" }`,
    and refuses to build a grant whose key could sign messages. A checkout
    or store-management key's signer, CosignedSessionSigner, answers no
    ERC-1271 request, so those keys carry no such policy.
  - `walletPermissionPoliciesRefuseSignatures(policies)` tells whether a
    permission's policies refuse account message signatures: one of them is
    `DenySignaturePolicy` with no configuration or `TimelockPolicy`. `assertWalletPermissionSignsNoMessages`
    (`{ grantKind, policies }`) throws for a `generic` grant whose policies
    do not. Both are exported from `@slicekit/wallet/policy`,
    `@slicekit/wallet/protocol` and `@slicekit/wallet/server`.
  - `SliceKernelPolicy.kind` and the policy `type` that
    `getWalletPermissionInstallConfiguration` returns include
    `"deny-signature"`.
  - `sliceWalletKernelAddresses.denySignaturePolicy` and each chain manifest's
    `contracts.denySignaturePolicy` name the policy, and the bundler and
    paymaster admission accepts it among a permission's installs. Slice deploys
    it under CREATE2 salt `slice.kernel.deny-signature-policy.v1`.

  Account messages are approved in the root ceremony. ERC-8128 session keys
  sign HTTP requests within their delegation.
- An app permission bounds what it moves and what it costs on chain.

  - `spendingLimits`: an allowance per token, a day or a week, which
    `SpendingLimitHook` counts across every call of an operation. Days start at
    00:00 UTC, weeks on Thursdays at 00:00 UTC. Every token the rules name takes
    one, `{ token, amount: "unlimited" }` included; with every token unlimited
    no hook is installed. A permission may name any token.
  - `feeLimit: { sponsor }` names the app's paymaster. Where no paymaster
    pays, the account does, up to a weekly allowance, the chain policy's
    `appPermissions.defaultFeeLimitWei`: 0.001 ETH on rollups, 0.005 ETH on
    Ethereum. `GasPolicy` counts each operation the account pays at its most
    toward the period its nonce key names (`getKernelPermissionNonceKey`'s
    `feeWindow`, from `getKernelPermissionFeeWindow`), which the grant's key
    signs, and holds the operation to that period, from its first second; the
    signer frame signs one only for the current period. It sits at its new
    address. A grant's policy carries the composed
    fees (`{ allowance, periodSec, sponsor? }`, or `{ sponsor }` alone, which
    requires that paymaster and which the signer frame refuses to sign
    without), built by `getSliceWalletGrantFeeLimit`. The provider drops an
    app's paymaster that fails for a grant whose account pays the rest
    (`accountPaysFees` of `createSliceWalletAccountBundler`).
  - Templates are `native-transfer`, `erc20-transfer` and `permit2-allowance`
    (`permit2AllowancePermission`), naming the token and the recipient or
    spender, with no per-call maximum. A spender takes a token only through
    Permit2 (`sliceWalletPermit2Address`): the key approves Permit2 on the token,
    for the largest amount only, and sets the spender's Permit2 allowance, whose expiry can't pass the
    grant's end (`createPermit2AllowanceCallRules`). `SpendingLimitHook` charges
    each Permit2 allowance in full and refuses one that outlasts the period it
    is set in or is Permit2's unlimited amount, and refuses an ERC-20 approval
    of anyone but Permit2; it sits at its new address. Revoking or uninstalling a grant also sets its Permit2
    allowances to zero (Permit2's `lockdown`), in the same operation, and
    `areSliceWalletPermissionRevocationCalls` expects it. An app's own
    revocation of a grant with a spending limit passes
    `assertSliceWalletAppAccountCalls`: it accepts the grant's scoped hook
    uninstall, first, as Kernel's `validationInfo` records the hook. `rateLimit` stays
    optional and counts operations.
  - The permission id covers the limits; checkout and store-management ids are
    unchanged. Grants, stored grants and the registry's app-permission records
    carry `feeLimit` and `spendingLimits`, and the registry's listings carry
    what each limit has counted (`spending`) as Slice's index holds it.
  - `getSliceWalletPermissionTokens(chainId)` lists the tokens Slice ID
    approves; `getSliceWalletAccountPaidMaxFee(userOperation)` is the most an
    operation's fee costs the account, 0 where a paymaster pays.

  Slice ID's consent names each token's limit and its recipient or spender,
  flags an unlimited one, says who pays the network fees ("example.com pays
  the network fees. When it can't, you pay, up to 0.001 ETH a week."), flags a
  fee allowance past the chain's, and says when limits start again; the dashboard adds what is left this period. It
  approves ETH, USDC and EURC for now. Faster checkout and connection payments
  count a network fee the account pays toward their spending limits. The shop's
  checkout asks for the passkey when Slice's co-signer refuses a payment's fees.
- Every field and parameter that means the authorization chain (Ethereum;
  Anvil locally) is named `authorizationChainId`, so it is never read as a
  wallet chain.

  - `@slicekit/id-primitives`: `SliceIdDelegationSummary`,
    `SliceIdSessionPreparationClaims` (on the wire too), the pending session
    payload, `SliceIdSessionAccount`, `SliceIdDelegatedPrincipal`, the session
    grant budget arguments, pending approvals, `createSliceIdAuthorizationId`,
    `prepareSliceIdSession` and `prepareSliceIdDelegateAuthorization` take and
    expose `authorizationChainId`. A direct principal has `chainId`: its key
    ID's chain. `getSliceIdAuthorizationChain(chainId)` gives the authorization
    chain's own configuration (its chain and revocation registry), which no
    wallet manifest stands in for.
  - `@slicekit/id`: the `revocation` session action takes
    `authorizationChainId`, in its HTTP body too. An external wallet signs its
    grant on the authorization chain: `openSliceIdConnect` switches the wallet
    there to sign (no prompt when it already is) and back to the app's chain
    afterwards, and fails with `SliceIdWalletAuthorizationChainError` when the
    wallet doesn't switch.
  - `@slicekit/core`: `createErc8128PrivateKeySigner` requires `chainId`, the
    chain its key ID names.
  - `@slicekit/wallet`: the revocation registry belongs to the authorization
    chain: wallet chain manifests don't carry it, and checkout and management
    admission don't require it on a wallet chain.
  - `@slice/runtime`: `getSliceAppChain` returns Base or Anvil and throws for
    any other chain.
  - The registry reads the authorization chain from its own configuration, binds
    epoch checks to it without a chain from the request,
    and names it `authorizationChainId` in its records. The API names a
    delegate's chain `authorizationChainId` and keeps `chainId` for direct and
    automation signers' key chains. Slice ID lists Slice permissions on the app
    chain, whichever network the dashboard shows, and the disconnect details
    name every network a removal touches.
- The root ceremony no longer takes a message by itself. `SliceWalletRootSignatureRequest` loses its `{ purpose: "message" }` form, `SliceWalletRootSignaturePurpose` loses `"message"`, and `parseSliceWalletCeremonyRootSignRequest` refuses that request. Its answer was the root passkey's signature over the message hash, which a Kernel account accepts from no validator, and the wallet stopped sending it when `personal_sign` moved to the account.

  A message is signed as a `typed_data` request: Kernel's `PersonalSign` of the message under the account's domain, with the message as its `source`, which Slice ID shows.
- The Slice ID dashboard removes an app's wallet keys with one transaction per
  network, finalizes them without another passkey prompt, and leaves expired
  keys alone.

  - Every Disconnect that removes an app's wallet keys revokes them on one
    network with one root operation: each installed key's uninstall, in order,
    then one install-nonce checkpoint when an approval is still unspent. Only
    the bundler's ten-call limit splits a large set, and the checkpoint then
    goes in the first operation. An app's keys take one prompt per network.
    Keys Slice co-signs (an OAuth connection's purchase and
    store keys, the dashboard's store key) need no transaction: they end when
    Slice stops co-signing them.
  - An app's removal is finalized in one call with the dashboard session: the
    registry's new
    `POST /v1/registry/permissions/finalize-revocations`
    (`{ chainId, payload: { permissionRowIds, expectedDisableCallHash,
    userOperationHash } }`, at most 16 keys, `wallet:permissions:read`). Each
    checks the operation's calls against the keys as the account stood before
    it, and that every key is revoked now; then revokes them all or none.
  - `areSliceWalletPermissionRevocationCalls` accepts that shape: in the
    listed order, each key's uninstall, the shared checkpoint before it, or
    both, and the checkpoint once more after them all; a key never installed
    may rely on a checkpoint anywhere in the operation, so keys' own removals,
    concatenated, still verify.
    `buildSliceWalletPermissionRevocationCalls` returns `installed` and
    `needsCheckpoint`. The registry reads a removal's revocations at the block
    before it, as the API does, so a checkpoint finalizes there too.
  - A key whose policy expired at least five minutes before the network's
    latest block needs no transaction: the confirmation counts expired keys per
    network, and expired service, app and connection keys aren't listed. When
    the network's time can't be read, no key is skipped. The registry and the
    API retire an expired key by their own clock, so nothing is sent for it.
  - The confirmation shows one row per network with the number of keys it
    removes and its fee ("No network fee" when sponsored), a row for each
    network's expired keys, and the number of passkey prompts.
  - A removal is saved in this browser before it is sent, per account,
    network and store, and finishes after a reload: one that landed finalizes
    every key it lists without a prompt, one still pending is waited for, and
    one that reverted or never landed is replaced.
- Add the Chromium Slice Wallet extension, reusable checkout components and
  the `@slicekit/ui/shopping` product-selection subpath, SDK
  extension handoff, and trusted-origin checkout confirmation.
- Change account ends signed in to the chosen account, exactly as a connection
  does: the account chooser's ceremony also grants the app's session, in one
  passkey prompt. An app that only connects ends the previous account's session
  instead of keeping it. The provider's `switchAccount(extension?)` carries the
  app's session request and resolves `{ account, extension? }`, as
  `connectWithExtension` does; `wallet_switchAccount` still returns the account.
- The checkout ceremony asks its host for Slice ID's paymaster data when the
  host offers a sponsorship fetch (`signSliceWalletCheckout`'s
  `fetchSponsorshipRequest`, which `@slicekit/id` passes from the app's session
  route). The host's answer stands only where it names the paymaster Slice ID's
  own stub named; otherwise, and without a host fetch, the account pays as
  before.
- Checkout requests can carry one Faster checkout permission install with daily
  and monthly limits; offers must use the standard checkout policy, a non-zero
  co-signer and a limits commitment. Add `encodeSliceWalletPermissionInstallCall`,
  `isSliceWalletPermissionInstallCall` and the owner requests that finalize
  root-installed keys and batched revocations, plus `getSliceBundlerRetryReason`
  and `isSliceBundlerAdmissionRejection` on `/execution`. Deferred ceremonies no
  longer time out while their popup is in use, popups are released by the request
  that owns them, and the signer frame handles bridge messages in order.
- The Slice API lists only the execution keys an account still holds. A device
  without a store key asks for a passkey to approve store changes. A key's state is read
  only on three events, never to verify a request, hydrate a key's holder or
  list wallet permissions: from Slice's index while it is current, and from
  the chain for what the index doesn't hold.

  - When an operation finds its Faster checkout or store management key
    removed, Slice ID retires it and, in the background, reports it with the
    key's own P-256 session proof (`action: "revoke"` without an operation): the
    API reads that key once and revokes the wallet permission when the account
    no longer holds it. The signer forgets the key once the report settles.
  - Store-management hydration that finds an active wallet permission but no key on
    this device routes store changes to the passkey. The person can approve a new
    device key in the passkey review, adding another session. In the background,
    the app asks the API to reconcile that wallet permission once, through the required
    `adapters.storeManagement.reconcileWalletPermission(walletPermissionId)`
    (`SliceWalletManagementPermissionReconciliation`). `"session-invalid"` is
    left for a corrupt local record, and its repair enables a new key.
  - `getSliceWalletExecutionKeyStates` (and `getKernelPermissionKeyStates`)
    read several keys of one account in one code read and one multicall.
- Faster checkout has one budget model: daily and monthly `limits`, offered
  with a payment through `getCheckoutClient({ fasterCheckout: { limits } })`.
  `useSliceWallet()` no longer has `enableExecutionSession`, and the single
  `budgetPeriodSec` window is gone from checkout grants, sessions, delegation
  snapshots, registrations, owner spending usage (with its
  `unsupported_period` reason) and the execution grant message. A stored
  checkout key is always the one a payment installed, and only store
  management journals a pending permission change.
- A Faster checkout key can be limited onchain to named tokens again.
  `getCheckoutClient({ fasterCheckout: { limits, tokenAddresses } })` (the
  offer's type is the new `SliceWalletFasterCheckoutOffer`) installs a key whose
  Kernel call policy approves only those ERC-20 tokens to Slice Products, at
  most 16, while native payments stay allowed; omitted, the key may approve any
  token, as before. The key's client refuses a payment in another token before
  signing, with `fallbackReason: "outside-policy"`.

  - `getSliceCheckoutPermissionInstall`, and so the checkout ceremony,
    recognizes a payment that installs a token-limited key, and the install
    (`SliceCheckoutPermissionInstall`) carries its `tokenAddresses`. The payment
    details name those tokens.
  - New in `@slicekit/wallet`: `maximumSliceCheckoutTokenAddresses`,
    `getSliceCheckoutPolicyTokenAddresses(policy)` and
    `kernelCallPolicyPermissionsAbiParameter`. A checkout policy listing more
    tokens, or the zero address (the wildcard target), is no longer canonical:
    `createSliceCheckoutPolicyDescriptor` throws and
    `assertSliceCheckoutPolicyDescriptor` refuses it.
- A grant may last as long as the app asks, up to the end of year 9999
  (`sliceWalletGrantLatestEndSec`), the last date a consent, an ISO string or
  the API's records can show. That replaces the 30-day limit on generic grants
  and on store-management and checkout keys: the SDK's permission requests and
  stored grants, the signer frame, the ID registry and the API registration
  take any end up to it, and refuse one past it. `maximumBrowserGenericGrantTtlSec`
  and `walletExecutionPermissionMaxDurationMs` are removed.

  Slice ID's grant review says how long a grant lasts when that is more than
  30 days ("This lasts 6 months. You can remove it anytime in Slice ID."), and
  its ceremony refuses an end past the latest one before any prompt. Faster
  checkout keys Slice ID makes itself still last 30 days and renew with a
  payment, and an OAuth connection's wallet keys last as long as the connection.
- Target Kernel v4 at `zerodevapp/kernel` commit
  `c960b42d2ed4adb0d5328f6e762962debdf8e57a`, which Slice now builds itself
  (`packages/contracts/scripts/build-kernel-release.sh`). The implementation,
  immutable ECDSA implementation and factory move to
  `0x6250926dd0309d9DeAaEb4a2c413dA5F3C4de37a`,
  `0x03E2b3C7aab4080935f1E396337a19E0e5f3389a` and
  `0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d`, and the ERC-6492 bootstrap
  factory to `0x2A0937A0b159B78E0c28944d98a96685882E9c40`, so every
  counterfactual account address changes. The deployment profile keeps its
  `slice-kernel-v4-ep09-r1` id.

  A permission's signer install data is `permissionId ‖ execute` (eight bytes),
  which grants the `execute` selector alone; the sponsorship policy and the
  simulation's enable-mode check accept only that layout. ERC-1271 signatures
  lead with the one-byte validation type: `0x00 ‖ signature` for the root and
  `0x02 ‖ permissionId ‖ signatures` for a permission.
  `kernelValidationInfoAbi`, `getKernelPermissionValidationId` and
  `getKernelSelectorAllowanceSlot` read a permission's Kernel state.
  `getWalletPermissionInstallConfiguration` returns each policy's `address`
  instead of the Kernel v3 `permissionFlag` and policy identities, and the
  unused `isSliceWalletPermissionInstalled` is removed.

  Checkout and scoped session signers refuse to sign at the policy's
  `validAfter`: EntryPoint v0.9 and Kernel open a window strictly after it.

  The registry reconciles app permissions from Kernel's `validationInfo` and
  the stored `execute` grant instead of the Kernel v3 `permissionConfig` and
  `isAllowedSelector` views, which Kernel v4 never had; a permission whose
  execute grant was withdrawn is revoked, and one with a scoped execution hook
  no longer matches its grant.
- Add native Slice ID login, account management and embedded funding components,
  optional Wagmi wallet selection, prewarmed ceremonies, account labels, and safer
  recovery/onboarding lifecycles. Share the commerce price-feed quote window.

  Migration: `SliceIdProvider` is Wagmi-independent. Wagmi apps can use
  `SliceIdWagmiProvider` or pass `useSliceIdWagmi()` as `connection`. Import Wagmi
  permission hooks and `SliceIdAccountDialog` from `@slicekit/id/react/wagmi`.
  Install the optional Coinbase Wallet and WalletConnect peers when using their
  connectors.

  Remove `logo_uri` from ERC-8128 resource metadata. App artwork uses connector
  `appIcon` or origin HTML metadata instead. Account prediction
  (`predictSliceWalletKernelAccountAddress`) now requires the account's
  `recoveryGuardians`, or `null` for an account created with its passkey alone.
- The account decides how much of its ETH app grants and Slice's 1-tap keys
  may spend on network fees no paymaster pays.

  - Slice ID's account settings set it, under the display currency: Slice's
    limit (0.001 ETH a week, 0.005 ETH on Ethereum), an amount a day or a
    week, or none. A raise past Slice's limit opens Slice ID's own window
    (`/ceremony/settings`), which the person confirms, with their passkey
    where Slice ID holds no session of the account.
  - The registry keeps it with the account's settings (`networkFees` on
    `/v1/registry/profile`, null while unset; a write that leaves it out keeps
    it) and answers it with the credential lookup, which the API's key may
    also read. An app's session may set Slice's limit, less or none, and keep
    or lower what the account set; a raise past Slice's limit takes the
    account's own signature or Slice ID's own session
    (`403 network_fee_raise_refused`). `exceedsSliceWalletNetworkFeeLimit` and
    `getSliceWalletWeeklyNetworkFeeAllowance` say so, a week's worth
    compared.
  - `SliceIdProfile` carries `networkFees` (`SliceWalletNetworkFeeSetting`),
    and `updateSliceIdProfile` sends it.
  - The wallet reads it with the account's credential lookup
    (`SliceWalletRegistryCredentialLookup`) when the account connects and when
    a page restores it, and composes each grant's fees from it and the app's
    paymaster (`getSliceWalletGrantFeeLimit({ chainId, networkFees, sponsor })`,
    `parseSliceWalletGrantPermissions`'s `networkFees`; `granted` reads a
    stored grant back as it was granted). With none, a grant naming a
    paymaster has it pay every operation, and one without is refused.
  - Slice's co-signers count a store-management or Faster checkout key's
    account-paid fees toward that allowance each period, and refuse an
    operation past it (`fee_allowance_exceeded`) or while the setting can't be
    read (`fee_setting_unavailable`): the passkey approves it.
- Device keys for store changes and Faster checkout ask Slice ID's paymaster
  first. If sponsorship is unavailable, the account can pay without another
  passkey prompt.

  - A Slice account client's result carries `accountPaidFee`, the fee in wei
    the account paid where no paymaster did, read from the operation's receipt.
    `@slicekit/react`'s wallet calls return it for calls a key sent without a
    prompt, never for a prompted approval.
  - The Dashboard's existing signing response carries ETH's price in the
    account's Slice ID display currency, USD where it has none: the stored
    quote, or the ordinary currency read where none is stored. The client
    returns the receipt fee's fiat value as `accountPaidFeeFiat`.
  - An operation the account can't fund once no paymaster pays fails before it
    is sent with `fallbackReason: "unfunded"`, and one Slice's co-signer
    refuses past the account's network fee allowance or gas envelope with
    `"outside-policy"`: both go to the passkey, whose ceremony asks to add
    funds where needed.
  - `getSliceWalletMaxAccountGasFee(operation)` gives the most an operation can
    charge its account, in wei, and 0 where a paymaster pays. A checkout
    permission account takes `maxAccountFeeWei` and refuses an operation past it.
  - A store-management co-signature carries `feeQuote`, ETH's price in the
    account's display currency, where the account pays; the management account
    keeps it with the operation it signed (`takeFeeQuote`).
  - `getSliceBundlerGasPriceMethod(chainId)` names the bundler method for a
    chain's suggested fees. Ceremony root signers and sign requests take
    `afterBlock`, the block of the caller's confirmed change to the account.
  - `formatFiatNetworkFee(value, currency)` formats a fee in a fiat currency,
    with fees below one minor unit as "< $0.01".

  `TransactionActivityIndicator` shows the fee an app reports with
  `reportAccountPaidFee` (`@slicekit/ui/client`) once no action is pending. It
  adds successive fees for the same account and display currency before
  formatting the total, and hides the fee six seconds after it shows unless it is
  hovered or focused. Hover, focus or tap to see why the account paid. The
  Dashboard reports each priced fee its device key paid. Stacked notifications
  keep their padding. The Shop's Faster checkout goes to the pay sheet when the
  account can't pay the fee.
- Every passkey of an account is an owner of its root, `WeightedValidator`,
  at weight 1 and threshold 1, so any of them signs for the account alone.

  - **Owners.** A root installs its owners in ascending owner id
    (`encodeSliceWalletRootInstallData({ owners, salt })`,
    `readSliceWalletRootInstallData`): an account's creation under the zero
    salt, a recovery the recovered passkey alone under a fresh one. Reads ask
    whether a key is an owner (`isSliceWalletRootOwner({ owners, publicKey })`,
    `readSliceWalletRoot`), and `SliceWalletIndexedRootReader` answers
    `{ deployed, owners, signers }`, `signers` being the owners whose weight
    alone reaches the threshold.
  - **Approvals bind the install hash**, the keccak of the root's last install
    data, which adding or removing an owner and lowering a weight keep, so the
    other owners' signatures survive them; setting the threshold or raising a
    weight sets a new one, voiding every earlier approval
    (`getSliceWalletRootInstallHash`). The configuration hash is the root's
    state. One approval covers several operations, each with its proof, and
    under several approvals the last chooses the fees, as for one operation
    (`getSliceWalletRootOperationsTree`, `getSliceWalletRootProposalHash`,
    `encodeSliceWalletRootOperationsSignature`).
  - **Account changes.** A passkey is added with `addOwner` and removed with
    `removeOwner`; the last one is never removed. One added after the
    account's creation registers as `added`
    (`SliceWalletCredentialRegistrationKind`).
  - **Signatures.** `parseSliceWalletAccountSignature` answers a root
    signature, out of any wrapper that only creates the account, or null.
- An account's recovery is held by guardians. A guardian is an address that
  signs with its own key; each guardian has a weight, and a recovery needs
  guardians whose weights reach the threshold. A recovery key created in the
  browser is one guardian of weight 1 with threshold 1. The recovery
  permission's signer is Slice's WeightedSigner, which holds the guardians, in
  place of the single-key ECDSASigner.

  Every recovery permission id changes with this, and with it the address of an
  account created with recovery.

  - **`recoveryGuardians` replaces `recoverySignerAddress`.** The value is
    `SliceWalletRecoveryGuardians`,
    `{ guardians: { address, weight }[]; threshold }`.
    - `createRecoveryPermission` takes
      `{ chainId?, factoryVersion?, generation?, recoveryGuardians, recoveryTimelock? }`.
      Its `delaySec`, `expirationSec` and `guardian` parameters move into
      `recoveryTimelock`, and `recoveryPrivateKey` and `recoverySignerAddress`
      are removed. It returns the permission's id, policies and signer install
      data (`SliceKernelPermissionData`), without an account that signs.
    - `buildRecoveryPermissionInitConfig`,
      `buildRecoveryPermissionInstallCalls`,
      `buildRecoveryPermissionUninstallCalls`, `buildRecoveryEnableTypedData`
      and `deriveSliceWalletRecoveryBootstrap`
      (`PredictSliceWalletKernelAccountAddressParameters`) take a required
      `recoveryGuardians`.
    - `predictSliceWalletKernelAccountAddress` takes a required
      `recoveryGuardians`, or `null` for an account created without recovery.
    - `assertRecoveryPermissionInitConfig` returns
      `{ permissionId, recoveryGuardians }`; it no longer returns
      `recoverySignerAddress`.
    - `createRecoveryPermissionAccount` and
      `createDeployedRecoveryPermissionAccount`
      (`CreateRecoveryPermissionAccountParameters`,
      `CreateDeployedRecoveryPermissionAccountParameters`) take a required
      `recoveryGuardians`, a required `guardian` (the `LocalAccount` that signs,
      whose weight alone must reach the threshold), in place of
      `recoveryPrivateKey` and `recoverySignerAddress`. The guardian signs each
      operation as typed data (`getSliceWalletRecoveryFinalizationTypedData`),
      sent as WeightedSigner's packed approval.
    - `SliceWalletRegistryCredential` and `RegisterSliceWalletCredentialInput`
      carry `recoveryGuardians`. `getSliceWalletRegistryProofChallenge` takes
      `recoveryGuardians` and commits to the hash of their encoding, so a
      registration proof made over a signer address no longer verifies.
    - `registerRecoveredSliceWalletCredential`
      (`RegisterRecoveredSliceWalletCredentialParameters`) takes a required
      `recoveryGuardians`, and the handoff's
      `SliceWalletRecoveryHandoffAuthorizationResponse` carries it.
  - **Guardian sets.** From `@slicekit/wallet/protocol` and
    `@slicekit/wallet/server`:
    - `normalizeSliceWalletRecoveryGuardians` returns the one form every
      encoding uses: checksummed addresses in ascending order, integer weights
      and a threshold the guardians can reach. It refuses an empty set, more than
      `sliceWalletRecoveryGuardianLimit` (16) guardians, the zero address and a
      guardian listed twice.
    - `parseSliceWalletRecoveryGuardians` reads a set from JSON,
      `createSliceWalletRecoveryKeyGuardians(address)` is a recovery key's set,
      `encodeSliceWalletRecoveryGuardians` (`recoveryGuardians, generation?`)
      and `decodeSliceWalletRecoveryGuardians` (returning
      `{ generation, recoveryGuardians }`) are the signer's install data
      (`address[]`, `uint24[]` weights, `uint24` threshold, and the generation
      as its `bytes32` salt),
      `isSameSliceWalletRecoveryGuardians` compares two sets and
      `getSliceWalletRecoveryGuardianWeight` adds up a set's weights.
    - `readSliceWalletRecoveryGuardians` reads the guardians a deployed account
      holds for a permission, or null.
      `getSliceWalletRecoveryConfigurationHash` (`{ generation, recoveryGuardians }`)
      is the configuration hash every guardian approval binds, the keccak of the
      install data, and `readSliceWalletRecoveryConfigurationHash` reads the one
      the signer holds for a permission (zero where it holds none).
    - These reads use the signer's ABI, `weightedSignerAbi` from
      `@slicekit/abi/wallet`.
  - **Guardian signatures.**
    - `getSliceWalletRecoveryApprovalTypedData` is the EIP-712 `Proposal` an
      approving guardian signs in WeightedSigner's domain (the operation's
      account, permission id, calls, nonce and the configuration hash, without
      its gas).
    - `getSliceWalletRecoveryFinalizationTypedData` is the
      `WeightedUserOperation` the last guardian signs over the operation's hash.
    - Both leave the chain id out of the domain for an operation whose nonce is
      in Kernel's replayable mode (`isSliceWalletReplayableRecoveryNonce`), so
      the signature holds on every chain.
    - `encodeSliceWalletRecoveryGuardianSignature` encodes the signer's part of
      an operation's signature: the approvals in ascending guardian order, then
      the finalization, each in WeightedSigner's packed form. It checks each
      approval first as the signer will, because one bad approval makes the
      whole operation revert.
    - `verifySliceWalletRecoveryApproval`,
      `recoverSliceWalletRecoveryApprovalSigner` and
      `getSliceWalletRecoveryApprovalWeight` are its parts.
    - `getSliceWalletRecoveryGuardianProofTypedData` and
      `verifySliceWalletRecoveryGuardianProof` are the proof a wallet signs when
      it is set up as a guardian: typed data with no chain in its domain, checked
      by `ecrecover` alone, so a smart-contract wallet's signature does not
      count.
    - The types are `SliceWalletRecoveryGuardian`,
      `SliceWalletRecoveryGuardianSignature` and
      `SliceWalletRecoveryApprovalOperation`.
  - **Generations.** The recovery permission's id is the first 4 bytes of a
    hash of its policies and its signer with the guardians' install data, whose
    salt is a generation number, 0 to 7 (`sliceWalletRecoveryGenerationLimit`
    is 8). ScopedCallPolicy never
    installs a removed permission id again, so guardians that are removed and
    set again with the same weights, threshold and timelock install under the
    next generation. An account is created with generation 0.
    - `createRecoveryPermission`, `buildRecoveryPermissionInitConfig`,
      `buildRecoveryPermissionInstallCalls`,
      `buildRecoveryPermissionUninstallCalls`,
      `createRecoveryPermissionAccount` and
      `createDeployedRecoveryPermissionAccount` take an optional `generation`,
      0 by default.
    - `getSliceWalletRecoveryPermissionGenerations` returns the permission at
      every generation, and `getSliceWalletRecoveryPermissionGeneration` tells
      which generation a permission id is, or null.
    - `readSliceWalletRecoveryGenerations` (from `@slicekit/wallet/protocol`)
      reads, in one call, whether each generation is `installed`, `fresh` or
      `retired` for an account on a chain (`SliceWalletRecoveryGeneration`), and
      `selectSliceWalletRecoveryGeneration` picks the lowest generation that
      every chain holds or has never used, or null when none is left.
  - **Deployment facts.** `sliceWalletKernelAddresses.ecdsaSigner` and each
    chain manifest's `contracts.ecdsaSigner` are removed.
    `sliceWalletKernelAddresses.weightedSigner` is added: the WeightedSigner
    every recovery permission installs.
- A recovery key is backed up as its recovery code alone, and a code can carry
  how its account was created.

  - **Recovery codes.** A recovery code is `SLW-` followed by groups of six
    characters. It holds the chain, the account, the recovery key, the account's
    index and the passkey the account was created with.
    - `SliceWalletRecoveryCodePayload` takes an optional `initConfig`: the
      installs the account was created with. A recovery key that replaced an
      earlier recovery needs it, because the account's creation can no longer be
      worked out from the key alone.
    - `encodeSliceWalletRecoveryCode` writes `initConfig` after the code's
      156-byte body, and sets the byte at offset 154, which was reserved, to 1.
      What follows is a mode byte (0 as it is, 1 with runs of zero bytes
      packed), the length of the ABI-encoded installs (2 bytes), the length of
      what follows (2 bytes), the installs, and zero bytes that bring the whole
      code to a multiple of 5 bytes. At most 16 installs and 4,096 bytes are
      taken.
    - A code without `initConfig` is encoded as before, in 256 characters.
      `parseSliceWalletRecoveryCode` reads both forms and refuses a code that is
      not in its one canonical encoding.
    - `resolveSliceWalletRecoveryAccount`, from `@slicekit/wallet/protocol` and
      `@slicekit/wallet/server`, returns the account a code recovers and the
      installs it was created with: the code's `initConfig` when it has one,
      otherwise the guardians' recovery if that derives the account's address,
      otherwise the root passkey alone. It throws when none derives the
      account.
  - **The encrypted recovery bundle is removed.**
    `encryptSliceWalletRecoveryBundle`, `decryptSliceWalletRecoveryBundle`,
    `parseSliceWalletRecoveryBundle`, `generateSliceWalletRecoveryPassphrase`
    and `sliceWalletRecoveryKdfParameters` are removed, with the types
    `SliceWalletRecoveryBundleEnvelope`, `SliceWalletRecoveryBundlePayload` and
    `SliceWalletArgon2id`, the `@slicekit/wallet/argon2id` entry
    (`recoveryArgon2id`) and the `hash-wasm` dependency.
- A recovery is a request: two operations of the recovery permission that the
  account's guardians, the addresses that hold its recovery, sign once for
  every chain. The first records a proposal with TimelockPolicy; the second, the
  execution, rotates the account's root to a new passkey once the proposal's
  delay has passed. Both are signed in Kernel's replayable mode, where Kernel
  checks a hash without the chain id, so the same signed bytes are valid on
  every chain where the account stands at their nonce.

  Unless an entry is named, everything here is exported from the package root.
  `buildRecoveryProposalCall`, `attachSliceWalletRecoverySignature`,
  `sliceWalletRecoveryOperationGas`, `getSliceWalletRecoveryNonceKey`,
  `parseSliceWalletRecoveryNonce`, `prepareSliceWalletRecoveryExecution` and
  `buildRecoveryRequestBurnCalls` are also exported from
  `@slicekit/wallet/recovery`.

  - **The proposal travels in the calldata.** `buildRecoveryProposalCall`
    (`{ callData, nonce, permissionId }`) is the account's own call to
    TimelockPolicy's `createProposal`, and the delay starts when that operation
    runs.
    - The recovery permission's ScopedCallPolicy (`createRecoveryCallPolicy`)
      admits that call and the root validator's uninstall and install.
    - Nothing travels in the signature's policy slots:
      `attachSliceWalletRecoverySignature` (`{ signerSignature, userOperation }`)
      completes an operation with both slots empty.
  - **Recovery operations charge the account nothing.**
    `sliceWalletRecoveryOperationGas` holds their gas: fixed limits and a zero
    fee, so whoever sends an operation to EntryPoint pays for the transaction.
    - `buildRecoveryProposalUserOperation` takes a required `permissionId` and
      no `gas`. It and `buildRecoveryUserOperation` take the account as a
      `SliceKernelAccount`.
    - `proposeRecovery` takes a required `permissionId` and a required
      `paymaster`: a bundler charges a fee, which TimelockPolicy refuses to take
      from the account.
  - **Each request has a nonce key of its own.** A permission's replayable
    EntryPoint key takes Kernel's 2-byte nonce key. Nonce key 0 is the one the
    permission's own account changes run on; a request uses one of the others,
    1 to 65,535, unused on every chain it covers. Its proposal is at sequence 0
    and its execution at sequence 1 on every chain, whatever each chain ran
    before, and no other request shares its nonces. One guardian signature
    covers every chain that holds the same permission id: each holds the same
    install data, and so the same configuration hash, which every guardian
    approval binds.
    - `getSliceWalletRecoveryNonceKey` (`{ permissionId, requestKey }`) returns
      a request's EntryPoint key, and `parseSliceWalletRecoveryNonce` reads a
      nonce back as `{ permissionId, requestKey, sequence }`, or null for a
      nonce that is not a request's.
    - `prepareSliceWalletRecoveryExecution` (`{ account, chainIds, proposal }`)
      builds the one zero-fee operation for every chain that runs `proposal`,
      `{ callData, nonce }` (`SliceWalletRecoveryProposal`).
    - `buildRecoveryRequestBurnCalls` (`{ permissionId, requestKey }`) returns
      the two `incrementNonce` calls with which the account retires a request on
      every chain: past sequence 1 neither of its operations can run again.
    - `parseKernelReplayablePermissionNonce` is added to
      `@slicekit/wallet/kernel`.
  - **Requests.** `SliceWalletRecoveryRequest` names the account, its index and
    its deployment profile (`factoryVersion`), the permission id, the
    guardians' configuration hash (`configuration`), the request's nonce, the
    passkey to install (`replacement`), the chains its signatures are for
    (`chainIds`, at most 16), the guardian who asked and signs last
    (`finalizer`) and, when chains under another permission id take a request
    of their own, every chain of the recovery (`scopeChainIds`).
    - `getSliceWalletRecoveryRequestOperations` rebuilds both operations from a
      request (`SliceWalletRecoveryRequestOperations`: `creation`, `execution`,
      `proposal` and `signerModule`). Nothing but the root's rotation to the
      request's passkey can be approved through a request.
    - `getSliceWalletRecoveryApprovalTypedDatas` and
      `getSliceWalletRecoveryFinalizationTypedDatas` return what an approving
      guardian and the finalizer sign for each operation.
    - `readSliceWalletRecoveryRequestState` reads where a request stands on one
      chain (`SliceWalletRecoveryRequestChainState`: its `status`, a
      `SliceWalletRecoveryRequestStatus` of `requested`, `proposed`, `executed`
      or `cancelled`, with the chain's guardians, delay and whether its
      configuration hash and the request's key match: `configurationMatches`,
      `nonceMatches`).
    - `checkSliceWalletRecoveryRequest` (`{ chains, read?, request }`) reads the
      request on each of its chains and returns a
      `SliceWalletRecoveryRequestCheck`: `open` with the guardians and the
      delay, or `scope` (the page does not serve every chain the request names),
      `proposed`, `executed`, `cancelled`, `unverifiable` (a chain holds no
      guardians or timelock for the permission, or the request's key already
      moved), `stale` (a chain holds another configuration, or the chains
      disagree on guardians or delay) or `foreign` (the finalizer is not one of the
      account's guardians).
    - `isSliceWalletRecoveryRequestScope`, `getSliceWalletRecoveryRequestSplit`
      and `assertSliceWalletRecoveryApprover` are its parts.
  - **Request links.** `getSliceWalletRecoveryRequestLink` (`{ page, request }`)
    returns `page` with the request as its URL fragment, and
    `encodeSliceWalletRecoveryRequest` and `decodeSliceWalletRecoveryRequest`
    write and read the fragment. It is base64url, without padding, of these
    bytes: a version byte (1); the account (20 bytes); the account index (1);
    the permission id (4); the configuration hash (32); the nonce (32); the
    passkey's credential id hash (32), uncompressed public key (65) and root
    salt (32); the finalizer (20); the number of chains (1) and each chain id (8 bytes each);
    the length of `factoryVersion` (1) and its bytes; the number of
    `scopeChainIds` (1) and each (8 bytes each); and a 4-byte check, the first
    4 bytes of keccak256 of everything before it.
    `getSliceWalletRecoveryRequestCode` returns a short code, `XXXX-XXXX`, that
    the two people compare out loud.
  - **Approval codes.** `signSliceWalletRecoveryApproval`
    (`{ guardian, request, signTypedData }`) signs both approvals and returns
    the guardian's code; `encodeSliceWalletRecoveryApprovalCode` builds one from
    two packed approvals. A code is `SLA1-` followed by base64url of the
    approval of the proposal's operation and the approval of the execution, each
    in WeightedSigner's packed form (an Ethereum key's is 66 bytes: key type 0,
    then its signature), then a 4-byte check over the request and both
    approvals. It holds no request data.
    - `parseSliceWalletRecoveryApprovalCode`
      (`{ code, recoveryGuardians, request }`) checks a code against the request
      and returns a `SliceWalletRecoveryApproval`; it refuses a code made for
      another request, one that mixes two wallets, one from a wallet that is not
      a guardian and the finalizer's own.
    - `tallySliceWalletRecoveryApprovals` returns a
      `SliceWalletRecoveryApprovalTally` (`approvers`, `weight`, `threshold`,
      `missing`, `complete`), and `assembleSliceWalletRecoverySignerSignatures`
      (`{ approvals, finalizations, recoveryGuardians, request }`) encodes each
      operation's signer signature once the threshold is reached
      (`SliceWalletRecoveryFinalizations` holds the finalizer's signatures).
    - `openSliceWalletRecoveryCollection`
      (`{ recoveryGuardians, request, storage }`) keeps a request's codes in the
      given storage under `slice-wallet-recovery-approvals:<hash of the request>`,
      as a JSON array of codes, and checks each again when read
      (`SliceWalletRecoveryCollection`, over a
      `SliceWalletRecoveryCollectionStorage`). `createSliceWalletRecoveryApprove`
      (`{ collect, link, storage }`) builds the recovery runtime's `approve`
      option on it; `collect` receives a `SliceWalletRecoveryCollecting`.
  - **Finish links.** A finish is a recovery's signed execution, which anyone
    may send once the delay has passed. `SliceWalletRecoveryFinish` holds only
    what rebuilds the operation (`account`, `chainIds`, `factoryVersion`,
    `nonce`, `permissionId`, `replacement`) and its `signature`, never calls, a
    target or gas.
    - `createSliceWalletRecoveryFinish` and
      `getSliceWalletPendingRecoveryFinish` make one from a signed execution and
      refuse an operation that is not exactly the proposal's rotation.
      `getSliceWalletRecoveryFinishOperation` rebuilds the operation.
    - `encodeSliceWalletRecoveryFinishes` and
      `decodeSliceWalletRecoveryFinishes` write and read the link's fragment,
      and `decodeSliceWalletRecoveryFinish` reads a single finish.
    - One finish is `SLF3-` followed by base64url of: a version byte (3); the
      account (20 bytes); the number of chains (1, at most 16) and each chain id
      as a variable-length integer, 7 bits a byte, lowest first; the length of
      `factoryVersion` (1) and its bytes; the permission id (4); the
      request's nonce key (2); the passkey's credential id hash (32) and public
      key without its `0x04` prefix (64); a signature mode byte (0 as it is, 1
      with runs of zero bytes packed), the signature's length (2) and the length
      of what follows (2); the signature; and a 4-byte check. A signature is at
      most 4,096 bytes, and only the one canonical encoding is read.
    - A recovery holds more than one signed execution when its chains hold the
      guardians under different permission ids (another generation of their
      permission: a request of its own, with its own nonce key and signature).
      It has one finish for each. Several finishes are written as
      `SLFB-` followed by their `SLF3-` strings joined with `.`: at most 16,
      all for one account, account version and passkey, with no chain named
      twice and one nonce for each permission id. Each finish is rebuilt,
      simulated and sent on its own chains as a single one is. A single finish
      is written as its `SLF3-` string alone.
    - `submitSliceWalletRecoveryFinish`
      (`{ chainId, client, finish, walletClient }`) simulates the rebuilt
      operation and sends it in a `handleOps` from `walletClient`'s account,
      with at most `sliceWalletRecoveryFinishGas` gas.
- An account's guardians are held by WeightedSigner, Slice's weighted signer
  module, and approve in its format.

  - **The recovery permission** is ScopedCallPolicy (the root's rotation
    alone), TimelockPolicy and WeightedSigner. WeightedSigner's install data is
    the guardians (each key's signer id: an Ethereum key's address), their
    weights, the threshold and, as its salt, the setup's generation. The same
    setup is the same bytes on every chain; setting the same guardians up again
    takes the next generation, and so a new permission id and a new
    configuration hash. `getSliceWalletRecoveryConfigurationHash`
    (`{ generation, recoveryGuardians }`) returns that hash, the keccak of the
    install data, which every guardian approval binds.
  - **What a guardian signs.** Every guardian but the last signs
    WeightedSigner's EIP-712 `Proposal` (domain `WeightedSigner`, version
    `0.0.1`, without the chain for a replayable operation): the account, the
    permission id, the operation's calls and nonce and the configuration hash,
    never its gas. The guardian who asked signs last, a `WeightedUserOperation`
    of the operation's hash and the configuration hash.
  - **Packed approvals.** Each approval travels in WeightedSigner's packed
    form, its key type first: `encodeSliceWalletSecp256k1Approval` packs an
    Ethereum key's signature, in any form a wallet answers, as key type 0 and
    `r ‖ s ‖ v` with `v` 27 or 28 (`normalizeSliceWalletSecp256k1Signature`).
    `SliceWalletRecoveryGuardianSignature` is `{ approval, guardian }`,
    `SliceWalletRecoveryApproval`'s `creation` and `execution` are packed
    approvals, and `recoverSliceWalletRecoveryApprovalSigner` returns the key
    an approval comes from. `splitSliceWalletWeightedApprovals` splits a
    sequence of packed approvals as the weighted modules read it.
  - **Requests.** `SliceWalletRecoveryRequest` carries the guardians'
    `configuration` hash, and `SliceWalletRecoveryApprovalRequest` with it.
    A chain state's `configurationMatches` says whether the chain holds it.
    Every chain that holds the guardians under one permission id takes one
    request and one set of approvals; the recovery runtime's journal keeps one
    request per permission id.
  - **Reads.** The recovery runtime tells which generation a chain holds from
    WeightedSigner's configuration hash for each generation's id, in the one
    bounded read it already makes: only the exact guardians, weights,
    threshold and generation match. `readSliceWalletRecoveryConfigurationHash`
    reads the hash a chain holds for a permission.
  - **Shared approval typed data.** `getSliceWalletWeightedDomain`,
    `getSliceWalletWeightedProposalTypedData` and
    `getSliceWalletWeightedOperationTypedData` (`SliceWalletWeightedModule`:
    `WeightedSigner` or `WeightedValidator`) are what both weighted modules'
    approvals sign; the root's approval hashes are built on them.
  - **Deployment facts.** Chain admission requires WeightedSigner's runtime,
    and `sliceWalletKernelAddresses.weightedSigner` names it.
- An account change pays for everything the relayer sends for it, from one
  signature: the catch-up a chain's operation runs behind, and the
  operation of a chain the account can't pay on.

  - **`@slicekit/wallet`:** `prepareSliceWalletAccountChange` prices into a
    chain's operation the catch-up the relayer sends before it, the copies it
    lacks (each priced as the change itself) and the deployment where the
    account has no code, at its creation's gas budget (`repaysGas` on the operation;
    `getSliceWalletRelayOperationGas`'s `repaysGas`: into
    `preVerificationGas` as its cap leaves room, the rest as a raise of both
    fees). A chain whose operation the relayer couldn't send (past one
    transaction's gas or the chain's cost envelope, or more than 16 copies
    behind) is left out before the prompt, and `planSliceWalletRelay` refuses
    a chain more than 16 copies behind. `coverSliceWalletAccountChangeOperations` has one chain's operation
    pay for others: theirs charge nothing, and the payer's is priced again
    with their cost on top. A chain's own change with no fee is admitted, at a
    change's limits (`parseSliceWalletRelayOperation`). `planSliceWalletRelay`
    plans copies before a chain's own operation on every chain, and copies
    alone only where Slice sponsors it. `cutSliceWalletRelayBatch` takes an
    account's operations in their order, one left out holding those behind
    it; `dryRunSliceWalletRelayBatch` leaves an operation refused behind one of
    its account for the next batch, failing nothing.
  - **ID registry:** a relay sends a chain's whole plan, simulated together,
    in one request to the relayer. Where Slice doesn't sponsor the chain, the
    plan's own operation must repay every transaction of it, or, where none
    charges, another chain's operation of the relay does (`not_sponsored`
    otherwise): the chains whose operation charges go first, and the relayer
    holds a covered chain's plan until the operation paying for it is
    included. A covered plan deploys nothing (`not_sponsored`).
  - **Relayer:** `enqueue` takes a request's `operations` in order, and
    `after`, the operation on another chain that pays for them. Each waits for
    the one before it to be included, or goes behind it in the same batch
    where it validates there, and for `after` to be included there by the relayer's own transaction
    (one another transaction included fails them); one that fails, expires or has its calls revert fails those behind it
    (`prerequisite_failed`). An operation fits one transaction's gas
    (`transactionGas`). In `"account-paid"` it pays for nothing outright.
  - **Slice ID:** where neither the paymaster nor the account pays a chain's
    operation, a chain the account pays itself pays for it, before the one
    prompt: the chains it can't pay on are taken one at a time, cheapest
    first, each by the first such chain that can still hold the cost. A chain
    where the account has no code and the operation doesn't deploy it isn't
    paid for that way. Only a chain none can hold is named with the ETH to
    add. A relay keeps each step it sent through the status reads that
    follow, asks a chain again only while it was sent something new, and
    keeps what earlier rounds settled when a later one fails or the relayer
    refuses it, and a stop a chain included before a later step failed there
    counts as sent.
- The Slice ID extension's staging channel is gone, with the hosted staging
  stack it served. `SliceIdExtensionEnvironment` is `"development" |
  "production"`, and `sliceIdExtensionIdentities` no longer lists the staging
  extension, so `isSliceIdExtensionAllowedForOrigin` refuses it.
  `resolveSliceWalletIdOrigin` no longer accepts `https://staging-id.slice.so`:
  the official origin and loopback development origins remain.
- An execution key its account no longer holds falls back to the passkey
  again, for a Faster checkout key, a store management key and a wallet
  provider grant alike. A payment with a removed Faster checkout key failed
  with "Kernel permission enable mode requires an enable signature." instead
  of paying with the passkey.

  - `createSliceWalletPermissionAccount` reads the key's state once per
    operation (its nonce, stub and signature share the read) and, when the key
    is removed, rejects before anything is signed, co-signed or sent with
    `SliceWalletExecutionKeyRemovedError` (`code: "execution_key_removed"`,
    `account`, `chainId`, `permissionId`; from `@slicekit/wallet/execution`).
    Every later operation of that account rejects the same way without another
    read. A key enabled lazily needs its approval's nonce, the new
    `enableNonce`, beside `enableSignature`; the new `onExecutionKeyRemoved`
    runs once to retire the key. Recovery accounts throw the same error for a
    permission they can neither use nor enable.
  - `getSliceWalletExecutionKeyState` and `getKernelPermissionKeyState` read a
    key as `installed`, `enableable` (not installed, its approval for
    `enableNonce` unspent) or `removed`
    (`SliceWalletExecutionKeyState`); `buildSliceWalletPermissionRevocationCalls`
    uses the same rule.
  - `getSliceWalletPermissionUnavailableReason` returns `"revoked"` for that
    error anywhere in an error's causes (`isSliceWalletExecutionKeyRemovedError`)
    and for Kernel v4's `InvalidVid(bytes21)` (`AA23 reverted 0x3ac16123…`); the
    Kernel v3 `EnableNotApproved` pattern is gone.
  - The wallet provider sends calls a removed generic grant can't with the
    passkey, and forgets the grant.
  - Slice ID retires a removed Faster checkout or store management key: this
    browser remembers the removal, forgets the record and signer, and offers
    to set up Faster checkout or approve store changes on this device again.
    If the store's delegation still lists a retired key, the browser asks for
    the passkey.
- Remove the unused post-connection onboarding hand-off: Slice ID returns a new
  account straight to the app. The connect ceremony result's `onboarding` flag,
  the `slice-wallet:onboarding-dismissed` message and
  `parseSliceWalletOnboardingDismissedMessage`, `SliceWalletAccountOnboarding`
  and the `onboarding` connect parameter, the `deferredOnboarding` ceremony URL
  parameter and the provider's `waitForOnboarding` are gone, and
  `useSliceIdConnect().open()` no longer waits for it.
- `@slicekit/wallet/server` exports `parseJsonRpcPayload`, the check Slice's RPC
  relay makes before it forwards a request to a chain. It takes one JSON-RPC
  request or a batch (`SliceWalletRpcValue`) and returns it with `params` filled
  in, or null when any request in it is not admitted.

  - **Shape.** A batch holds 1 to 80 requests with distinct ids. A request has
    `jsonrpc: "2.0"`, a number or string `id`, a `method`, optional `params` and
    no other field.
  - **Reads.** `eth_blockNumber`, `eth_chainId`, `eth_gasPrice`,
    `eth_maxPriorityFeePerGas`, `eth_call`, `eth_getBalance`, `eth_getCode`,
    `eth_getStorageAt`, `eth_getTransactionCount`, `eth_getTransactionByHash`,
    `eth_getTransactionReceipt`, `eth_getBlockByNumber` without full
    transactions, and `eth_estimateGas` of one plain call without state
    overrides.
  - **No log query.** `eth_getLogs` is refused whatever its filter, like every
    method not named here. Recovery and account changes read each chain's
    current state and scan nothing.
  - **Transactions.** `eth_sendRawTransaction` admits only what a payer sends
    for an account: a signed legacy, EIP-2930 or EIP-1559 transaction of at most
    64 KiB that names its chain and is either
    - to EntryPoint v0.9, exactly a `depositTo` or a `handleOps` of one
      operation without value; or
    - to Slice's KernelFactory, exactly a `deploy` without value of a Slice
      account whose root is WeightedValidator, at most 8 KiB with at
      most eight installs.

    Sizes and counts are checked before anything is decoded, and trailing bytes
    are refused.
  - **Simulations.** `eth_simulateV1` admits one simulated block, with
    `traceTransfers: true` and `validation: false`: the simulation of one
    operation a confirmation screen runs, the EntryPoint execution alone or
    between reads of what the account holds before and after it. Nothing else
    is simulated.
- Sessions carry no profile, and a host learns only the connected account's
  address and name.

  - A session's `user` is `{ address }`: the account that issued its grant.
    `SliceIdUser` loses `displayFiatCurrency`, and sessions no longer request
    `profile:read` at the Slice API on their own.
  - Completing a session reads nothing after its registration, which the
    registry admits only after reading the grant's revocation status fresh.
    Refreshing it (`fetch`, `getSession`, the `session` handler, `fresh` included)
    asks the ID registry with `readSliceIdAuthorizationStatus(session, {
    registryOrigin, fresh? })`: `GET /v1/registry/authorizations/{id}/status`, now
    a read of the session's own authorization signed with the `base` it holds
    there, answering its `account` and `status` (`active`, `ended`, `expired`).
    A session the registry no longer admits (401, 404) or reports ended or
    expired is signed out and its cookie cleared, as before.
    `getSliceIdAuthorizationStatusUrl` and `getSliceIdSessionSnapshot` are
    exported; `SliceIdAuthorizationStatusResponse` gains `account`. The root
    entry's on-chain reader of the ERC-8128 revocation registry contract is
    renamed `readSliceIdRevocationRegistryStatus(client, issuer, authorizationId)`,
    so each name says what it reads.
  - The profile is read only on request: `readSliceIdProfile({ apiOrigin,
    session, fresh? })` (`@slicekit/id-primitives/server`), `getProfile(config)`
    (`@slicekit/id/next`) and `auth.api.getProfile({ headers })` return
    `{ displayFiatCurrency }` for a session holding `profile:read`
    (`sliceIdProfileScope`) at the Slice API, and refuse any other before
    a request. `getSliceIdContextUrl`, `getSliceIdContextPermissions` and
    `sliceIdContextPermission` are replaced by `getSliceIdProfileUrl` and
    `sliceIdProfileScope`.
  - The connect ceremony's `slice-wallet:ceremony-account` result carries the
    account's `name` in Slice ID (`string | null`) and no longer carries
    `recovery`: the registry record holds the account's factory recovery, and
    recovery set up later never reaches a host. `SliceWalletConnectedAccount`
    follows. The provider stores the name with the connected account, exposes it
    as `accountName` and emits `accountNameChanged`; `useSliceIdConnect()` and
    `useSliceIdAccount()` return `accountName`, connection adapters accept it,
    and `SliceIdConnectButton` shows it as its signed-in label, falling back to
    the short address. A rename in Slice ID reaches the host at its next connect
    or reconnect.
- Slice's sheet has two identity sizes: `sliceSheet.identitySmallPx` and
  `--slice-sheet-identity-small` beside the default, for secondary screens,
  which scale the whole mark. `sliceSheet.titleGapPx` and
  `--slice-sheet-title-gap` set the space between a title and its subtitle
  (8px, 6px on landscape phones).

  A ceremony can ask the host page to warn before it unloads while it holds
  progress that leaving would lose (`slice-wallet:ceremony-leave-warning`,
  `SliceWalletCeremonyLeaveWarningMessage`): sign-up's backup step does. The
  host's listener is removed when the ceremony ends.
- Every revocation and epoch advance happens on the authorization chain:
  Ethereum, or Anvil on a local stack.

  - Slice ID admits registry `revoke` and `advanceEpoch` user operations only on
    the authorization chain.
  - A disconnect's confirmation estimates the fee on each network it touches:
    sessions revoke on Ethereum while the app's wallet keys usually live on
    Base. Each network gets its own fee row.
  - Revoking a session or advancing the epoch retries the registry until the
    Slice API has indexed the revocation or epoch advance, for up to three
    minutes.
  - OAuth consent details name the chain the connection's wallet keys execute
    on (`executionChainId`), since the connection's HTTP grant now authorizes on
    Ethereum while its keys execute on the app's chain.
  - The funding frame confirms an app session through Slice ID's server
    (`POST /v1/funding/app-session`), which observes the grant through the Slice
    API, instead of reading the chain from the browser.
- Slice ID accounts serve only where Slice Wallet is deployed: each of the
  connector's chains and the authorization chain (Ethereum) admitted in the
  deployment manifest (`areSliceIdAccountsAvailable`). The app lists only its
  own chains. Anywhere else the `sliceId` connector builds no wallet
  (`createSliceWalletConsentProvider`: Slice ID's dialog alone, which holds no
  account and signs nothing), reports nothing to reconnect, and the picker
  lists no Slice ID. Slice ID's dialog then shows the app's access and
  **Continue with wallet**, instead of failing before it opens.

  An external wallet signs only access Slice ID showed. The wallet picked after
  the dialog signs the dialog's own request (`signInWithWallet({ pendingId })`),
  kept alive meanwhile. A wallet already connected that signs in later (the
  menu's Sign in, the account sheet's, a scope upgrade) first sees the dialog
  with its address: **Continue** (`connected_wallet_requested`), or **Use
  another wallet**, which disconnects it and opens the picker.

  `createAuth` takes `sliceAccountAudienceScopes`: scopes only a Slice ID
  account's session asks for. An external wallet's preparation (`prepare({
  kind: "external" })`, also on renewal, which only removes) leaves them out,
  its sealed session says so (`accountKind`), and `missingScopes` never asks
  it for them. The dashboard's wallet permission scopes and the shop's Slice
  ID preferences move there, asked only where Slice ID accounts serve the
  app's chain. Both apps' sign-in buttons say "Sign in".
- Slice ID sponsors through its own paymaster wherever it sponsors operations.
  There, the wallet's chain configuration carries Slice ID's paymaster, and
  `wallet_getCapabilities` reports
  `sliceSponsorship: { supported: true }`: a `paymasterService` capability that
  names no URL is sponsored by Slice ID, one with a `url` by that paymaster.
  `getSliceWalletPaymasterUrl(chainId)` returns Slice ID's paymaster for a
  chain, or nothing where it sponsors nothing.

  `@slicekit/react`'s wallet calls ask a wallet reporting `sliceSponsorship` for
  sponsorship without the app's paymaster, and a Slice account client sponsors
  through Slice ID's paymaster. `isSliceSponsorshipSupported` reads the
  capability for a chain.
- The Slice ID wallet reads the chain through the app's own transport.
  `createSliceWalletProvider` takes `chainTransports` beside `fetch`: a viem
  transport per chain, read through in place of the default RPC, for the
  wallet's own reads and the read calls an app forwards to it. An `rpcUrl` the
  app names for a chain in `transports` still takes precedence. The Slice ID
  Wagmi connector hands it Wagmi's transports, so an app's configured RPC
  serves its users' wallet reads with no wallet-specific setting.
- Accounts deploy through Slice's own Kernel Staker. A UserOperation that
  creates an account names the chain's Slice Staker as its factory and
  `deployWithFactory(KernelFactory, deploy(...))` as its factory data, because
  ERC-7562 bundlers accept a first operation that touches the root validator's
  storage only through a staked factory. `KernelFactory` still derives the
  address, so no account address changes. ZeroDev's Staker is gone from the
  deployment facts and admission.

  - The Staker is Kernel's `Staker`, vendored unchanged from the pinned commit
    and compiled with Slice's wallet contracts settings, constructed with Slice's
    owner through the CREATE2 deployer with salt
    `keccak256("slice.kernel.staker.v1")`: the same address on every chain for
    the same owner. The owner is Slice's Safe
    (`0x49c037287Ee60231Ca049651c147c9eC5BAEc47F`), so production manifests carry
    the Staker at `0x6A050D4D492735F8CDec62fdB118FDbeA59daAff`.
    `resolveSliceWalletDeployment` returns `staker: null` on a chain until the
    Staker's runtime code is recorded there, as it does for
    `Erc6492BootstrapFactory`. Local Anvil's Staker is owned by Anvil's first account
    (`0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929`). `kernelStaker` and
    `sliceWalletKernelAddresses.staker` are removed.
  - `getKernelStakerFactoryArgs` routes a `KernelFactory` call through the
    Staker, `decodeKernelStakerFactoryArgs` reads it back, and
    `getSliceWalletUserOperationFactoryArgs` turns a counterfactual proof into an
    operation's deployment. The Staker's ABI is `stakerAbi` from
    `@slicekit/abi/wallet`.
  - An account's `getFactoryArgs()` returns the Staker form and throws where no
    Staker is provisioned. The new `getCounterfactualFactoryArgs()` returns the
    `KernelFactory` call, which ERC-6492 signatures and the
    `accountFactory`/`accountFactoryData` of proofs carry, so they verify on any
    chain with Kernel, including Ethereum, without a stake or approval. The
    `getFactoryArgs` overrides of permission and recovery accounts become
    `getCounterfactualFactoryArgs`. `compactKernelErc6492Signature` is replaced by
    `serializeKernelErc6492Signature`.
  - `buildRecoveryUserOperation`, for operations the recovery signer submits to
    EntryPoint itself, deploys through `KernelFactory` directly, so recovery never
    depends on the Staker.
  - The bundler, paymaster, simulation and checkout policies admit a deployment
    only through the chain's own Slice Staker forwarding canonical deployment
    data to `KernelFactory`.
  - Chain admission requires the Slice Staker: its runtime code, the recorded
    owner, `KernelFactory` approved, and a stake of at least the chain policy's
    `sliceStaker.minimumStakeWei` locked for at least `minimumUnstakeDelaySec`
    (never under a day). `verify:chains` checks them on the chain.
- The SDKs always reach Slice's hosted services: Slice ID
  (`https://id.slice.so`), the Slice API (`https://api.slice.so`) and the ID
  registry (`https://id-registry.slice.so`), including from an app on
  `localhost`. No option, parameter or environment variable points them
  anywhere else, and a published package contains no other Slice service
  origin. An app on `localhost` must therefore serve itself over HTTPS (for
  example `next dev --experimental-https`): the hosted services refuse grants
  that name a plain-HTTP loopback app.

  `@slicekit/wallet/service-origins` exports `getSliceServiceOrigin("api" |
  "id" | "registry")`, the one place every SDK takes these origins from.

  Removed options:

  - `@slicekit/wallet`: `idOrigin` from `createSliceWalletProvider` parameters
    and from every ceremony client, surface cache and recovery handoff;
    `sliceWalletDefaultIdOrigin`, `resolveSliceWalletIdOrigin`,
    `isSliceWalletLoopbackOrigin`;
    `createSliceWalletRegistryClient`'s `baseUrl`;
    `connectSliceWalletSignerFrame` / `acquireSliceWalletSignerFrame`'s
    `frameUrl` (they load Slice ID's signer frame); the bundler and paymaster
    handlers' `policyBaseUrl` (their `fetchSlicer` is now optional and, when
    given, turns slicer lookups at the Slice API on). The checkout and
    management execution clients call the Slice API's `/v1`.
  - `@slicekit/id-primitives`: `createLocalDevelopmentVerifier`,
    `sliceIdApiOrigin`, `sliceIdLocalDevelopmentApiOrigin`; `createVerifier`'s
    `api.origin`; `createSliceIdAuthorizationChecker`'s `apiOrigin`; the
    `apiOrigin` / `registryOrigin` / `idOrigin` parameters of the session,
    connection, profile, status, delegation registration and delegate approval
    helpers.
  - `@slicekit/id`: `createAuth`'s `development`; `createSliceIdServer`'s
    `development`; `apiOrigin` and `registryOrigin` from the `/next` session
    config; `registryOrigin` from `createSliceIdBrowserClient` and
    `requestSliceIdWalletDelegation`; `registryOrigin` and `idOrigin` from
    `createSliceIdNodeClient`; `idOrigin` from `SliceIdProvider`,
    `SliceWalletProvider`, `SliceIdAccountDialog`, the `sliceId()` connector
    and `createSliceIdConnectors`; `sliceIdOrigin` from
    `getSliceIdAccountAvatarQueryOptions`; the `checkoutExecution` adapter and
    the store management adapter's `client` (the provider creates both
    clients). Extension identities no longer carry an `idOrigin`;
    `getSliceIdExtensionIdentity()` takes no environment and returns the
    extension paired with the Slice ID the build reaches, with its `idOrigin`.
  - `@slicekit/core` and `@slicekit/ui`: the checkout frame's `idOrigin`. The
    API client no longer reads `NEXT_PUBLIC_SLICE_APP_ENV`.
- Add `@slicekit/wallet/recovery-runtime`, the recovery flow shared by Slice ID's
  `/recover` page and the self-hosted recovery tool: unlock with a recovery key
  or a recovery wallet, start, wait out the timelock and finish with a new
  passkey. Its types are exported from the package root.

  A recovery key or wallet is a guardian: an address that holds the account's
  recovery. A recovery is a request the guardians sign: a proposal recorded on
  each chain and, once its delay has passed, an execution that rotates the
  account's root to a new passkey.

  A recovery reads each chain's current state with one bounded call and nothing
  else. No log is queried, and recording the proposal and rotating the root need
  no Slice service, only an RPC for each chain.

  - **Unlocking with a recovery key.** `unlockSliceWalletRecoveryKey`
    (`{ allowedChainIds, recoveryCode, showAll?, ... }`, with the runtime's
    parameters) returns a `SliceWalletRecoveryUnlock`: the accounts the key
    recovers, the one it opens on and `activate`, which creates the runtime for
    one of them. The key stays in memory, signs as the one guardian and pays for
    its own transactions. `enumerateSliceWalletRecoveryCodeAccounts` lists the
    accounts (`sliceWalletRecoveryAccountCount` is 32).
  - **Unlocking with a recovery wallet.** `unlockSliceWalletRecoveryWallet`
    takes a required `account`, the address of the account to recover, since
    nothing on a chain lists the accounts a wallet guards. It also takes the
    wallet's `provider` and `signerAddress`, a required `payer`, optional
    `candidates` (the guardian sets to try) and an optional `creation`
    (`SliceWalletRecoveryAccountCreation`, how the account was created, which
    lets recovery deploy it where it has no code). It returns null when no
    candidate is the account's recovery on any chain.
    - The wallet signs typed data as a guardian and never sends a transaction.
      `payer` is a `LocalAccount` the host keeps, funded on each chain, and
      sends every transaction.
    - `parseSliceWalletRecoveryAccountAddress` checks a typed address, by its
      checksum when it has one, and `getSliceWalletRecoveryWalletCandidates`
      (`{ wallet, others? }`) returns the guardian sets a wallet may hold a
      recovery with.
    - `lookupSliceWalletRecoveryWalletAccounts`
      (`{ chainId, fetch?, signMessage, signerAddress }`) is a convenience that
      fills the address in. The wallet signs a challenge
      (`formatSliceWalletRecoveryWalletLookup`), Slice ID answers the accounts
      created with the wallet among their guardians, and each answer is kept
      only if its creation and guardians derive its address
      (`SliceWalletRecoveryWalletAccount`). Recovery never needs it.
    - `discoverSliceWalletRecoveryInjectedWallets`,
      `connectSliceWalletRecoveryWallet` and
      `createSliceWalletRecoveryWalletSigner` find, connect and wrap a browser
      wallet.
  - **The runtime.** `createSliceWalletRecoveryRuntime`
    (`CreateSliceWalletRecoveryRuntimeParameters`) takes `source` (a recovery
    code or a wallet, `SliceWalletRecoveryRuntimeSource`), `connect` (a chain's
    transport, `SliceWalletRecoveryNetwork`), `authorizations`
    (`SliceWalletRecoveryAuthorizations`: the authorization chain, where the
    account's sign-ins are recorded, with the call that signs every app out), a
    required `walletChainId` (the chain the wallet transacts on for apps),
    `createReplacementCredential`, `rpId`, `storage` and optional `approve` and
    `handoff`. It returns a
    `SliceWalletRecoveryRuntime`:
    - `propose({ restart? })` starts the recovery or resumes it: it signs the
      request and records the proposal on every chain the recovery runs on.
    - `execute()` rotates the root on each of those chains once every
      proposal's delay has passed.
    - `getSignedExecutions()` returns the signed executions this browser holds
      (`{ chainIds, userOperation }[]`), which anyone may send on their chains
      after the delay.
    - `getStatus()` returns a `SliceWalletRecoveryRuntimeStatus`.
    - `invalidateAuthorizations()` signs every app out on the authorization
      chain.
    - `completeInPlace(register)` registers the new passkey where it was
      created; `register` (`SliceWalletRecoveryRegistration`) receives
      `accountIndex: null` when a wallet recovered the account by its address
      alone. `handoffToId()` hands the root to a new Slice ID passkey on every
      chain the recovery ran on.
    - `account`, `accountIndex`, `factoryVersion`, `authorizationChainId`,
      `walletChainId` and `chainIds` (the authorization chain first) describe
      it.
  - **Chains.** The recovery runs on every chain where the signing guardians are
    the account's recovery, and deploys the account there first where it has no
    code and its creation is known. `SliceWalletRecoveryRuntimeStatus.chains`
    reports each of those chains (`SliceWalletRecoveryChainStatus`: the payer's
    balance and funding, the timelock, the proposal, and `request`, which is
    `requested`, `proposed`, `executable`, `executed`, `cancelled` or
    `expired`), and `completed` is about them.
    - `leftOut` reports every other chain (`SliceWalletRecoveryLeftOutChain`)
      with a `reason` and a `note` in words
      (`describeSliceWalletRecoveryLeftOutChain`): the account's recovery there
      is something else (`other-recovery`); the account has no code there and
      its creation installs another recovery (`created-otherwise`) or is not
      known (`creation-unknown`); the chain did not answer (`unreadable`); or
      the chain could have joined but the recovery had started without it
      (`not-included`). A chain that did not answer is read again on every
      retry until the recovery has started everywhere it runs.
    - The status also carries one combined waiting period
      (`combineSliceWalletRecoveryTiming`), `cancelled`, `guardianAddress`,
      `payerAddress`, `signer`, `pending` and `recoveredRoot`.
  - **Errors.** A step is done only once every chain the recovery runs on ran
    it. Otherwise it throws `SliceWalletRecoveryIncompleteError`, whose `chains`
    name each chain that is behind, and running the step again sends the same
    signed operations to those chains. A request that was cancelled with one of
    the account's passkeys, or whose window closed, throws
    `SliceWalletRecoveryCancelledError` (`reason`: `cancelled` or `expired`)
    until `propose({ restart: true })` starts a new one.
  - **Guardians below the threshold.** A requester whose weight alone does not
    reach the threshold passes `approve` (`SliceWalletRecoveryApprove`), which
    receives the request (`SliceWalletRecoveryApprovalRequest`), both
    operations and the requester's own `finalize`, and returns each operation's
    signer signature. `createSliceWalletRecoveryApprove`, from the package root,
    builds it from request links and approval codes.
  - **What is kept in `storage`.** The runtime keeps a journal, so a reload or a
    later visit resumes with the same passkey and the same signed bytes. It
    never holds the recovery key.
    - `slice-wallet-recovery-session` (`sliceWalletRecoverySessionStorageKey`)
      holds a `SliceWalletRecoverySession` as JSON: `chainIds`,
      `guardianAddress`, `idCredential`, and either the
      passkey the accounts were created with (`credentialIdHash`,
      `credentialPublicKey`, a recovery key's session) or
      `signer: "wallet"` with `recoveryGuardians` (a wallet's session, for its
      one account). Each of `accounts` has its `phase` (`requested`,
      `rotation_proposed`, `rotation_executed`, `verified`), the replacement
      passkey, and `requests`.
    - A request (`SliceWalletRecoverySessionRequest`) holds the chains that
      share a permission id (`chainIds`), the proposal
      (`{ callData, nonce, permissionId }`) and both
      operations as `serializeSliceWalletReplayableUserOperation` writes them,
      with their signatures once signed. It is written before anything is
      signed or sent. A verified account keeps `verifiedChainIds` and
      `verifiedRootPublicKey` in place of its requests.
    - `slice-wallet-recovered-root:<account>` and
      `slice-wallet-id-handoff:<account>` (`sliceWalletRecoveryStorageKeys`)
      hold the executed root and the handoff to Slice ID until they are
      verified.
    - `parseSliceWalletRecoverySession`, `loadSliceWalletRecoverySession`
      (`{ account, chainIds, credential, guardianAddress, recoveryGuardians?, storage }`),
      `saveSliceWalletRecoverySession`, `checkpointSliceWalletRecoveryRequest`,
      `restoreSliceWalletPendingRecovery`, `parseSliceWalletRecoveredRoot`,
      `recordSliceWalletRecoveryCompletion`,
      `readSliceWalletRecoveryCompletion` and `verifySliceWalletRecoveredRoot`
      read and write it.
    - `readSliceWalletSavedRecovery` (`{ chainIds, connect, storage }`) reads a
      saved recovery back from the chains without the recovery key
      (`SliceWalletSavedRecovery`), for the waiting period on a later visit.
  - **The flow.** `createSliceWalletRecoveryFlow` drives a page's stages
    (`unlock`, `start`, `wait`, `finish`, `done`) over a runtime, with
    `getSliceWalletRecoveryStage`, `getSliceWalletRecoveryWaitProgress`,
    `getSliceWalletRecoveryPollDelayMs`, `isSliceWalletRecoveryPollDue`,
    `canExecuteSliceWalletRecoveryProposal`,
    `isSliceWalletRecoveryProposalOpen`, `formatSliceWalletRecoveryDuration`,
    `describeSliceWalletRecoveryError`,
    `describeSliceWalletRecoveryEndedProposal`,
    `createSliceWalletRecoveryNotice`,
    `isSliceWalletRecoveryPasskeyCancellation` and
    `isSliceWalletRecoveryWalletRejection`.
    `countSliceWalletRecoveryStepOperations` and
    `getSliceWalletRecoveryStepFunding` price a step's transactions on each
    chain.
  - Also exported: `assertSliceWalletRecoveryProposalCallData`,
    `invalidateSliceWalletRecoveredRootAuthorizations` and
    `retryExpiredRegistryChallenge`.
  - The remaining types, from the package root: `SliceWalletRecoveryAccount`,
    `SliceWalletRecoveryAccountEnumeration`, `SliceWalletRecoveryChain`,
    `SliceWalletRecoveryConfig`, `SliceWalletRecoveryFlowError`,
    `SliceWalletRecoveryFlowMessages`, `SliceWalletRecoveryFlowStage`,
    `SliceWalletRecoveryFlowState`, `SliceWalletRecoveryFunding`,
    `SliceWalletRecoveryHandoff`, `SliceWalletRecoveryIncompleteChain`,
    `SliceWalletRecoveryInjectedWallet`, `SliceWalletRecoveryLeftOutReason`,
    `SliceWalletRecoveryOperationGas`, `SliceWalletRecoveryProposalRecord`,
    `SliceWalletRecoveryProposalState`,
    `SliceWalletRecoveryReplacementCredential`,
    `SliceWalletRecoveryRequestState`, `SliceWalletRecoverySessionCredential`,
    `SliceWalletRecoverySiblingPhase`, `SliceWalletRecoveryStanding`,
    `SliceWalletRecoveryTiming`, `SliceWalletRecoveryWaitProgress`,
    `SliceWalletRecoveryWalletSigner`, `SliceWalletPendingRecovery`,
    `SliceWalletPendingIdHandoff` and `SliceWalletRecoveredRoot`.
  - The package now requires `viem` `^2.57.4`. Its `sendTransaction` resets an
    account's nonce manager after a send that never reached the chain, which the
    recovery key relies on when it sends a transaction again.
- A store-management key checks its stores as its calls run, in
  SlicerRegistryHook, a Kernel v4 scoped execution hook, so its validation
  reads nothing but the account's own state, as public bundlers require. Its
  signer, CosignedSessionSigner, keeps its key from signing messages for the
  account. Store management is admitted on a chain once the hook and
  CosignedSessionSigner are deployed there.

  - `toWalletPermissionHook(descriptor)` gives a permission's hook: for a
    management grant, `{ address: sliceWalletKernelAddresses.slicerRegistryHook, data: "0x" }`.
    A permission's data carries it as `hook`, `getKernelPermissionInstalls`
    installs it after the signer (module type 11, `kernelModuleType.hook`, on
    the permission's validation), and `encodeKernelPermissionUninstallCalls`
    removes it first.
  - A permission with a hook sends its calls behind `executeUserOp`
    (`kernelExecuteUserOpSelector`), as Kernel requires; `decodeKernelCalls`,
    `decodeErc7579WalletCalls` (which the signer frame checks a key's
    operation with) and the bundler and paymaster call checks read the calls
    behind it (`unwrapKernelExecuteUserOp`). The root's install and removal of such a key
    are admitted with its hook.
  - `slicerRegistryHookAbi` and each chain manifest's
    `contracts.slicerRegistryHook`; the hook is deployed on Base under CREATE2
    salt `slice.kernel.slicer-registry-hook.v1`, where store management is
    admitted.
- Chain manifests record TimelockPolicy's deployment block
  (`contracts.timelockPolicy.deploymentBlock`), null on a chain where it isn't
  deployed.
- The authorization chain (Ethereum; Anvil locally) and the wallet chain (Base;
  Anvil locally) are never confused, and the account's root moves on every
  chain it lives on.

  - Recovery rotates the root on every chain of its environment, the
    authorization chain first and the wallet chain among them.
    `createSliceWalletRecoveryRuntime` takes a required `walletChainId` beside
    `authorizations.chainId`, the authorization chain, in the same environment,
    and its `chainIds` lists the authorization chain first. Each chain has its own timelocked
    proposal, with its own delay and cancellation. The status reports each chain
    (`chains`) and one combined waiting period
    (`combineSliceWalletRecoveryTiming`), and every app is signed out on the
    authorization chain (`invalidateAuthorizations`).
  - `countSliceWalletRecoveryStepOperations` and
    `getSliceWalletRecoveryStepFunding` price and fund each chain's
    transactions.
  - The standalone recovery tool takes one RPC per network and hands the root to
    the new Slice ID passkey on each network the recovery ran on.
  - Slice ID's recovery, recovery setup, recovery alerts and Stop recovery cover
    every chain the root lives on, whatever network the dashboard shows. Its
    dashboard shows the wallet chain by default, and app sign-in, sign-up and the
    account switcher use the authorization chain.
  - A sign-in ceremony refuses a passkey that is no owner of the account's
    root on the authorization chain and asks for another of the account's
    passkeys.
  - Disconnect removes the app's wallet keys on every wallet chain where they're
    installed and ends its sessions on the authorization chain, with a fee row
    per network naming what it pays for.
  - The dashboard asks the Slice API for store management on its app chain.
- A Slice account client's `sendCalls` takes `onSubmitted`, called with the
  operation's hash once it is sent, before its receipt. `useWalletCalls` and
  `createSliceWalletCallExecutor` report `onSubmitted` at that moment for calls
  a Slice account client sends, as they do for a wallet's. Store calls sent
  through Slice ID's store-management offer report it once the person approved
  them, whether a new key or the passkey sends them.
- `assertSliceWalletAppAccountCalls` refuses an app's operation that calls the
  account or a wallet contract (the authorization chain's revocation registry
  and delegation verifier included, `sliceWalletAuthorizationContractAddresses`,
  which no grant's call rule reaches either) with
  `sliceWalletAppAccountCallRefusal`, except whole uninstalls of installed app
  grants, each proven by the grant's own session key over the operation's call
  data (`getSliceWalletGrantRevocationProofMessage`). A root sign request
  carries those proofs as `grantRevocationProofs`, and the signer frame signs
  them (`signSliceWalletGrantRevocationProofs`) without a prompt; a frame that
  doesn't answer fails the request with its own error. The provider reuses an
  identical grant, gets a new one through Slice ID's permission ceremony (it
  installs itself on first use), and when it replaces this browser's own grant
  revokes the old one with its proof. A grant never used ends when its key is
  deleted.
- Faster checkout limits are the account's terms: one set per account and
  chain (`SliceWalletCheckoutTerms`: a `currency`, `daily` and/or `monthly` in
  whole units of it, a `version` that only grows and a random 32-byte `salt`
  made with them). Every checkout key of the account spends from the same
  budget.

  - **Currencies.** `sliceWalletCheckoutCurrencies` are the fiat currencies
    Slice's commerce supports (`SliceWalletCheckoutCurrency`); a limit is a
    positive whole number up to `sliceWalletCheckoutLimitMaximum`
    (1,000,000,000). `parseSliceWalletCheckoutLimits` reads limits,
    `parseSliceWalletCheckoutLimitsProposal` a site's proposal, whose currency
    is optional, and `resolveSliceWalletCheckoutLimits(proposal, currency)`
    puts a proposal without one in the person's currency.
    `getSliceWalletCheckoutLimitPresets(currency)` gives a currency's round
    amounts (100, 250, 500 and 1,000 in dollars, euros or pounds, more units of
    a currency worth less) and `getSliceWalletDefaultCheckoutLimits(currency)`
    its default, the second preset a month. `isSameSliceWalletCheckoutLimits`
    compares two sets of limits.

  - **A key's commitment.** A checkout key with limits carries the terms its
    install commits to: `checkout.limits` with `checkout.termsVersion` and
    `checkout.termsSalt`. The install appends
    `hashSliceWalletCheckoutTerms(terms)`,
    `keccak256(abi.encode(string currency, uint64 daily, uint64 monthly,
    uint64 version, bytes32 salt))`, to its TimestampPolicy data, and the
    execution grant message names the currency, limits, version and salt.
    Limits without both are refused (`getSliceWalletCheckoutGrantTerms`); a
    browser's key carries no allowance, and a connection's key has no terms,
    and its own lifetime allowance in USD micros.
  - **Terms helpers.** `parseSliceWalletCheckoutTerms`,
    `parseSliceWalletCheckoutTermsVersion`, `parseSliceWalletCheckoutTermsSalt`
    and `createSliceWalletCheckoutTermsSalt` (32 random bytes for new terms).
  - **Signed terms.** `getSliceWalletCheckoutTermsTypedData`
    (`{ account, chainId, terms }`) is the EIP-712 message an account signs to
    set its terms without installing a key: `FasterCheckoutTerms(address
    account, string currency, uint64 daily, uint64 monthly, uint64 version,
    bytes32 salt)` in the `Slice ID Faster checkout` domain, version `1`, on the
    terms' chain. `hashSliceWalletCheckoutTermsTypedData` is its digest.
  - **Limits changes.** `withSliceWalletCheckoutLimits(session, limits,
    terms?)` takes the version and salt of the terms the new limits are, the
    session's own when omitted.
  - **Registration.** The checkout execution client sends `termsVersion` and
    `termsSalt` with a key's limits and checks the API's registration returns
    the same, as `SliceWalletCheckoutExecutionGrantRegistration` carries them.
    A key's status (`SliceWalletCheckoutExecutionPermissionSnapshot`) reports
    the account's limits and `termsVersion`, and what is left in micros of its
    budget's `currency` (`allowanceMicros`, `remainingMicros`): the terms' for
    a browser's key, USD for a connection's. A co-signature
    (`SliceWalletCheckoutCoSignResult`) reports the same `currency` and
    `remainingMicros`, and an owner's spending usage
    (`SliceWalletOwnerSpendingUsage`) its totals in micros of its `currency`.
- Faster checkout grants are read in one canonical form everywhere, and the
  wallet's checkout and sponsorship paths refuse what they can't stand behind.

  - **One grant validator.** `normalizeSliceWalletCheckoutGrant` reads a
    checkout grant as a connection's allowance alone, new terms (limits with
    their version and salt, and no allowance) or the held terms' version and
    hash. Frame and ceremony messages (`parseSliceWalletCheckoutGrant`),
    stored session descriptors and new sessions all go through it, so limits
    without their terms' version and salt are refused.
    `withSliceWalletCheckoutLimits` takes the new terms' version and salt and
    throws without them.
  - **Terms.** A key's install commits to the terms
    (`hashSliceWalletCheckoutTerms`), and the terms' typed data is
    `getSliceWalletCheckoutTermsTypedData`.
  - **`termsHash`.** `SliceCheckoutPermissionInstall` names the terms an install
    commits to `termsHash`.
  - **Keyed payments.** A prepared checkout's `validUntil` is read only on a
    payment the account's checkout key signs on its permission's nonce.
  - **The window a key needs.** Where a frame can't hold a Faster checkout key
    and the browser blocks Slice ID's window, the frame pays with the passkey
    and offers no Faster checkout.
  - **Checkout key stores.** Where the frame reaches Slice ID's first-party
    store, it commits or deletes a checkout key only in the stores that hold
    that same key.
  - **Sponsorship.** While Slice ID's paymaster pauses, a page that showed the
    operation as sponsored (`unsponsored: "review"`) gets
    `SliceIdSponsorshipRefusedError` before anything is prepared.
  - **Root authority.** WeightedValidator's sole owner holds an account's root
    only while Kernel's `root()` is WeightedValidator, read in the same
    multicall.
  - **The EOA payer.** A node that doesn't answer the `handleOps` dry run is
    reported as its own error, not as EntryPoint's refusal.
  - `sliceIndexWaitIntervalMs` is internal.
- Slice ID holds the account's Faster checkout key; a site never does.

  - **A checkout request offers Faster checkout and names no key.**
    `fasterCheckout` is `{ enabled?, limits? }`: `limits` are proposed for a
    new key, and `enabled` turns it on from Slice's own checkout. Slice ID
    decides whether the passkey or the key signs. The prepared checkout's
    `checkoutSession` is the key Slice ID installs with the payment (its
    install is the last call), which `assertSliceWalletPreparedCheckout`
    accepts only as the account's canonical checkout authority on the
    payment's chain, committing to terms, and only when the request offered
    Faster checkout. A payment Slice ID signed with the key runs on the key's
    own nonce (`isKernelPermissionValidationNonce`), pays the reviewed calls
    alone and replaces nothing; its prepared message and the signed checkout
    carry `validUntil`, its co-signature's last valid second.
  - **One record per account and chain.** The signer frame's store keys a
    checkout key by account and chain, not by app origin, and
    `createSliceWalletIndexedDbSessionStore` takes `firstParty`, Slice ID's
    first-party IndexedDB where the browser hands it over: checkout keys are
    read from it first and saved to it and to the document's own store.
    Without it, they live in the document's own partition.
  - **Only Slice's checkout reaches the key through the frame.**
    `attachSliceWalletSignerFrame` takes `trustedCheckoutOrigin`; every frame
    request on a checkout key (`createSession`, `getSession`,
    `getCheckoutKey`, `isCheckoutKeyRemoved`, `signCoSignRequest`, commit,
    discard, clear, session proofs) answers only that parent. Without it, no
    parent does. The bridge answers no checkout challenge. `getCheckoutKey` answers
    the live key and its API row (`SliceWalletFrameCheckoutKey`), read with
    `parseSliceWalletFrameCheckoutKey`. Before it, a passkey payment's install
    that registered and waits for its payment to be final, with `install`
    (the payment's operation hash) and `replaces` (the key it renews): Slice's
    checkout has the API activate it, and `commitSession` then commits it,
    keeping only its API row. An install the API hasn't registered isn't
    answered.
  - **A removed key is remembered.** Deleting a checkout key, which happens
    once its account no longer holds it, leaves a mark in each store that held
    it, until another key of the account commits there; the store answers it
    with `isCheckoutKeyRemoved`. The frame's `isCheckoutKeyRemoved` request
    answers Slice's checkout `"removed"` where that mark stands and no key is
    here, committed or installing, and null otherwise.
  - **The key's journal moves with it.** A checkout key's record keeps its
    registration, its install payment and its last co-signed payment
    (`SliceWalletStoredCheckoutKey`, written with the store's
    `updateCheckoutKey`). `createSliceWalletStoredCheckoutSigner` signs
    through it: each payment is journaled before its proof leaves, and a nonce
    the last payment can still take is refused.
- Faster checkout keys of a browser that joins the account's terms, any
  passkey's payments, and renewal.

  - A checkout grant has a third form: `termsVersion` with `termsHash`, a
    browser's key made under the account's held terms, known by their hash
    alone. `allowanceUsdMicros` is a connection's allowance alone. `getSliceWalletCheckoutGrantTermsHash` is what
    a browser key's install commits to, either way.
  - `SliceWalletCheckoutPrepared` may carry the account's own upkeep around the
    reviewed calls (`accountCalls`, only the account's administration).
    `assertSliceWalletPreparedCheckout` takes it (`SliceWalletCheckoutUpkeep`,
    also on `@slicekit/wallet/server`).
  - Where Slice ID's frame asks for its window and the window can't open,
    `signSliceWalletCheckout` pays in the frame with the passkey, offering no
    Faster checkout.
  - The signer frame doesn't answer a checkout key in its last 3 days
    (`sliceWalletCheckoutKeyRenewalSec`): Slice's checkout then pays through
    Slice ID, which renews it. No grant bridge carries a checkout key, and a
    pending key keeps the terms it was made under.
  - A key's journal names the key it renews (`replaces`).
  - `encodeSliceWalletPermissionUninstallCalls` encodes a permission's
    uninstall with no read. `buildSliceWalletPermissionRevocationCalls` takes
    no `enableNonce` for a permission the account installed itself: it is
    revoked once uninstalled and needs no checkpoint.
    `SliceWalletOwnerPermissionDescriptor` says which keys those are
    (`withoutApproval`).
  - A permission authorization may name its browser (`deviceLabel`).
- The wallet's contracts are read and called through their ABIs from
  `@slicekit/abi/wallet`. `kernelTimelockPolicyCancelAbi` and
  `kernelEntryPointNonceAbi` are no longer exported: TimelockPolicy's ABI is
  `timelockPolicyAbi` there, and EntryPoint's `iEntryPointAbi`.
- Faster checkout and store-management keys install CosignedSessionSigner
  (`sliceWalletKernelAddresses.cosignedSessionSigner`), a fixed 2-of-2 of the
  key's P-256 session key and Slice's co-signer under its own EIP-712 domain
  (`CosignedSessionSigner`, version `0.0.1`): the key alone can't act, nor
  can Slice. It answers no ERC-1271 request.

  - `hashSliceWalletSessionProposal` hashes the session key's proposal and
    `hashSliceWalletSessionCoSign` the co-signer's approval, each with its
    deadline.
  - `toCosignedSessionSigner` and `cosignedSessionDummySignature` build the
    signer and its estimation signature, and
    `encodeSliceWalletCosignedSessionSignerData` (`@slicekit/wallet/protocol`)
    its install data.
  - A co-signed key's state is read from the signer's `configuration` view
    (`cosignedSessionSignerAbi` from `@slicekit/abi/wallet`; WebAuthnSigner's
    record of a key is read with its `webAuthnSignerAbi`).
- Store-management keys are co-signed by Slice, as Faster checkout keys are:
  they install CosignedSessionSigner with Slice's co-signer, so a key can't act
  without Slice's approval of each operation, and a removed key stops at once,
  with no transaction.

  - A session names its co-signer as `coSignerAddress`, beside its other
    fields: required for checkout and store-management keys, absent on an
    app's generic grant (`getSliceWalletSessionCoSigner`). A checkout grant
    (`SliceWalletCheckoutGrant`) holds its terms alone. Session descriptors
    (`SliceWalletExecutionSessionDescriptor`) carry `coSignerAddress`, the
    signer frame's `createSession` takes it, and
    `prepareSliceWalletExecutionGrant` requires it; a store-management key's
    grant message names it as checkout's does (`Policy Co-signer:`).
  - A store-management key's operation is signed in two steps: the signer
    frame's `signManagementOperation` (or a `SliceWalletCosignedSigner`'s)
    checks it against the key's policy and the gas envelope and signs its
    proposal for at most two minutes, and Slice's co-signer
    (`SliceWalletManagementCoSignerClient`) approves it for as long
    (`sliceWalletManagementCoSignValiditySec`). A permission account in
    `management` mode takes `managementCoSigner` and `walletPermissionId`.
    A co-signed key signs no bare proposal: its estimates use the signer's
    dummy signature. The scoped signer (`signScopedUserOperation`) serves
    generic grants alone.
  - `createSliceWalletManagementExecutionClient` co-signs (`coSign`) and reads
    Slice's co-signer (`getConfiguration`); a store-management key's
    registration names its co-signer, and its answer echoes it.
  - Only a generic grant carries DenySignaturePolicy; a co-signed key's signer
    answers no ERC-1271 request. Store management is admitted on a chain once
    CosignedSessionSigner and SlicerRegistryHook are deployed there.
  - `createSliceWalletCosignedSigner`, `SliceWalletCosignedSigner`,
    `hashSliceWalletSessionProposal` and `hashSliceWalletSessionCoSign` serve
    checkout and store-management keys alike.
- Store-management keys configure the hooks of products and variants with
  `configure`, which `assertWalletCallsMatchPolicy` holds to the product scope,
  and set product types' hooks under their own `setProductTypeHooks` operation.
- `@slicekit/wallet/protocol` exports `isSliceWalletInfrastructureTarget`:
  whether an address is the account or one of the wallet's own contracts,
  which no app call or message may reach. `@slicekit/wallet` exports
  `parseSliceWalletTokenSymbol`, the rule the simulation and asset reads apply
  to a token's symbol before showing it.
- Kernel's enable mode under an approval checked without the chain id, and the
  checks around a passkey's approval.

  - **Nonce modes** (`@slicekit/wallet/kernel`). `getKernelPermissionNonceKey`
    and `getKernelValidatorNonceKey` take `enableReplayable`, for enable mode
    under an approval checked without the chain id (`0x0c`, and `0x4c` with
    `replayable`). `isKernelEnableValidationMode` and
    `isKernelEnableReplayableValidationMode` read a nonce's mode.
    `buildKernelInstallTypedData` and `getKernelDomain` take `chainId` as
    optional, and `SliceKernelInstallTypedData`'s domain may have none.
    `decodeKernelEnableSignature` takes apart what
    `encodeKernelEnableSignature` puts together.
  - `verifySliceWalletPasskeyApproval` says whether a passkey's packed approval
    of a challenge was made at Slice ID's origin with user verification. It
    reads no chain.
  - A grant's call rule for any target with the bootstrap factory's
    `deployAndCall` selector is refused, as for every other function of the
    wallet's own contracts.
  - `createSliceWalletRegistryClient`'s `listCredentialAccounts` returns
    `SliceWalletRegistryOwnCredential` rows: a `SliceWalletRegistryCredential`
    with its `removedAt`. Beside the accounts the passkey holds on the asked
    chain, the answer has each account it was added to and not removed from,
    whatever that chain holds yet.
- A recovery tells Slice ID the salt its new root is installed under. Finishing
  in place hands it to the registration (`rootSalt`). The handover to a Slice ID
  passkey draws its salt before registering, sends it with the root's
  authorization (`registerRecoveredSliceWalletCredential`'s `rootSalt`, required
  in `slice-wallet:recovery-root-signature`) and installs that same salt on
  every chain.
- `isSliceWalletRecoveryStopCalls({ userOperation })` (from
  `@slicekit/wallet` and `@slicekit/wallet/server`) answers whether an
  operation does nothing but stop recoveries, from its call data alone: the
  account's batch, in its one encoding, of at least one call, each a burn of a
  recovery request's key or the account's own cancel of a proposal on its
  TimelockPolicy. A fee-paying stop's evidence is read with the same rule.
- The relayer's pieces for an account change the account pays for: what it is
  signed at, what a batch of them costs and repays, and how a batch is cut and
  run before it is signed. Everything here is exported from
  `@slicekit/wallet/server`.

  - **The price** (`getSliceWalletRelayQuote`, from the next block's base fee,
    the node's tip and the chain's data fee for a byte): the priority fee is the
    relayer's tip plus 15% of its expected price, the most twice the base fee
    plus that, both within the chain's caps; `preVerificationGas` is
    `fixed + perByte × size`, the data fee taken 15% above its read.
    `getSliceWalletRelayOperationGas` answers every gas field of an operation
    at a quote and adds Slice's minimum to `preVerificationGas` where 15% of
    the gas EntryPoint charges whatever the operation uses (its
    `preVerificationGas` and a tenth of its call gas) falls short of it:
    0.00001 ETH on Ethereum and 0.000003 ETH on a rollup or a local chain
    (`sliceWalletRelayLimits.margin`, `l1` and `rollup`).
    `getSliceWalletRelayOperationSize` is an operation's bytes in `handleOps`.
    Types: `SliceWalletRelayQuote`.
  - **Batches.** `encodeSliceWalletHandleOps` (`{ beneficiary, userOperations }`)
    is one `handleOps` of 1 to 8 operations;
    `readSliceWalletUserOperationEvents` reads its events;
    `cutSliceWalletRelayBatch` cuts the next batch from a queue (first queued
    first, an account's operations in their order, ready ones only,
    operations that repay and ones that don't apart, 8 operations and
    8,000,000 gas, the cost ceiling); `getSliceWalletRelayWorth` sets what EntryPoint repays against
    what the transaction costs. `dryRunSliceWalletRelayBatch` runs a batch
    before it is signed and drops the operation EntryPoint refuses, one whose
    calls revert and, for a batch the accounts pay for, the one repaying least
    while the batch doesn't cover its cost; one refused behind an operation of
    its account waits for the next batch, failing nothing, and what leaves
    takes its account's operations behind it along; a batch that reverts
    naming no operation runs its first alone. It reads a revert's bytes from the call's
    error where the node answers no `returnData` (Anvil and geth).
    `readSliceWalletRelayDataFee` and `readSliceWalletRelayDataFeePerByte` read
    a rollup's data fee (OP Stack's `GasPriceOracle`, Arbitrum's
    `NodeInterface`). `createSliceWalletRelayNode` (`{ url, headers?, fetch? }`)
    is a chain's node as the relayer asks it, one request at a time, with
    `readSliceWalletRelayNodeResult`, `toSliceWalletRelayClient`,
    `readSliceWalletRelayFees` (the relayer's fees from the next base fee and
    the node's tip), `readSliceWalletRpcQuantity` and
    `getSliceWalletRelayFingerprint`. Types: `SliceWalletRelayNode`,
    `SliceWalletRelayNodeAnswer`, `SliceWalletUserOperationEvent`,
    `SliceWalletRelayBatchRefusal`, `SliceWalletRelayQueued`,
    `SliceWalletRelayWorth`.
  - **The simulation** of a plan answers the change's `UserOperationEvent`
    (`simulateSliceWalletRelay`'s `operation`): what EntryPoint counted and
    charged for it.
  - **The state read** answers the account's ETH and EntryPoint deposit
    (`SliceWalletAccountState.funds`) in the same call, outside the digest.
- - `readSliceWalletRelayDataFees({ chainId, client, data })` reads every
    transaction's L1 data fee of a relay plan at once: one Multicall3 call on
    an OP Stack chain, one `eth_call` each on Arbitrum, none on Ethereum.
  - `getSliceWalletRootOperationsProofLevels(leaves)` (`/protocol`, `/server`)
    is the proof depth of one approval over several operations.
  - `SliceWalletBridgeError` is the shape of every bridge's error answer.
  - A key controls the account only while its weight alone reaches the root's
    threshold, in the provider's identity check and the target's owner check
    alike.
  - A co-signed store key's proposal ends before the key does, as Slice's
    co-signer requires.
  - `sponsorSliceWalletAccountChangeOperation` answers null for a paymaster
    stub with no `paymasterVerificationGasLimit`, or whose final paymaster
    data is longer than the stub's.
  - Call data that is Kernel's `executeUserOp` selector alone carries no
    calls: no decoder reads any from it, and Slice's operation policies refuse
    it.
  - A catch-up copy that moves only the copy key and the target's markers
    reads as the change's copy.
- `@slicekit/wallet/server` can work out, with no passkey and no session, what a
  funded account that holds none of an account's keys may send for it on each
  chain, and builds those transactions: a chain's own operation of an account
  change, which the account pays for through its signed fees, with the
  change's catch-up copies the chain lacks before it and the account's
  deployment where it has no code; and, where Slice pays (`sponsored`), those
  copies alone and a one-prompt stop of a recovery request. Nothing here sends: each function takes the account's stored rows
  and one read of a chain.

  - **A one-prompt stop** (from the root and `@slicekit/wallet/server`) is the
    account's batch of the two burns of one recovery request's key and nothing
    else, at no fee, signed once for every chain on a key of its own: the
    root's replayable key under the request's own nonce key
    (`getSliceWalletRecoveryStopNonceKey({ requestKey })`), which nothing else
    of the account is signed on. `buildSliceWalletRecoveryStop`
    (`{ account, gas, request, sequence, signer }`) answers the unsigned
    operation and the hash to sign; `parseSliceWalletRecoveryStop(value)` reads
    a stored or received one, `{ signer, userOperation }`, and answers its
    request, signer and sequence, or throws for anything wider (a third call, a
    cancel, two keys, a key that is no request's, nonce key 0, a fee, gas above
    the relayer's terms); `verifySliceWalletRecoveryStop` (`{ idOrigin, stop }`)
    says whether its signer signed it, with no chain read;
    `resolveSliceWalletRecoveryStopAction` (`{ state, stop }`) says what it
    comes to on one chain: `send`, `ended`, `spent`, `earlier_stop_missing`,
    `signer_without_authority` or `no_code`.
  - **Bounds.** `sliceWalletRelayLimits` holds every bound: a 98,304-byte
    request body, 8 chains and 8 operations a request, and 16 copies a chain's
    plan; what a zero-fee stop is signed with (`signedGas`: 800,000
    verification, 1,000,000 call, 0 pre-verification), while a catch-up copy
    is signed with the gas its own calls take, up to 1,300,000 call and
    800,000 verification; the most an operation
    may ask for (1,600,000 verification, 1,300,000 call, 500,000
    pre-verification); and the gas a transaction executes with at most
    (1,500,000 for a deployment, 2,000,000 for any).
  - **An operation.** `readSliceWalletRelayOperation` reads
    `{ chainIds, signer, userOperation }` from JSON, in the wire shape of a
    target's proof (signed for no chain where its nonce is replayable, for its
    one chain otherwise), or answers null. `parseSliceWalletRelayOperation`
    (`{ account, idOrigin, operation, passkeys, row }`) admits it as one of
    three kinds, each on keys of its own, or names why not
    (`SliceWalletRelayOperationRefusal`):
    - `change`: a chain's own operation of an account change, for exactly one
      chain, on the chain-bound rotation key
      (`isSliceWalletRelayChangeNonce`, `readSliceWalletRelayChangeOperation`),
      deploying nothing or the account itself through the chain's Slice
      Staker, with a paymaster or none;
    - `copy`, with no fee: a change's catch-up copy on the replayable rotation
      key at its index, ending with its target's markers
      (`isSliceWalletRelayCopyNonce`, `readSliceWalletRelayCopyOperation`);
    - `stop`, with no fee: a one-prompt stop (`isSliceWalletRelayStopNonce`,
      `readSliceWalletRelayStopOperation`).

    Never a recovery request's own proposal or execution. Its signer must be a
    passkey the account's rows hold, with that key, and did not remove.
    `getSliceWalletRelayStoredCopies`
    (`{ account, chainIds, entries, idOrigin, row }`) and
    `getSliceWalletRelayStoredStops` (`{ account, entries, idOrigin }`) read
    the account's stored copies and stops, whoever signed them.
  - **A chain.** `getSliceWalletRelayCreation` derives the account's creation,
    its owner and its recovery from the registry's rows.
    `getSliceWalletRelayScope` is what the one read of a chain covers
    (`readSliceWalletAccountState`), and `planSliceWalletRelay` decides from it:
    `current`, the steps to send (its `deploy`, the stored copies it lacks in
    order, then the `operation`), or why nothing is sent there
    (`SliceWalletRelayChainRefusal`). A change's nonce must be where those
    copies leave the chain-bound rotation key, and its signer an owner of the
    chain's root. An account is deployed only with what brings it to the
    stored target, and nothing is deployed for a stop (`no_code`). Where a
    request names no operation for a chain, the first of the account's stored
    stops that has something to do there is sent. Whether a chain is in line
    with the target is read from its state, never from its markers. `listSliceWalletRelaySteps` lists every step a
    request could come to on a chain, and `getSliceWalletRelayOperationFor`
    picks a chain's operation.
  - **Transactions.** `buildSliceWalletRelayTransactions`
    (`{ account, chainId, creation, sender, steps }`) builds each step's
    transaction with its fingerprint, `keccak256(chainId ‖ to ‖ data)`: the
    account's creation to KernelFactory, or EntryPoint's `handleOps` of one
    operation with the sender as its beneficiary. `getSliceWalletRelayGasLimit`
    is the gas one is sent with after its simulation.
  - **Simulation.** `simulateSliceWalletRelay` runs a plan in one
    `eth_simulateV1` and answers `ok` only when every call succeeds and the
    account's state, read after them, shows each step's effect
    (`showsSliceWalletRelayEffect`): a call that succeeds proves nothing by
    itself. A deployment's effect is the account's code, a change's or a
    copy's its `UserOperationEvent` reporting that its calls ran, and a stop's
    the request's key two higher than just before it.
  - **Fees.** `getSliceWalletRelayFees`, `getSliceWalletRelayReplacementFees`,
    `isSliceWalletRelayFeeWithinCaps` and `isSliceWalletRelayCostWithinCeiling`
    hold a chain's fee and cost caps for the sender's own transactions.
- The relayer's chain-facing code (`@slicekit/wallet/server`) sends every
  transaction with the gas a chain takes for its data on Ethereum, and refuses
  what it can't send before any chain is read.

  - **Arbitrum's data gas.** `readSliceWalletRelayDataFee` answers
    `{ feeWei, l1Gas }`: on Arbitrum, `l1Gas` is NodeInterface's gas for the
    transaction's data, which the chain takes out of the gas limit before the
    transaction runs; 0 elsewhere, where `chargesSliceWalletRelayL1Gas` is
    false. `getSliceWalletRelayGasLimit` takes `l1Gas`
    and `getSliceWalletRelayBatchGasLimit` takes `{ l1Gas, userOperations }`:
    that gas and a quarter more go on top of what the transaction executes,
    outside `transactionGas` and `batchGas`.
  - **The dry run.** `dryRunSliceWalletRelayBatch` answers the batch's
    `gasLimit`. Its `readDataFee` answers `{ feeWei, l1Gas }`, read once a run
    where the worth check needs it or the chain takes data gas. It runs the
    batch at most once for each operation.
  - **Admission.** `parseSliceWalletRelayOperation` refuses `gas_above_cap` for
    an operation whose verification and call gas, with EntryPoint's 200,000,
    pass `transactionGas`.
  - **The price.** `getSliceWalletRelayOperationGas` answers null where the
    quoted `fixed + perByte × size` is above the cap on `preVerificationGas`,
    or where the chain's fee caps leave no room to raise the fees to Slice's
    minimum.
  - **A change with markers.** A chain's own operation of a change that ends
    with the stored target's markers is planned only where Kernel's floor is 0
    (`floor_raised`) and its version is above the one the chain is marked with
    once the copies before it ran (`not_above_version`).
  - **Funds and bounds.** `getSliceWalletRelayShortfall` (`{ funds, gas }`) is
    what an account lacks on a chain for an operation's prefund, from the
    state read's `funds`: 0 for one that charges no fee or that a paymaster
    pays for. `getSliceWalletRelayOperationBatchGas` is the gas a
    batch counts an operation for. `sliceWalletRelayLimits` has
    `statusBodyBytes` (8,192), `statusSteps` (7) and `termsBodyBytes` (1,024).
- The SDK provider's `sendCallsOrAuthorizeManagement({ calls, chainId,
  management, onSubmitted })` sends calls as `wallet_sendCalls` does and waits
  for their receipt, calling `onSubmitted` with the operation's hash once the
  person approved it and it is sent, offering `management`, the store-management key the app's signer
  frame holds pending, should they go to the passkey. When Slice ID enables the
  key with that same approval, nothing is sent and it resolves
  `{ authorization }`, the key's authorization; otherwise `{ receipt }`. The
  root signer takes `readManagementOffer` to offer such a key with a user
  operation and throws `SliceWalletManagementOfferAcceptedError` with the key's
  authorization when Slice ID enables it in place of signing;
  `readSliceWalletManagementOfferAuthorization` reads it from an error and its
  causes.

  A root signature request carries the offered key as `managementOffer:
  { signerId }`, the key's signer, which stays the same when its end moves, on an app's user operation only; Slice ID reads the key
  from the app's signer frame and answers with `slice-wallet:ceremony-authorization`
  in place of the signature when it enables it.

  Slice ID enables the key for as long as the person chooses. Where that isn't
  the key's end, it moves the end in the frame first, over the bridge it read
  the key from: `slice-wallet:bridge-set-end` (`SliceWalletBridgeEndRequest`,
  `{ expiresAt, session }`) has the frame save its pending store-management
  key under the policy that ends then and answer with the key's record
  (`parseSliceWalletBridgeEndResponse`), keeping the bridge open for the grant
  proof, which then proves that end alone. The frame moves only the key the
  bridge answered with, while it is still pending, and refuses an end already
  past or after year 9999. Moving the end changes the key's permission id.
  `withSliceWalletManagementEnd(session, expiresAt)` is the same key under
  another end, and `isSliceWalletManagementEndUpdate(session, offered)` says
  whether a session is the offered key with only its end moved; the root
  signer takes an authorization of such a key. `sliceWalletStoreManagementDefaultLifetimeSec`
  (30 days) is the length an app makes the pending key for. All are exported
  from `@slicekit/wallet/protocol`.
- An account's stopped recovery requests are kept as signed operations beside
  its target, and `@slicekit/wallet` (and `@slicekit/wallet/server`) reads,
  verifies and names both forms an entry takes. Keeping the list and sending
  an entry are its host's.

  - **An entry** is exactly one of two forms, told apart by its shape:
    - a **one-prompt stop**, `{ signer, userOperation }`
      (`parseSliceWalletRecoveryStop`), signed once for every chain, which
      anyone can send on any chain that holds its signer as an owner;
    - the **evidence of a fee-paying stop**,
      `{ chainId, signer, userOperation }`: one chain's own operation of a stop
      made as an account change, on the chain-bound rotation key, whose calls
      are only the account's own proposal cancels and recovery-request burns,
      with at least one request's key burned twice. Its fee and gas are not
      judged, and its bytes run only where they were signed for.
      `parseSliceWalletRecoveryStopEvidence(value)` reads one and answers the
      requests it ends, or throws for anything wider (an owner change, an
      install, a marker, a call with value, a cancel of another account's
      proposal, a burn of a key that is no request's, another nonce key, one
      burn alone). `verifySliceWalletRecoveryStopEvidence`
      (`{ evidence, idOrigin }`) says whether its signer signed it, with no
      chain read.
  - `parseSliceWalletRecoveryStopEntry(value)` reads either form
    (`{ form: "stop" | "evidence", … }`) and throws for anything that is
    neither; `verifySliceWalletRecoveryStopEntry` (`{ entry, idOrigin }`)
    verifies it by its form; `serializeSliceWalletRecoveryStopEntry` is the
    plain JSON a registry stores and a request carries.
  - `getSliceWalletRecoveryStopRequests` reads the requests an entry ends from
    its call data alone: each recovery request's key its batch burns at least
    twice. They are what `buildSliceWalletAccountTargetCalls` and
    `getSliceWalletAccountTargetScope` take as `stops`, on a chain that holds
    the entry's signer as an owner: an entry's signature shows only that the
    key written in it signed it.
  - `hashSliceWalletRecoveryStopEntry` names an entry: the operation's hash
    with its signer's credential. Every owner signs the same operation of a
    stop, and each one's entry is its own.
  - `sliceWalletRecoveryStopLimits`: 8 entries for one account, 4,096 bytes of
    call data and 2,048 of signature each.
  - `SliceWalletRecoveryStopRequest` (`{ permissionId, requestKey }`, the key a
    bigint) is the one form of a stopped request every recovery function
    takes. The entries' types are `SliceWalletRecoveryStopEntry` and
    `SliceWalletRecoveryStopEvidence`.
- Add a dedicated `@slicekit/wallet/testing` entrypoint for the shared account-chain
  simulator, the checkout ceremony fixture and `signTestPasskeyApproval`, a
  passkey's packed approval signed with a test P-256 key. Slice ID tests can consume these
  helpers from the published Wallet package without importing monorepo source
  paths. Production entrypoints do not export the test helpers.
- A root approval is a passkey's packed approval of what WeightedValidator
  checks: Kernel's hash with the root's install hash, in the validator's
  domain, without the chain for a message or a replayable operation
  (`getSliceWalletRootApprovalHash`, `getSliceWalletRootOperationApprovalHash`
  and `getSliceWalletRootMessageApprovalHash`, from
  `@slicekit/wallet/protocol`). `encodeSliceWalletPasskeyApproval` packs it and
  `decodeSliceWalletPasskeyApproval` takes it apart, from the same entry;
  `toSliceWalletPasskeyAssertion` reads a viem WebAuthn signature as the
  assertion it packs. Kernel's root validation id is
  `getKernelValidatorValidationId(validator)` (`@slicekit/wallet/kernel`).

  `@slicekit/wallet/server` checks root approvals:

  - `verifySliceWalletRootAuthorization` and
    `verifySliceWalletPermissionAuthorization` check one under the install hash
    the passkey is an owner under: WeightedValidator's on a deployed account,
    the creation's where the account has no code. With `nonce`, the approval
    is an operation's, bound to the chain unless the nonce is replayable;
    without it, a message's.
  - `verifySliceWalletRootSignature`
    (`{ account, chainId, hash, idOrigin, installHash, publicKey, signature }`)
    says whether one passkey made the account's root signature over typed
    data, with no chain read: `hash` is the digest the account is asked about
    and `signature` the root's, out of any ERC-6492 wrapper. It admits only the
    layout the root signs typed data in, and answers false for anything else,
    a signed message included. An account refuses, before asking the passkey,
    to sign typed data whose declared domain Kernel cannot check
    (`"Kernel cannot check a signature of this typed data."`).
  - `readSliceWalletRootSignatureKey` names the passkey of a root's typed-data
    signature a chain took, made at Slice ID's origin on its own page or in its
    dialog another site embeds.
  - `verifySliceWalletWebAuthnAssertion`
    (`{ assertion, challenge, idOrigin, publicKey }`) checks a passkey's
    WebAuthn assertion of a challenge itself, the proof of a discovery or
    unlock challenge.

  A recovery's finish link carries the salt the recovered passkey's root is
  installed under.
- Wallet modules are pinned to reproducible builds: ZeroDev's modules as
  ZeroDev deployed them on every supported chain, and Slice's own contracts from
  this repository's source. Counterfactual account addresses, permission IDs and
  pending enable approvals are derived from those exact addresses.

  - `WebAuthnSigner` is ZeroDev's deployment of kernel-7579-plugins PR #61,
    the Trail of Bits remediation snapshot. `WebAuthnSigner` verifies through Solady's P-256 backends with the
    Daimo verifier as fallback, and refuses public keys off the P-256 curve.
  - `RateLimitPolicy` and `TimestampPolicy` are ZeroDev's deployments of the
    last source published for them (kernel-7579-plugins `00746ff5`). The rate
    limiters of PR #61 read the block timestamp while validating, which bundlers
    refuse (ERC-7562).
  - Those two policies, like ScopedCallPolicy, install a permission id once for
    an account and end a removed id for good. A revoked grant cannot be installed again from an
    approval that was never spent, and nothing replaces a live grant's rules,
    validity window or budget. A permission that has to come back takes a new
    id.
  - `normalizeWalletPolicyDescriptor` refuses a call rule with more than twenty
    parameter rules. ScopedCallPolicy stores a rule in consecutive slots; a
    longer one would leave the storage ERC-7562 associates with the account, and
    bundlers would refuse the grant's operations.
  - Kernel removes a permission's authority even when a module's own cleanup
    fails, so a removed permission can leave configuration behind in
    `WebAuthnSigner`, WeightedSigner and `TimelockPolicy`, which refuse an
    install over what they still hold. That configuration belongs to the removed
    id alone, and a permission that comes back under a new id never meets it.
  - Production admission remains closed wherever the exact runtime hashes
    have not been provisioned and verified. Local generated artifacts and tests
    are not evidence of production deployment.
  - No wallet policy rule may reach the wallet itself:
    `normalizeWalletPolicyDescriptor` refuses a rule whose target is the
    account or any of the wallet's contracts on any chain, or a wildcard rule
    whose selector one of those contracts answers to.

### Patch Changes

- On Anvil, the wallet sends operations to Slice ID's bundler on the local
  registry, as it does on production chains, unless the app names a bundler.
  An app names only Anvil's RPC.
- The dashboard and shop no longer serve `/api/bundler`: Slice ID sends its
  accounts' operations to Slice ID's bundler. `getSliceBundlerApiUrl` is
  removed.
- An app's grant is approved only as its consent shows it:

  - Slice ID's grant ceremony checks the chain's admission for every grant kind,
    store management included, before any passkey prompt
    (`assertSliceWalletAuthorityDeployment`).
  - A rate-limited grant starts when it is asked for.
    `assertWalletPolicyStartsAtApproval(policy, nowSeconds?)` refuses a policy
    whose `validAfter` is more than 15 minutes before now: the SDK's five
    minutes of backdating and ten for the consent. The signer frame applies it
    when a session is created, Slice ID's ceremony when it is approved, and the
    ID registry when a grant is registered. The provider asks the signer frame
    for a key starting no earlier than `getWalletPermissionValidAfter()`, so a
    grant replaced from its stored policy starts when it is replaced.
- A user operation's fees are the ones its bundler suggests
  (`rundler_getUserOperationGasPrice`), as is: what the bundler includes
  without holding the operation, and no more. Where the bundler can't answer,
  they are the chain's with the same buffers: the latest base fee 50% up and
  the node's tip 25% up, none on Arbitrum. `createSliceWalletUserOperationFees`
  gives viem's bundler client these fees, and every Slice wallet bundler
  client and Slice ID flow that prepares an operation uses it. The bundler
  transports answer `rundler_getUserOperationGasPrice` as a read with no
  parameters.
- Show a styled loading card when an embedded ceremony opens. Keep the sign-in
  sheet and its primary action in place while the requested permissions load.
- Each chain's state decides where a passkey's removal stands. WeightedValidator
  keeps a removed owner marked for good and never adds or installs it back
  there. A target names each removed passkey as
  `{ credentialIdHash, publicKey, version }`, and
  `selectSliceWalletAccountTargetRemoved` (`{ chains, removed, retainingVersion? }`)
  keeps an entry until no home chain holds the passkey as an owner; a chain
  that could not be read, or that has no account, keeps it too. Past 16
  entries, the oldest that only chains without the account hold back are
  dropped, never a removal of the version being written; where more than 16
  still remain, it names the chains that hold them (`heldBy`). A provider takes
  a stored credential for a deployed account only while that chain's root
  holds it as an owner, also when the registry can't be reached.
- Show account-paid fee estimates in the account’s display currency when known, with USD for Automatic. Verified Slice Shop checkouts go directly to the passkey, and Faster checkout uses the existing fee allowance. Third-party sites show the ordinary approval ceremony. Store transaction reviews become ready as soon as their calls are verified. A slow price or NFT metadata response does not delay approval.
- Slice's sheet carries its content scale: `sliceSheet` adds the column,
  spacing, identity, type (title 24, subtitle 14, body 14.5, rows 14 at 44px,
  amounts 36) and control (46px, radius 12, 15/600) sizes, the theme defines
  them as `--slice-sheet-*` properties that scale down for phones and short
  windows, with `text-sheet-*` utilities (`sliceSheetTextSizes`) that `cn`
  merges as font sizes. The SDK's host sheets and wallet picker use that scale.

  The connect button is light, like the signed-in pill. Its menu is compact
  (36px items) and lists the app's `items`, then "Your account"; sign-out, the
  account row and Change account live in the account dialog. A green card can
  lead it (see the connect menu cards' changeset). The card's action is a menu
  item, reachable by keyboard.

  `discoverSliceWalletAppLogo` reads icon links anywhere in the document, so
  pages that stream their metadata into `<body>` (Next.js dynamic pages) keep
  their logo.
- Gas is estimated with a passkey approval at the largest size a real one
  has: its client data is a prompt's in a dialog another site embeds
  (`crossOrigin`, with a top origin up to 64 characters long), with the key
  Chrome adds to some assertions. A signed operation is never larger than the
  one its preVerificationGas was estimated for.
- The external wallet sheet (`/ceremony/connect` with `externalOnly=1`) opens in
  Slice ID's frame wherever the page has a wallet (`window.ethereum`, or an
  EIP-6963 announcement), as a wallet's own browser does, since such a browser
  opens no second window. Without a wallet, in a browser that can't prove the
  frame visible (IntersectionObserver v2), the sheet opens in its own window
  from the first tap. Every other ceremony is placed as before.

  Slice ID lets that sheet act in a frame the browser can't prove visible,
  instead of moving it to a window: it approves nothing, since the wallet shows
  and signs the request. It also asks for no passkey capability.
- A payment that turns on Faster checkout no longer shows a full-page sheet
  behind the passkey prompt. `signSliceWalletCheckout` without an `inlineMount`
  opens Slice ID's hosted dialog, not the embedded checkout frame, and keeps it
  hidden until Slice ID reveals it for review, as a root signature does: the
  trusted checkout goes straight to the passkey with nothing behind it.
- A payment that replaces an unconfirmed one offers Faster checkout as any
  other payment does. Where the replaced payment installs this browser's
  pending key, the replacement installs the same key, so whichever of the two
  lands installs it: the key's journal names the payments it replaced at that
  nonce (`install.replaced`), the signer frame's `getCheckoutKey` answers them,
  and the key activates from whichever landed. The passkey always pays a
  replacement: the cart shows what is left of this browser's key without
  offering to hold Buy now.
- A grant's `rateLimit` is described as what it is on chain: a budget for the
  grant's whole life, not a rate per period. Nothing about the option, the
  request or the policy data changes.

  - `rateLimit: { count, intervalSec }` installs ZeroDev's `RateLimitPolicy`
    with that interval, that count and the grant's start. `count` (1 to 100) is
    how many UserOperations the grant can ever run. The first can run as soon
    as the grant is approved, and one more becomes available every
    `intervalSec` after that, counted from the grant's start and not from the
    operation before: one not used yet stays available, and nothing refills
    once `count` have run. An operation whose turn comes after `expiry` never
    runs, so keep `(count - 1) × intervalSec` shorter than the grant's
    lifetime for all of them to become available.
  - `SliceWalletGenericRateLimit`, its two fields and
    `SliceWalletPermissionRequestInput.rateLimit` say so in their comments, and
    `SliceWalletGenericRateLimitPolicy.data` is typed as
    `SliceWalletGenericRateLimit`.
  - The README's examples use intervals their grant's lifetime can hold:
    `{ count: 5, intervalSec: 600 }` for an hour of access, in place of
    `{ count: 5, intervalSec: 3_600 }`, which let two run at most.
  - `createSliceWalletPermissionRequest` refuses a limit outside its bounds
    with "Rate limit must use a count of 1 to 100 operations in total and an
    interval of 60 seconds up to the grant lifetime." (was "Rate limit must
    allow 1 to 100 operations over 60 seconds up to the grant lifetime.").
  - `isSliceWalletRecoveryAuthorityActive`
    (`{ chainId, signerModule, validation, factoryVersion? }`) is exported from
    `@slicekit/wallet/server`: whether Kernel holds a permission as a recovery
    permission, with the guardians' signer and exactly `ScopedCallPolicy` then
    `TimelockPolicy` as its policies. A server that reads an account's
    recovery checks it with the same rule a recovery and its approvals are.
- `getSliceIndexMaxAgeSeconds(chainId)` (`@slicekit/wallet/protocol`) is how
  old Slice's index of a chain may be before it is stale: 3 hours on
  Optimism, 50 minutes on Arbitrum and 30 minutes elsewhere. Until then the
  index is the answer, its negatives included, and readers take the chain
  only once it is stale or can't be reached.

  - The registry's app-permission list (`POST /v1/registry/permissions/list`)
    takes ScopedCallPolicy's state from the index for the whole page in one
    query: a permission it holds removed is revoked, and one it never saw
    installed reads nothing more. The chain is read, in one batch of requests,
    only for Kernel's record of a permission the index holds installed with
    its approved call rules, its signer's key and its other policies.
- A Kernel v4 account built by the SDK asks EntryPoint for its own nonce key
  on every `getNonce()`, though viem 2.58's nonce manager counts up from the
  last key it handed out.
- Chain manifests record the runtime of the Kernel v4 release, ZeroDev's modules
  and Slice's own modules on Ethereum, OP Mainnet, Base and Arbitrum One, with
  the deployment block of each module Slice's index reads. All four chains are
  admitted: generic app grants on each, checkout on Base alone, and store
  management on none.
- Remove unused Merkle-tree and TypeScript-helper dependency declarations without
  changing the SDK APIs or their runtime behavior.
- The local chain (`sliceAnvilChain`, and the wallet's development chain
  manifest) declares its 1-second block time, so clients poll it every half
  second.
- A message signed with a Slice ID account now validates on the account. `personal_sign` returned the root passkey's signature over the message hash itself, which Kernel v4 accepts from no installed validator: `isValidSignature` reverted on a deployed account and ERC-6492 verification failed on an undeployed one, so no app could verify a sign-in or any other signed message.

  - **The signature.** `createSliceWalletCeremonyKernelAccount().signMessage` now signs through the Kernel account, as typed data already did. The passkey signs Kernel's ERC-7739 `PersonalSign` of the message under the account's domain, and the result is the root's envelope: `0x00`, then the passkey's assertion, inside the account's ERC-6492 deployment until the account is deployed.
  - **The ceremony.** Slice ID receives a `typed_data` request whose `source` is the message, shows the message as before and asks for one passkey prompt. The wallet no longer sends the bare `message` request.
  - **Typed data.** `eth_signTypedData_v4` already validated and is unchanged.
- Support explicit operation and store-scoped management policies, and verify attenuation against the signed parent policy without expanding existing consent.

  Expose transport-neutral, policy-checked scoped UserOperation signing and permission account support for non-browser signers. Checkout continues to require the separate weighted co-signer flow.
- Kernel accounts now produce valid signatures for typed data whose struct
  references a type that sorts before it by name, such as an ERC-8395
  `Delegation` with its `AudienceScope` entries. The ERC-7739 signature
  lists the contents' types in the order of the hash the passkey signs, naming
  the contents type explicitly when it is not first, so Kernel's ERC-1271 check
  rebuilds the same hash.
- Add getSliceWalletPasskeyCode to compare 80 bits of a passkey's public-key SHA-256 digest across devices before approving it, as four groups of four Crockford base32 characters.
- Every operation Slice ID prepares asks Slice ID's paymaster first, on every
  chain where it has one, and the account pays its own gas where the paymaster
  refuses: purchases from the Pay sheet, Faster checkout payments Slice ID
  signs, sends, app sign-outs and wallet-access changes. A purchase of a Slice
  product paid in USDC or EURC therefore needs no ETH where Slice ID sponsors
  it. The Kernel passkey transport asks Slice ID's paymaster when a request
  names none.

  `assertSliceWalletPreparedCheckout` and `createSliceWalletTransferIdentity`
  take an operation whose gas a paymaster pays. `reconcileSliceWalletTransferReceipt`
  marks a fee the paymaster paid with `sponsored: true`, and a send's history
  shows no fee for it; a sponsored send needs no ETH for its fee.
- Slice ID's paymaster is asked once per call: its refusal is the answer, so
  the wallet's and Slice ID's paymaster transports make no retries. The wallet
  then sends the operation unsponsored at once; Slice ID shows its network fee
  and asks again.
- Product type registration uses `setProductType(uint256,uint16,string)`, in
  Wallet management permissions too. Commerce encodes the ID as a number.
- Bind registry discovery and credential-registration passkey assertions to their fixed purposes with SHA-256. Clients and verifiers must update together; raw registry challenges are no longer accepted.
- A root signature naming a passkey the ID registry holds removed from the
  account doesn't count, with code or without. Where an account has no code,
  the registry asks itself about the passkeys a root signature carries before
  the chain answers: there the account's creation still installs its first
  root, whatever a later target replaced or removed.

  `readSliceWalletRootSignaturePasskeys(signature)`, exported from
  `@slicekit/wallet/server` and `@slicekit/wallet/protocol`, gives the
  compressed keys of the passkey approvals in a root signature, with or without
  its `TypedDataSign` tail. It checks nothing: a key it names is only one the
  account's root would check.
- `readSliceWalletGrantRevocation` returns `null` for an operation that calls
  anything else between a grant's first uninstall and its signer's uninstall, so
  `assertSliceWalletAppAccountCalls` refuses it. Kernel keeps a permission until
  its signer is removed, and a grant's policy that refuses account message
  signatures is removed first. Calls before a grant's uninstalls or after its
  signer's are unchanged.
- Add `allow-storage-access-by-user-activation` to the sandbox of the Slice ID
  dialog and inline checkout frames. Chromium otherwise rejects the frame's
  Storage Access API calls even where it grants access silently. Slice ID only
  requests access where Chromium grants it without a prompt, to reuse the
  accounts remembered on its own site; the host page's storage is unaffected.
- Slice ID's sheet for an app whose wallet is connected but not signed in offers **Sign out** under the sign-in button, for a Slice ID account and an external wallet alike. The ceremony answers with the new `sign_out_requested` error code, which reads as a rejected request to any caller and is told apart with `isSignOutRequestedError`. `requestSliceIdWalletSession` then ends the app's session and disconnects its wallet before it rejects; `openSliceIdConnect` does the same for a connected external wallet and settles as cancelled.
- An exact wallet call simulation runs the operation with the gas its own
  limits give it: verification and the paymaster's at 64/63, the call and the
  post-op at (64/63)², and 200k for EntryPoint's own work, plus the calldata.
  It refuses limits no supported chain lets a Slice wallet sign. Each balance
  snapshot around it gets 50k per read and 100k for Multicall3, plus the
  calldata. The simulated block's gas limit is the gas its calls ask for, so it
  runs on a chain whose blocks hold less. The simulation RPC admits each call
  only at exactly that gas, and a block gas limit only at exactly its calls'
  total.
- A Slice account's `sendCalls` result carries the transaction's receipt
  (`receipt`), taken from the bundler's user-operation receipt. `useWalletCalls`
  and Slice ID's checkout client use it as it is and read the receipt from the
  chain only when an account client doesn't return one.
- Slice ID uses the connector's configured bundler for passkey and one-tap
  operations.
- When a Slice ID account can't pay a network fee no paymaster covers, Slice ID
  names the currency and network to fund.
- Slice ID sponsors on every hosted chain: Ethereum, Base, OP Mainnet and
  Arbitrum One, whose wallet manifests list sponsored operations. On each of
  them, `getSliceWalletPaymasterUrl(chainId)` returns Slice ID's paymaster,
  the wallet reports `sliceSponsorship: { supported: true }`, and the ID
  registry's paymaster sponsors every operation of a Slice account, whatever it
  calls, through Openfort's paymaster within its sponsorship's limits.

  Slice ID's own pages ask its paymaster on those chains for the operations
  they send through Slice ID's bundler. The pages' paymaster has one URL per
  chain (`/v1/paymaster/:chainId`, whose body must name the same chain), so a
  pause it names for one chain leaves the others sponsored.
- Where Slice ID's own paymaster sponsors nothing (an operation its policy
  refuses, or no provider serving it yet), the wallet and the Slice account
  client send the operation unsponsored, the account paying its own gas. The
  paymaster answers before anything is signed, so the operation is prepared
  again without it. When it says it sponsors nothing on the chain for now
  (`data.retryAfter`), the wallet sends unsponsored without asking until then.
  A paymaster the app names is never dropped this way.

  `withSliceIdSponsorship` runs any preparation with Slice ID's paymaster and
  again without it where it sponsors nothing; `isSliceIdSponsorshipPaused`
  tells whether it said it sponsors nothing on its chain for now.
- Add isSliceWalletAccountTargetBehindChain to tell, from a chain's state, a stored account target behind the one that chain holds, so a change is never built on a rolled-back or withheld row.
- Slice ID verification makes no Slice API call on a warm request.

  - The verify route's body lists `checks`, and its results carry the
    `SliceIdAuthorizationCheckResult`, `SliceIdAuthorizationVerifyRequest`,
    `SliceIdAuthorizationVerifyResponse` and `SliceIdGrantStatus` types.
  - Grant statuses are served stale-while-revalidate. Within
    `revocation.refreshAfterSeconds` (default 30) of the last check, a status is
    served with no call. Past it, the request is answered from the cache while
    one background call refreshes it; concurrent requests share that call. Past
    `revocation.maxAgeSeconds` (default and maximum 60, the bound ERC-8395 §5
    sets on a status cache entry), a request waits for the call, and a failure
    answers 503 as on first use. `statusTtlSeconds` and `jitterSeconds` are
    removed.
  - Background refreshes run in `waitUntil`: a new `waitUntil` option on
    `createVerifier` and `createSliceIdServer` (on Workers, `waitUntil` from
    `cloudflare:workers`), or per request through `verifyRequest(request, {
    waitUntil })` and the handler `protect` returns, `(request, { waitUntil })`.
    `sliceIdAuth` passes the Workers request's `executionCtx.waitUntil`. Without
    one, a refresh runs as a detached promise.
  - `revoked` and `epoch_mismatch` answers are final, and kept until the grant
    expires. `pending` is kept as `valid` is, but never past its grant's
    window, 60 seconds after its `validAfter`; past it, the verifier refuses it
    as `unavailable` until the index reaches the grant's epoch.
  - A smart-account root's accepted proof is kept for the grant's lifetime, and
    holds only while its account's state is unchanged. A new `state` check
    returns the account's state fingerprint (its code hash and ERC-1967
    implementation and, for a Slice Kernel account, its root validation and root
    key), and an accepted `proof` result carries the fingerprint it was accepted
    at, in place of `maxAge`. Refreshes check the fingerprint instead of resending
    the proof, and the verifier drops the proof and sends it again only once the
    fingerprint changes: after a deployment (an ERC-6492 acceptance is then
    checked against the deployed account), an upgrade or a root rotation, even
    without an epoch advance. An account the API cannot fingerprint has its proof
    checked on every refresh. `sliceIdProofMaxAgeSeconds` is removed;
    `caches.delegationProofTtlSeconds` still caps how long a proof is kept.
  - A revocation reaches an active session within the refresh window plus one
    API call after its block is indexed, or after the index falls more than 36
    seconds behind, and any session within `maxAgeSeconds` while the API is
    unreachable.
  - Direct requests signed by a smart account are still checked on each
    request; EOA signatures still recover locally.
  - `@slicekit/wallet/kernel` exports `kernelRootAbi`, Kernel v4's `root()`
    view, which the Slice API reads for account fingerprints.
  - The ID registry checks grants through the verify route, and its session
    verifier refreshes in the request's `waitUntil`.
- Share an explicit Multicall3-enabled Anvil definition and retain Multicall3 deployment metadata in wallet chain manifests, without mutating viem chain singletons.
- Bind execution grants to independent connection scopes. Expose server-side P-256 signing, the shared checkout signer and bundler, and context-bound encryption for explicitly approved hosted execution keys; keep browser keys non-exportable by default. Keep bundler paymaster types runtime-neutral for server consumers.
- Distinguish wallet operation validation failures from unexpected runtime errors
  so checkout handoffs report invalid approvals without disguising service faults.
  Export the validation error from the root, `./frame`, and `./protocol` entries
  as well as `./server`, so browser and server callers can recognize it.
- `getSliceWalletAccountSnapshot(chainId)` gives a deployed Slice account's
  code and ERC-1967 implementation slot on a chain, as the sender checks read
  them, for a reader that knows an address holds one without reading the
  chain. `kernelErc1967ProxyRuntimeCode` is the Kernel proxy's runtime code.
- `wallet_sendCalls` and `eth_sendTransaction` refuse, with code 4100, a call
  to the account itself or to one of the wallet's contracts, before any
  ceremony: no app request changes the account's own configuration. A
  wildcard call rule in an app permission is refused when its selector is any
  function of the wallet's contracts, the newer modules, DelegationVerifier
  and the authorization revocation registry included.
- Inside a wallet app's own browser the `sliceId` connector serves no Slice ID
  account, even on chains that hold Slice Wallet: people there sign in with that
  wallet, and the browser opens no second window. Slice ID then shows the app's
  access and **Continue with wallet**, the picker lists no Slice ID, and the
  wallet helpers stay unavailable, as on a chain Slice ID doesn't serve.

  A wallet app's browser is a page with an injected wallet (`window.ethereum`,
  or an EIP-6963 announcement) whose main pointer is a finger (`(pointer:
  coarse) and (hover: none)`), from `isWalletAppBrowser` in
  `@slicekit/wallet/provider`. Desktop browsers with a wallet extension keep
  Slice ID. The connection adapter's `sliceIdAccounts` now lives on
  `SliceWalletConnectionAdapter`, and `SliceWalletProvider` follows it.
- The wallet's chain definitions carry each chain's block time (Ethereum 12 s,
  OP Mainnet 2 s, Arbitrum One 250 ms, Base 200 ms), so clients built on them
  poll and cache at their chain's pace: Base and Arbitrum every 500 ms, OP
  Mainnet every second, Ethereum every 4 seconds.
- `classifySliceWalletCredentialRow` gives a credential row's status on a chain
  from what the chain holds of its account (`SliceWalletCredentialAccountRead`:
  whether it has code, and whether the row's passkey is an owner of its root),
  so a caller that reads that from elsewhere than the chain classifies rows by
  the same rule. `classifySliceWalletCredentialRows` reads it from the chain,
  in one multicall after checking the client's chain id, and applies it.
- A send counts as refused only when the bundler says so: a server error or a
  generic provider error leaves it pending. The bundler's sender prefund
  precheck reports an account that can't pay the fee.
- A grant replacement that fails after the previous grant was revoked on chain,
  or whose revocation wasn't confirmed, keeps its journal: the next request for
  the grant resumes it instead of asking for it again. Such a failure rejects
  with `SliceWalletGrantRevocationUnconfirmedError` where the revocation's
  outcome is unknown. An identical grant is reused only while the signer frame
  still holds its key. Revoking a grant never used deletes its key and sends no
  operation; if the key can't be deleted, the revocation fails and the grant is
  kept.
- `@slicekit/wallet/protocol` reads Slice's index for a change it expects:
  `decodeSliceIndexCheckpoint` reads Ponder's `latest_checkpoint` (the last
  block the index holds completely, and its timestamp), and
  `waitForSliceIndex` asks one index query until it answers or
  `sliceIndexWaitMs` (4 s) passes, every 150 ms, answering at once when the
  index is already there; the caller then reads the chain once.

  - `verifySliceWalletRootAuthorization`, `verifySliceWalletPermissionAuthorization`
    and `assertSliceWalletRootCredentialControlsAccount` take
    `readIndexedRoot`, a reader of the account's root from Slice's index
    (`SliceWalletIndexedRootReader`), for a caller that holds the index. While
    it answers, its word stands, a replaced root included; the chain is read
    only without it, or where it answers null (stale or unreachable).
  - `getSliceWalletAccountStateWithoutCode` is the state an account without
    code has, digest aside, known without a read; the account target's
    functions take a state without a digest.
  - The recovery runtime's `execute` answers each chain it ran the recovery
    on with the block that holds it (`SliceWalletRecoveryChainInclusion`), for
    a caller whose reads wait for Slice's index to show the recovered root.
  - The registry client's `listCredentialAccounts` takes `afterBlock`, the
    block of the caller's own root change on the chain, which the registry
    waits for its index to reach.
- Chosen from Slice ID's sheet, the external wallet list takes the sheet's place in the same frame, and its Back (or Slice ID in the list) shows the sheet again as the person left it, its height moving back with the sheet's spring, as every Back in Slice ID does; opened on its own, the list has no Back. The sheet hands over with `walletList=1` and the `slice-wallet:ceremony-wallet-list` and `slice-wallet:ceremony-wallet-list-back` messages, the ceremony extension's `walletList` shows the list, and `dialogMotion(dialog).resize(from)` moves a host sheet between contents.
- The wallet chain manifest lists WeightedValidator and the co-signed session
  signer, CosignedSessionSigner, with no runtime recorded on a chain until it
  is deployed there. Chain verification holds only recorded runtimes to the
  chain.

  A chain is admitted only with the runtime of every contract the SDK relies on
  recorded there: Kernel, Slice's Staker, the P-256 verifiers,
  WeightedValidator, ScopedCallPolicy, the ERC-6492 bootstrap factory,
  TimelockPolicy, TimestampPolicy, WebAuthnSigner and WeightedSigner. Generic
  authority also needs RateLimitPolicy and DenySignaturePolicy, checkout
  CosignedSessionSigner, and management CosignedSessionSigner and
  SlicerRegistryHook.

  Each of Slice's modules that log for wallet accounts records the block it was
  deployed at on each chain (`deploymentBlock`, null where it isn't deployed;
  `SliceWalletLoggingContractDeployment`): TimelockPolicy, WeightedValidator,
  WeightedSigner, ScopedCallPolicy, DomainSignaturePolicy,
  GrantSignaturePolicy, SpendingLimitHook, ParentExecutor and GasPolicy. Slice's
  indexer reads their logs from there.
- `createSliceWalletRelayNode` answers an HTTP error (a 429 or a 5xx, whatever
  its body says) and the node's internal error (-32603) as `unreachable`, and
  clears each request's timer once its answer is read.
  `cutSliceWalletRelayBatch` sends an operation a batch already carried
  (`carried`) alone when it is first in line, the rest waiting behind it.
- Every permission with call rules (app grants, store management, checkout and
  recovery) installs them in ScopedCallPolicy (`sliceWalletKernelAddresses.scopedCallPolicy`).
  It holds the rules the SDK already builds: a call with selector zero carries
  no calldata, no rule names the account or delegatecalls, and a rule fits the
  account's associated storage. Permission ids, install data and counterfactual
  addresses follow from its address.
- The bundler and paymaster sender checks take an operation that creates its
  sender through a factory on its factory call, without reading the sender's
  code: the EntryPoint refuses such an operation where the account already
  has code.
- The chain manifest names WeightedValidator at
  `0x7321e0445Caf693e045e03a4583d2Eff1780BebA`, the build whose members are the
  root's owners: it logs them as `OwnerAdded(owner, kernel, weight)` and
  `OwnerRemoved(owner, kernel)`, reads one with `owners(owner, kernel)` (its
  weight, the next owner and whether it was removed), holds at most 256, and
  refuses a configuration or an addition with `EmptyOwners`, `OwnerCannotBeSelf`,
  `ZeroAddressOwner`, `OwnerAlreadyEnabled`, `OwnerWasRemoved` or
  `TooManyOwners`. It names WeightedSigner at
  `0x09dD919844A360F59D6e3d386261C72a7f40F94E`, whose members are a
  permission's signers: `SignerAdded(id, signer, kernel, weight)`,
  `SignerRemoved(id, signer, kernel)`, `signers(signer, id, kernel)` and the
  `EmptySigners`, `SignerCannotBeSelf`, `ZeroAddressSigner` and
  `SignerAlreadyEnabled` errors. A call rule that names `owners` or `signers`
  counts as reaching the wallet's own contracts. Account addresses and recovery
  permission ids follow WeightedValidator's address.
- Hex is taken only as whole bytes. An odd number of digits stands for no bytes: decoding pads it on the left, ABI encoding pads it on the right, and joined to other hex it shifts every digit after it. `personal_sign("0xa68656c6c6f", account)` was shown in Slice ID as the text "hello" under a line break while the passkey signed an envelope of other bytes. What is signed for hex of whole bytes is unchanged.

  - **`personal_sign`.** Data with an odd number of hex digits is refused with `-32602`, "personal_sign data must have an even number of hex digits.", before a ceremony opens.
  - **`eth_signTypedData_v4`.** Typed data with a `bytes` or `bytesN` value, or a domain `salt`, of an odd number of hex digits is refused with `-32602`, "Typed data bytes must have an even number of hex digits.". Hashing padded `bytes` on the left and `bytesN` on the right, so the value signed was not the one shown.
  - **`createSliceWalletCeremonyKernelAccount`.** `signMessage` and `signTypedData` refuse the same inputs before a ceremony opens. A message given as hex is decoded once, and the ceremony's `source` and the Kernel envelope both come from those bytes, so `source.message` is lowercase hex.
  - **The ceremony protocol.** `parseSliceWalletCeremonyRootSignRequest` and `parseSliceWalletCheckoutPrepared` refuse an odd number of hex digits wherever they take hex: the message a request shows, the `bytes` values of typed data and of the envelope, a user operation's `callData`, `factoryData` and `paymasterData`, nonces, hashes and signatures. A value one digit short of a fixed length no longer counts as that length.
- `@slicekit/commerce` and `@slicekit/wallet` depend on zod ~4.6.5, and `@slicekit/id` and `@slicekit/ui` on lucide-react ~1.57.0: the versions the rest of the toolchain resolves, so an app installs one copy of each. The SDK APIs and their runtime behavior are unchanged.
- Updated dependencies:
  - @slicekit/abi@0.2.0

## 0.1.2

### Patch Changes

- Add exact root UserOperation simulation with before/after native/ERC-20 and
  allowance snapshots, standard ERC-721/ERC-1155 transfer decoding, separate
  EntryPoint gas accounting, and failure-tolerant structured data for trusted
  confirmation surfaces.

- Allow paymaster sponsorship for canonical counterfactual Slice ID account
  deployment combined with accepted Slice operations, while rejecting malformed
  factory payloads and arbitrary deployment calls.

## 0.1.1
### Patch Changes



- Remove the Wallet-owned Wagmi integration, consolidate the low-level Wallet protocol into Wallet, and require canonical Kernel deployment-profile identifiers.

## 0.1.0
### Minor Changes



- Upgrade Slice Wallet to Kernel v4 on EntryPoint v0.9 without ZeroDev SDKs.
  
  - `@slicekit/wallet-primitives`: new `@slicekit/wallet-primitives/kernel` entry
    owning the Kernel v4 ABIs and constants, deployment profiles
    (`slice-kernel-v4-ep09-r1`), factory/proxy address derivation, install-package,
    nonce and permission encoding, permission install state, and the
    `InstallPackages` typed data. Permission enable/revocation builders, account
    prediction, recovery init config, and factory validation now encode Kernel v4
    installs; `buildSliceWalletPermissionEnableTypedData` takes `enableNonce` and
    frame sessions/execution descriptors carry `enableNonce`. The
    `@zerodev/permissions` dependency is gone. Adds the ERC-7677 paymaster request
    parser and `sliceKernelConfig` to `@slicekit/wallet-primitives/execution`.
  - `@slicekit/wallet`: Kernel v4 `SmartAccount` implementation with ERC-7739
    signature wrapping and ERC-6492 bootstrap, weighted P-256 and WebAuthn
    modular signers, rewritten recovery/permission accounts, deployment-profile
    aware registration (`factoryVersion`), `allowCdpFallback` for the bundler,
    explicit paymaster upstreams, and no `@zerodev/*` dependencies. Protocol
    builders moved to `@slicekit/wallet-primitives` are no longer exported here.
- Shared-domain ownership refactor for the public Slice repositories.
  
  - `@slicekit/commerce` (new): the commerce domain model previously spread across
    the internal `@slicekit/common` package — types, value sets, pricing math and
    formatting policy, currency/country rules, order status rules, metadata
    schemas, protocol constants, and the product category taxonomy
    (`@slicekit/commerce/categories`).
  - `@slicekit/abi`: new `@slicekit/abi/deployments` entry with chain ids,
    commerce and hook deployment facts, token addresses, wagmi contract configs,
    and hook-manifest lookups generated from canonical JSON inputs.
  - `@slicekit/core`: domain types and helpers now come from `@slicekit/commerce`
    and contract configs from `@slicekit/abi/deployments`; the package no longer
    re-exports them. The API client resolves the Slice API base URL itself.
  - `@slicekit/react`: pagination types come from `@slicekit/commerce`.
  - `@slicekit/wallet-primitives` (renamed from `@slicekit/wallet-protocol`):
    adds app-permission, root/permission authorization, factory validation,
    execution grant, chain policy and allowance primitives.
  - `@slicekit/wallet`: no longer re-exports primitives; import them from
    `@slicekit/wallet-primitives`. The `./policy` subpath is removed.
  - `@slicekit/erc8128`: adds `assertErc8128PrivateKey`.

### Patch Changes

- Updated dependencies:
  - @slicekit/wallet-primitives@0.1.1

## 0.0.2
### Patch Changes

- Updated dependencies:
  - @slicekit/abi@0.1.0
  - @slicekit/erc8128@0.4.1
  - @slicekit/wallet-primitives@0.1.0

## 0.0.1
### Patch Changes



- Consolidate Slice wallet execution and React account-provider APIs under `@slicekit/wallet`.



- Align delegated authentication with the final draft schema and deterministic
  CBOR vectors, including issuer-chain revocation batching, permission policy,
  single-use request requirements, and the clean-break local registry deployment.
- Updated dependencies:
  - @slicekit/abi@0.0.24
  - @slicekit/erc8128@0.4.0
