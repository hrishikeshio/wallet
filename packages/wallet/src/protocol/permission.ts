import { cosignedSessionSignerAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  keccak256,
  pad,
  parseAbi,
  slice,
  zeroAddress
} from "viem"
import { multicall } from "viem/actions"
import { getAction } from "viem/utils"
import { sliceWalletPermit2Address } from "./constants"
import { getSliceWalletCheckoutGrantTermsHash } from "./execution/checkoutLimits"
import { kernelAccountAbi } from "./kernel/abi"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls
} from "./kernel/permission"
import {
  getKernelPermissionInstallState,
  getKernelPermissionKeyState,
  getKernelPermissionKeyStates
} from "./kernel/permissionState"
import { buildKernelInstallTypedData } from "./kernel/typedData"
import {
  encodeSliceWalletWebAuthnSignerData,
  parseSliceWalletUncompressedPublicKey
} from "./p256Server"
import {
  getWalletPermissionId,
  toWalletPermissionHook,
  toWalletPermissionPolicies
} from "./policy"
import type { SliceWalletFrameSession } from "./types/frame"
import type { SliceKernelPermissionData } from "./types/kernel"
import type { BuildSliceWalletPermissionEnableTypedDataParameters } from "./types/permission"

/** What CosignedSessionSigner keeps of a co-signed key: the key and its co-signer. */
export const encodeSliceWalletCosignedSessionSignerData = ({
  coSignerAddress,
  publicKey
}: {
  coSignerAddress: Address
  publicKey: Hex
}) => {
  const { x, y } = parseSliceWalletUncompressedPublicKey(publicKey)
  return encodeAbiParameters(
    [
      { name: "x", type: "uint256" },
      { name: "y", type: "uint256" },
      { name: "coSigner", type: "address" }
    ],
    [x, y, coSignerAddress]
  )
}

/**
 * The co-signer of a checkout or store-management key, which Slice holds and
 * which approves each of the key's operations beside it
 * (CosignedSessionSigner), or null for an app's generic grant, whose key
 * signs alone. Throws for a co-signed kind without one, or a generic grant
 * with one.
 */
export const getSliceWalletSessionCoSigner = ({
  coSignerAddress,
  grantKind
}: Pick<SliceWalletFrameSession, "coSignerAddress" | "grantKind">) => {
  if (grantKind === "generic") {
    if (coSignerAddress !== undefined)
      throw new Error("An app's grant has no co-signer.")
    return null
  }
  if (
    coSignerAddress === undefined ||
    isAddressEqual(coSignerAddress, zeroAddress)
  )
    throw new Error(
      "A checkout or store-management key needs Slice's co-signer."
    )
  return coSignerAddress
}

const createPermissionData = (
  session: SliceWalletFrameSession
): SliceKernelPermissionData => {
  const deployment = resolveSliceWalletDeployment({ chainId: session.chainId })
  if (session.grantKind === "checkout" && session.checkout === undefined) {
    throw new Error("Checkout wallet session is missing its terms.")
  }
  const checkout =
    session.grantKind === "checkout" ? session.checkout : undefined
  const coSignerAddress = getSliceWalletSessionCoSigner(session)
  const signer =
    coSignerAddress !== null
      ? {
          address: deployment.manifest.contracts.cosignedSessionSigner.address,
          data: encodeSliceWalletCosignedSessionSignerData({
            coSignerAddress,
            publicKey: session.publicKey
          })
        }
      : {
          address: deployment.manifest.contracts.webAuthnSigner.address,
          data: encodeSliceWalletWebAuthnSignerData({
            credentialIdHash: keccak256(session.publicKey),
            publicKey: session.publicKey
          })
        }
  // A browser's key commits to the account's terms it was made under.
  const termsHash =
    checkout === undefined
      ? null
      : getSliceWalletCheckoutGrantTermsHash(checkout)
  const hook = toWalletPermissionHook(session.policy)
  return {
    id: getWalletPermissionId(session.policy, session.signerId),
    policies: toWalletPermissionPolicies(session.policy).map((policy) =>
      termsHash !== null && policy.kind === "timestamp"
        ? { ...policy, data: concat([policy.data, termsHash]) }
        : policy
    ),
    signer,
    ...(hook === undefined ? {} : { hook })
  }
}

export const buildSliceWalletPermissionEnableTypedData = async ({
  address,
  client,
  enableNonce,
  session
}: BuildSliceWalletPermissionEnableTypedDataParameters) => {
  const permission = createPermissionData(session)
  const installNonce =
    enableNonce ??
    (
      await getKernelPermissionInstallState({
        account: address,
        client,
        permission
      })
    ).installNonce
  return buildKernelInstallTypedData({
    account: address,
    chainId: session.chainId,
    nonce: installNonce,
    packages: getKernelPermissionInstalls(permission)
  })
}

const permit2LockdownAbi = parseAbi([
  "struct TokenSpenderPair { address token; address spender; }",
  "function lockdown(TokenSpenderPair[] approvals)"
])

/**
 * Permit2's `lockdown` of every allowance an app grant's rules let its key
 * set, each token and spender: an allowance outlives an uninstall until it
 * expires, so ending the grant sets them to zero. None for a grant that sets
 * no Permit2 allowance.
 */
const encodePermit2AllowanceLockdownCalls = (
  session: SliceWalletFrameSession
) => {
  const addressAt = (
    rule: SliceWalletFrameSession["policy"]["calls"][number],
    offset: number
  ) => {
    const value = rule.parameterRules.find(
      (parameter) => parameter.offset === offset
    )?.params[0]
    if (value === undefined)
      throw new Error("A Permit2 allowance rule names its token and spender.")
    return slice(value, 12)
  }
  const approvals = session.policy.calls
    .filter((rule) => isAddressEqual(rule.target, sliceWalletPermit2Address))
    .map((rule) => ({
      spender: addressAt(rule, 32),
      token: addressAt(rule, 0)
    }))
  return approvals.length === 0
    ? []
    : [
        {
          data: encodeFunctionData({
            abi: permit2LockdownAbi,
            args: [approvals],
            functionName: "lockdown"
          }),
          to: sliceWalletPermit2Address as Address,
          value: 0n
        }
      ]
}

/**
 * The calls that end a session's permission on a chain that holds it: its
 * uninstall, then Permit2's lockdown of the allowances its key may have set.
 */
const encodePermissionEndCalls = (
  account: Address,
  session: SliceWalletFrameSession,
  permission: SliceKernelPermissionData
) => [
  ...encodeKernelPermissionUninstallCalls(account, permission),
  ...encodePermit2AllowanceLockdownCalls(session)
]

/**
 * The calls that uninstall a session's permission, for one the chain is
 * known to hold: no read. A call for a permission the chain doesn't hold
 * reverts its batch. An app grant's Permit2 allowances are set to zero with
 * it.
 */
export const encodeSliceWalletPermissionUninstallCalls = (
  session: SliceWalletFrameSession
) =>
  encodePermissionEndCalls(
    session.account,
    session,
    createPermissionData(session)
  )

export const buildSliceWalletPermissionUninstallCalls = async ({
  account,
  client,
  session
}: {
  account: Address
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  session: SliceWalletFrameSession
}) => {
  const permission = createPermissionData(session)
  const state = await getKernelPermissionInstallState({
    account,
    client,
    permission
  })
  return {
    calls: state.installed
      ? encodePermissionEndCalls(account, session, permission)
      : [],
    permissionId: permission.id
  }
}

/**
 * A session's execution key as its account holds it (at `blockNumber` when
 * given). A key enabled lazily is `enableable` while the approval signed for
 * `enableNonce` is unspent; one installed without an approval, as a payment
 * installs a checkout key, is `removed` once it is no longer installed.
 */
export const getSliceWalletExecutionKeyState = ({
  blockNumber,
  client,
  enableNonce,
  session
}: {
  blockNumber?: bigint
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  enableNonce?: bigint
  session: SliceWalletFrameSession
}) =>
  getKernelPermissionKeyState({
    account: session.account,
    ...(blockNumber === undefined ? {} : { blockNumber }),
    client,
    ...(enableNonce === undefined ? {} : { enableNonce }),
    permission: createPermissionData(session)
  })

/**
 * Several execution keys of one account, read together at one block (the
 * latest, or `blockNumber`): one code read and one multicall, each key as
 * `getSliceWalletExecutionKeyState` reads it.
 */
export const getSliceWalletExecutionKeyStates = async ({
  blockNumber,
  client,
  keys
}: {
  blockNumber?: bigint
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  keys: readonly { enableNonce?: bigint; session: SliceWalletFrameSession }[]
}) => {
  const [first] = keys
  if (first === undefined) return []
  if (
    keys.some(
      ({ session }) =>
        !isAddressEqual(session.account, first.session.account) ||
        session.chainId !== first.session.chainId
    )
  )
    throw new Error("Execution keys read together must share one account.")
  return getKernelPermissionKeyStates({
    account: first.session.account,
    ...(blockNumber === undefined ? {} : { blockNumber }),
    client,
    keys: keys.map(({ enableNonce, session }) => ({
      ...(enableNonce === undefined ? {} : { enableNonce }),
      permission: createPermissionData(session)
    }))
  })
}

const buildInstallNonceCheckpoint = ({
  account,
  installNonce
}: {
  account: Address
  installNonce: bigint
}) => ({
  data: encodeFunctionData({
    abi: kernelAccountAbi,
    args: [0n, installNonce + 1n],
    functionName: "setNonce"
  }),
  to: account,
  value: 0n
})

/**
 * How one permission is revoked from the account's state (at `blockNumber`
 * when given): uninstalled when installed, and its enable approval burned by
 * the install-nonce checkpoint while the approval is still unspent. `calls`
 * revokes it alone; `alternatives` are what an operation revoking several
 * permissions may use for it (see `areSliceWalletPermissionRevocationCalls`).
 * A permission the account installed itself (`enableNonce` absent), as every
 * Faster checkout key is, has no approval: it is revoked once uninstalled,
 * and never needs the checkpoint.
 */
export const buildSliceWalletPermissionRevocationCalls = async ({
  account,
  blockNumber,
  client,
  enableNonce,
  session
}: {
  account: Address
  blockNumber?: bigint
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  enableNonce?: bigint
  session: SliceWalletFrameSession
}) => {
  const permission = createPermissionData(session)
  const state = await getKernelPermissionKeyState({
    account,
    ...(blockNumber === undefined ? {} : { blockNumber }),
    client,
    ...(enableNonce === undefined ? {} : { enableNonce }),
    permission
  })
  const installed = state.status === "installed"
  const checkpoint = buildInstallNonceCheckpoint({
    account,
    installNonce: state.installNonce
  })
  // An app grant's Permit2 allowances end with it, set to zero in the same
  // operation.
  const uninstall = encodePermissionEndCalls(account, session, permission)
  const alternatives = {
    checkpoint: [checkpoint],
    uninstall
  } as const
  if (
    enableNonce !== undefined &&
    !installed &&
    state.installNonce < enableNonce
  ) {
    throw new Error(
      "Kernel permission enable nonce is ahead of the account install nonce."
    )
  }
  // An install through the approval spends it; a root install doesn't. A
  // permission the account installed itself has none to spend.
  const approvalSpent =
    enableNonce === undefined || state.installNonce > enableNonce
  const revoked = state.status === "removed"
  return {
    alternatives,
    calls: revoked ? [] : installed ? uninstall : [checkpoint],
    installed,
    /**
     * The checkpoint must burn its still unspent approval, even once it is
     * uninstalled; it is shared by every permission of the account.
     */
    needsCheckpoint: !approvalSpent,
    permissionId: permission.id,
    revoked
  }
}

const matchesCallsAt = (
  calls: readonly { data?: Hex; to: Address; value?: bigint }[],
  offset: number,
  expected: readonly { data: Hex; to: Address; value: bigint }[]
) =>
  expected.length > 0 &&
  expected.length <= calls.length - offset &&
  expected.every((call, index) => {
    const received = calls[offset + index]
    return (
      received !== undefined &&
      isAddressEqual(received.to, call.to) &&
      received.data?.toLowerCase() === call.data.toLowerCase() &&
      (received.value ?? 0n) === call.value
    )
  })

/**
 * Whether one operation's calls are exactly revocations of these permissions
 * of one account, each read from the state before the operation: in the
 * listed order, each permission's uninstall calls, the account's
 * install-nonce checkpoint before it, or both; and the checkpoint once more
 * after them all. The checkpoint is shared: it burns every approval still
 * unspent, so a permission never installed may rely on one anywhere in the
 * operation, as one installed by the root does after its uninstall. Only the
 * account's state after the operation shows that each is revoked.
 */
export const areSliceWalletPermissionRevocationCalls = ({
  calls,
  revocations
}: {
  calls: readonly { data?: Hex; to: Address; value?: bigint }[]
  revocations: readonly Pick<
    Awaited<ReturnType<typeof buildSliceWalletPermissionRevocationCalls>>,
    "alternatives"
  >[]
}) => {
  const checkpoint = revocations[0]?.alternatives.checkpoint
  if (
    checkpoint === undefined ||
    revocations.some(
      ({ alternatives }) =>
        alternatives.checkpoint.length !== checkpoint.length ||
        !matchesCallsAt(alternatives.checkpoint, 0, checkpoint)
    )
  )
    return false
  let offset = 0
  let checkpoints = 0
  let uncovered = false
  const takeCheckpoint = () => {
    if (!matchesCallsAt(calls, offset, checkpoint)) return false
    offset += checkpoint.length
    checkpoints += 1
    return true
  }
  for (const { alternatives } of revocations) {
    const burned = takeCheckpoint()
    const uninstalled = matchesCallsAt(calls, offset, alternatives.uninstall)
    if (uninstalled) offset += alternatives.uninstall.length
    if (!burned && !uninstalled) uncovered = true
  }
  takeCheckpoint()
  return offset === calls.length && (!uncovered || checkpoints > 0)
}

const encodePermissionInstallCall = (
  account: Address,
  permission: SliceKernelPermissionData
) => ({
  data: encodeKernelInstallPackagesCall(
    getKernelPermissionInstalls(permission)
  ),
  to: account,
  value: 0n
})

/** The exact account call that installs one session's permission, of any grant kind. */
export const encodeSliceWalletPermissionInstallCall = (
  session: SliceWalletFrameSession
) => encodePermissionInstallCall(session.account, createPermissionData(session))

/** The exact account call that installs one checked checkout permission. */
export const encodeSliceWalletCheckoutPermissionInstallCall = (
  session: SliceWalletFrameSession
) => {
  if (session.grantKind !== "checkout")
    throw new Error("Expected a checkout permission.")
  return encodeSliceWalletPermissionInstallCall(session)
}

/**
 * Whether a decoded account call is exactly this session's canonical install:
 * a zero-value self-call whose calldata commits to every policy, including a
 * checkout limits commitment, and to the signer.
 */
export const isSliceWalletPermissionInstallCall = ({
  call,
  session
}: {
  call: { data?: Hex; to: Address; value?: bigint }
  session: SliceWalletFrameSession
}) => {
  const expected = encodeSliceWalletPermissionInstallCall(session)
  return (
    isAddressEqual(call.to, expected.to) &&
    (call.data ?? "0x").toLowerCase() === expected.data.toLowerCase() &&
    (call.value ?? 0n) === expected.value
  )
}

export const buildSliceWalletPermissionInstallCalls = async ({
  account,
  client,
  session
}: {
  account: Address
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  session: SliceWalletFrameSession
}) => {
  const permission = createPermissionData(session)
  const state = await getKernelPermissionInstallState({
    account,
    client,
    permission
  })
  return {
    calls: state.installed
      ? []
      : [encodePermissionInstallCall(account, permission)],
    permissionId: permission.id
  }
}

/** Check all checkout modules and the exact signer coordinates together at one block. */
export const isSliceWalletCheckoutPermissionInstalled = async ({
  blockNumber,
  client,
  session
}: {
  blockNumber?: bigint
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  session: SliceWalletFrameSession
}) => {
  if (session.grantKind !== "checkout" || session.checkout === undefined)
    throw new Error("Expected a checkout permission.")
  const permission = createPermissionData(session)
  const [callPolicy, timestampPolicy, signer] =
    getKernelPermissionInstalls(permission)
  if (
    callPolicy === undefined ||
    timestampPolicy === undefined ||
    signer === undefined
  )
    throw new Error("The checkout permission modules are unavailable.")
  const moduleRead = (install: typeof callPolicy) => ({
    abi: kernelAccountAbi,
    address: session.account,
    args: [install.moduleType, install.module, permission.id] as const,
    functionName: "isModuleInstalled" as const
  })
  const [callInstalled, timestampInstalled, signerInstalled, stored] =
    await getAction(
      client,
      multicall,
      "multicall"
    )({
      allowFailure: false,
      ...(blockNumber === undefined ? {} : { blockNumber }),
      contracts: [
        moduleRead(callPolicy),
        moduleRead(timestampPolicy),
        moduleRead(signer),
        {
          abi: cosignedSessionSignerAbi,
          address: signer.module,
          args: [
            pad(permission.id, { dir: "right", size: 32 }),
            session.account
          ],
          functionName: "configuration"
        }
      ]
    })
  const coordinates = parseSliceWalletUncompressedPublicKey(session.publicKey)
  return (
    callInstalled &&
    timestampInstalled &&
    signerInstalled &&
    stored[3] &&
    stored[0] === coordinates.x &&
    stored[1] === coordinates.y &&
    isAddressEqual(
      stored[2],
      getSliceWalletSessionCoSigner(session) ?? zeroAddress
    )
  )
}
