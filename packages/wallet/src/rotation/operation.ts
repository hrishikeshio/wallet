import {
  type Address,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  getAddress,
  type Hex,
  isAddressEqual
} from "viem"
import {
  entryPoint09Abi,
  getUserOperationHash,
  type UserOperation
} from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "../executionSafety"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import { isSliceWalletRip7212Available } from "../p256"
import { sliceWalletDevelopmentChainIds } from "../protocol/chains"
import {
  decodeKernelNonce,
  getKernelChainAgnosticUserOperationHash,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  kernelEntryPoint,
  kernelValidationMode,
  kernelValidationType
} from "../protocol/kernel"
import type { SliceKernelCall } from "../protocol/types/kernel"
import type {
  SliceWalletReplayableOperationGroup,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationAuthority,
  SliceWalletRotationEntry,
  SliceWalletRotationGas
} from "../types/rotation"

/**
 * The EntryPoint key a replayable change is signed on: the root's dedicated
 * replayable key, or the permission's. Each chain keeps its own sequence.
 */
export const getSliceWalletRotationNonceKey = (
  authority: SliceWalletRotationAuthority
) =>
  authority.kind === "root"
    ? getKernelReplayableRootNonceKey()
    : getKernelPermissionNonceKey({
        permissionId: authority.permissionId,
        replayable: true
      })

/**
 * An account change's call data: the atomic batch of its calls, for a
 * replayable nonce.
 */
export const encodeSliceWalletChangeCallData = ({
  calls,
  nonce
}: {
  calls: readonly SliceKernelCall[]
  nonce: bigint
}) => {
  const { validationMode } = decodeKernelNonce(nonce)
  if (validationMode !== kernelValidationMode.replayable)
    throw new Error("A change needs a replayable nonce.")
  if (calls.length === 0) throw new Error("A change needs a call.")
  return encodeKernelCalls(calls)
}

/** A nonempty Kernel execution on a dedicated account-change nonce. */
export const isSliceWalletChangeCallData = ({
  callData,
  nonce
}: {
  callData: Hex
  nonce: bigint
}) => {
  try {
    return (
      decodeKernelNonce(nonce).validationMode ===
        kernelValidationMode.replayable &&
      decodeKernelCalls(callData).length > 0
    )
  } catch {
    return false
  }
}

/**
 * The EntryPoint keys an entry burns: its calls to EntryPoint's
 * `incrementNonce`, which advance the account's own sequence on that key
 * without an operation (a stopped recovery request's signed operations die
 * so).
 */
export const getSliceWalletRotationEntryBurns = (
  entry: Pick<SliceWalletRotationEntry, "callData">
): bigint[] => {
  let calls: ReturnType<typeof decodeKernelCalls>
  try {
    calls = decodeKernelCalls(entry.callData)
  } catch {
    return []
  }
  return calls.flatMap((call) => {
    if (!isAddressEqual(call.to, kernelEntryPoint.address)) return []
    try {
      const decoded = decodeFunctionData({
        abi: entryPoint09Abi,
        data: call.data ?? "0x"
      })
      return decoded.functionName === "incrementNonce" ? [decoded.args[0]] : []
    } catch {
      return []
    }
  })
}

/**
 * The names an operation's group goes by: Ethereum's, every rollup's, local
 * development's, and `all` for an operation that charges the account nothing
 * (a recovery's), which fits every chain.
 */
export const sliceWalletRotationGroups = [
  "l1",
  "rollup",
  "development",
  "all"
] as const

/**
 * The group a chain's operation is shared with. Gas fields are part of the
 * signed hash, so chains share an operation only where one set of fees and
 * limits suits them all: Ethereum apart, every rollup together. Local
 * development chains are a group of their own, so no signature ever spans
 * a development chain and a production one. The number of groups, and of
 * signatures, stays the same however many chains there are.
 */
export const getSliceWalletRotationGroup = (chainId: number) =>
  (sliceWalletDevelopmentChainIds as readonly number[]).includes(chainId)
    ? "development"
    : chainId === 1
      ? "l1"
      : "rollup"

/**
 * One environment's chains only: a replayable signature is valid wherever
 * the account exists at its nonce, so a change is never prepared for
 * development and production chains together.
 */
const assertOneEnvironment = (chainIds: readonly number[]) => {
  const development = chainIds.map((chainId) =>
    (sliceWalletDevelopmentChainIds as readonly number[]).includes(chainId)
  )
  if (development.includes(true) && development.includes(false)) {
    throw new Error("A change can't span development and production chains.")
  }
}

/** Chains by group, in the order their first chain comes. */
export const groupSliceWalletRotationChains = (
  chainIds: readonly number[],
  groupOf: (chainId: number) => string = getSliceWalletRotationGroup
) => {
  const groups = new Map<string, number[]>()
  for (const chainId of chainIds) {
    const group = groupOf(chainId)
    const members = groups.get(group) ?? []
    if (!members.includes(chainId)) members.push(chainId)
    groups.set(group, members)
  }
  return [...groups].map(([group, members]) => ({ chainIds: members, group }))
}

const max = (values: readonly bigint[]) =>
  values.reduce((left, right) => (right > left ? right : left), 0n)

/**
 * One set of gas fields for a group: each limit and fee at the highest any
 * of its chains needs. EntryPoint charges what was used at
 * min(maxFeePerGas, basefee + priority), so a chain needing less pays less;
 * only its prefund grows.
 */
export const combineSliceWalletRotationGas = (
  gas: readonly SliceWalletRotationGas[]
): SliceWalletRotationGas => {
  if (gas.length === 0) throw new Error("A group needs at least one chain.")
  return {
    callGasLimit: max(gas.map(({ callGasLimit }) => callGasLimit)),
    maxFeePerGas: max(gas.map(({ maxFeePerGas }) => maxFeePerGas)),
    maxPriorityFeePerGas: max(
      gas.map(({ maxPriorityFeePerGas }) => maxPriorityFeePerGas)
    ),
    preVerificationGas: max(
      gas.map(({ preVerificationGas }) => preVerificationGas)
    ),
    verificationGasLimit: max(
      gas.map(({ verificationGasLimit }) => verificationGasLimit)
    )
  }
}

/** The most an operation can take from the account's deposit or balance. */
export const getSliceWalletReplayablePrefund = (gas: SliceWalletRotationGas) =>
  (gas.callGasLimit + gas.verificationGasLimit + gas.preVerificationGas) *
  gas.maxFeePerGas

export const toSliceWalletReplayableViemUserOperation = (
  userOperation: SliceWalletReplayableUserOperation
): UserOperation<"0.9"> => ({
  callData: userOperation.callData,
  callGasLimit: userOperation.callGasLimit,
  maxFeePerGas: userOperation.maxFeePerGas,
  maxPriorityFeePerGas: userOperation.maxPriorityFeePerGas,
  nonce: userOperation.nonce,
  preVerificationGas: userOperation.preVerificationGas,
  sender: userOperation.sender,
  signature: userOperation.signature,
  verificationGasLimit: userOperation.verificationGasLimit
})

/** The EntryPoint's own (chain-bound) hash: what receipts and events name. */
export const getSliceWalletReplayableEntryPointHash = ({
  chainId,
  userOperation
}: {
  chainId: number
  userOperation: SliceWalletReplayableUserOperation
}) =>
  getUserOperationHash({
    chainId,
    entryPointAddress: kernelEntryPoint.address,
    entryPointVersion: "0.9",
    userOperation: toSliceWalletReplayableViemUserOperation(userOperation)
  })

/** Refuses anything but a replayable root or permission operation. */
export const assertSliceWalletReplayableUserOperation = (
  userOperation: SliceWalletReplayableUserOperation
) => {
  const { validationMode, validationType } = decodeKernelNonce(
    userOperation.nonce
  )
  // Replayable alone: an enable-mode operation would install modules inline.
  if (
    validationMode !== kernelValidationMode.replayable ||
    (validationType !== kernelValidationType.root &&
      validationType !== kernelValidationType.permission)
  ) {
    throw new Error(
      "A rotation must use a replayable root or permission nonce."
    )
  }
  const extra = userOperation as Record<string, unknown>
  if (
    [
      "factory",
      "factoryData",
      "initCode",
      "paymaster",
      "paymasterAndData"
    ].some((field) => extra[field] !== undefined)
  ) {
    throw new Error(
      "A replayable operation never deploys or names a paymaster: those bytes differ by chain."
    )
  }
}

/** The chain-agnostic hash Kernel checks for a replayable operation. */
export const getSliceWalletReplayableOperationHash = (
  userOperation: SliceWalletReplayableUserOperation
) => {
  assertSliceWalletReplayableUserOperation(userOperation)
  return getKernelChainAgnosticUserOperationHash({
    entryPointAddress: kernelEntryPoint.address,
    userOperation: toSliceWalletReplayableViemUserOperation({
      ...userOperation,
      signature: "0x"
    })
  })
}

/**
 * The operations a change needs: one per group, with the same nonce and
 * callData, and gas suiting every chain of its group. Each group's `hash` is
 * what its signers sign, once.
 */
export const prepareSliceWalletReplayableOperationGroups = ({
  account,
  callData,
  chainGas,
  groupOf = getSliceWalletRotationGroup,
  nonce
}: {
  account: Address
  callData: Hex
  /** Each chain's own estimate; the group takes the highest of each field. */
  chainGas: readonly { chainId: number; gas: SliceWalletRotationGas }[]
  groupOf?: (chainId: number) => string
  nonce: bigint
}): SliceWalletReplayableOperationGroup[] => {
  assertOneEnvironment(chainGas.map(({ chainId }) => chainId))
  return groupSliceWalletRotationChains(
    chainGas.map(({ chainId }) => chainId),
    groupOf
  ).map(({ chainIds, group }) => {
    const gas = combineSliceWalletRotationGas(
      chainGas
        .filter(({ chainId }) => chainIds.includes(chainId))
        .map(({ gas }) => gas)
    )
    const userOperation: SliceWalletReplayableUserOperation = {
      ...gas,
      callData,
      nonce,
      sender: getAddress(account),
      signature: "0x"
    }
    // Every chain of the group must accept the shared gas.
    for (const chainId of chainIds)
      assertSliceWalletExecutionSafety({ chainId, userOperation })
    return {
      chainIds,
      group,
      hash: getSliceWalletReplayableOperationHash(userOperation),
      userOperation
    }
  })
}

/**
 * The signed change. `signatures` holds each group's operation signature,
 * keyed by group, as Kernel's validation reads it.
 */
export const createSliceWalletRotationEntry = ({
  groups,
  signatures
}: {
  groups: readonly SliceWalletReplayableOperationGroup[]
  signatures: ReadonlyMap<string, Hex>
}): SliceWalletRotationEntry => {
  const [first] = groups
  if (first === undefined) throw new Error("A change needs an operation.")
  const operations = groups.map(({ group, userOperation }) => {
    if (
      userOperation.nonce !== first.userOperation.nonce ||
      userOperation.callData !== first.userOperation.callData ||
      !isAddressEqual(userOperation.sender, first.userOperation.sender)
    ) {
      throw new Error(
        "A change's operations must share sender, nonce and calls."
      )
    }
    const signature = signatures.get(group)
    if (signature === undefined || signature === "0x") {
      throw new Error(`The ${group} operation is not signed.`)
    }
    return { group, userOperation: { ...userOperation, signature } }
  })
  return {
    callData: first.userOperation.callData,
    nonce: first.userOperation.nonce,
    operations
  }
}

const webAuthnAssertionParameters = [
  { name: "authenticatorData", type: "bytes" },
  { name: "clientDataJSON", type: "string" },
  { name: "responseTypeLocation", type: "uint256" },
  { name: "r", type: "uint256" },
  { name: "s", type: "uint256" },
  { name: "usePrecompiled", type: "bool" }
] as const

/** A canonical WebAuthn assertion with another verifier choice; else null. */
const withWebAuthnVerifier = (signature: Hex, usePrecompiled: boolean) => {
  try {
    const decoded = decodeAbiParameters(webAuthnAssertionParameters, signature)
    if (
      encodeAbiParameters(
        webAuthnAssertionParameters,
        decoded
      ).toLowerCase() !== signature.toLowerCase()
    )
      return null
    const [authenticatorData, clientDataJSON, location, r, s] = decoded
    return encodeAbiParameters(webAuthnAssertionParameters, [
      authenticatorData,
      clientDataJSON,
      location,
      r,
      s,
      usePrecompiled
    ])
  } catch {
    return null
  }
}

/**
 * A passkey signature for the chain it is sent on. Whether the P-256
 * precompile verifies it is part of the encoding, not of the signed hash, so
 * one assertion serves chains with and without it. A WebAuthn root
 * signature, or a permission signature whose signer part is a WebAuthn
 * assertion, is re-encoded; any other signature is returned as it is.
 */
export const adaptSliceWalletReplayableSignature = ({
  chainId,
  signature
}: {
  chainId: number
  signature: Hex
}): Hex => {
  const usePrecompiled = isSliceWalletRip7212Available(chainId)
  const root = withWebAuthnVerifier(signature, usePrecompiled)
  if (root !== null) return root
  try {
    const [signatures] = decodeAbiParameters(
      [{ name: "signatures", type: "bytes[]" }],
      signature
    )
    if (
      encodeAbiParameters(
        [{ name: "signatures", type: "bytes[]" }],
        [signatures]
      ).toLowerCase() !== signature.toLowerCase()
    )
      return signature
    const signer = signatures.at(-1)
    const adapted =
      signer === undefined ? null : withWebAuthnVerifier(signer, usePrecompiled)
    return adapted === null
      ? signature
      : encodeAbiParameters(
          [{ name: "signatures", type: "bytes[]" }],
          [[...signatures.slice(0, -1), adapted]]
        )
  } catch {
    return signature
  }
}

/**
 * The entry's operation for a chain, signed for it; null when unsigned there.
 * Its group's operation, or else one that charges the account nothing (a
 * recovery operation): with no fee to suit, it fits every chain, whatever
 * group it was signed or read back under.
 */
export const getSliceWalletRotationOperation = ({
  chainId,
  entry,
  groupOf = getSliceWalletRotationGroup
}: {
  chainId: number
  entry: SliceWalletRotationEntry
  groupOf?: (chainId: number) => string
}): SliceWalletReplayableUserOperation | null => {
  const group = groupOf(chainId)
  const operation =
    entry.operations.find((candidate) => candidate.group === group) ??
    entry.operations.find(
      ({ userOperation }) => userOperation.maxFeePerGas === 0n
    )
  if (operation === undefined) return null
  return {
    ...operation.userOperation,
    signature: adaptSliceWalletReplayableSignature({
      chainId,
      signature: operation.userOperation.signature
    })
  }
}
