import {
  iEntryPointAbi,
  timelockPolicyAbi,
  weightedEcdsaSignerAbi
} from "@slicekit/abi/wallet"
import type {
  ContractFunctionParameters,
  ContractFunctionReturnType,
  Hex
} from "viem"
import {
  type Address,
  getAbiItem,
  isAddressEqual,
  pad,
  zeroAddress
} from "viem"
import type { SliceWalletRecoveryGuardians } from "../protocol/index"
import {
  getSliceWalletRecoveryPermissionGenerations,
  sliceRecoveryTimelockDelaySec,
  sliceRecoveryTimelockExpirationSec,
  sliceWalletTimelockPolicyAddress
} from "../protocol/index"
import {
  getKernelPermissionValidationId,
  kernelEntryPoint,
  kernelValidationInfoAbi,
  splitKernelNonce
} from "../protocol/kernel"
import { sliceWalletRecoveryProposalStatuses } from "../protocol/recoveryAbi"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import { isSliceWalletRecoveryAuthorityActive } from "../recoveryAuthority"
import type {
  SliceWalletRecoveryChain,
  SliceWalletRecoveryConfig,
  SliceWalletRecoveryStanding
} from "../types/recoveryRuntime"

/** The views one recovery state read calls, each from its contract's ABI. */
const recoveryStateAbi = [
  getAbiItem({ abi: timelockPolicyAbi, name: "timelockConfig" }),
  getAbiItem({ abi: weightedEcdsaSignerAbi, name: "configurationEpoch" }),
  getAbiItem({ abi: weightedEcdsaSignerAbi, name: "guardian" }),
  getAbiItem({ abi: weightedEcdsaSignerAbi, name: "weightedStorage" }),
  getAbiItem({ abi: iEntryPointAbi, name: "getNonce" }),
  ...kernelValidationInfoAbi
] as const

/** Module storage may remain initialized after Kernel revokes a permission. */
const hasRecoveryAuthority = (
  validation: ContractFunctionReturnType<
    typeof kernelValidationInfoAbi,
    "view",
    "validationInfo"
  >,
  chain: Pick<SliceWalletRecoveryChain, "chain" | "signerModule">
) => {
  return isSliceWalletRecoveryAuthorityActive({
    chainId: chain.chain.id,
    signerModule: chain.signerModule,
    validation
  })
}

/**
 * How many nonce keys a new request reads on every chain. One unused is all
 * it needs, and a permission has 65,535: several only spare a second read
 * for an account that has gone through many recoveries.
 */
export const sliceWalletRecoveryRequestKeyCandidates = 4

/**
 * Candidate nonce keys for a new recovery request: distinct, 1 to 65,535,
 * from fresh randomness. Random rather than counted up, so two requests
 * prepared apart (another guardian's, another browser's, an abandoned one
 * of this browser's) almost never share a key: the same key would give them
 * the same nonces, and the first to land on a chain would shut the other
 * out there. Randomness only spreads the keys. What makes one usable is the
 * read: `selectSliceWalletRecoveryRequestKey` takes a candidate only when
 * every chain shows it unused.
 */
export const drawSliceWalletRecoveryRequestKeys = (
  count = sliceWalletRecoveryRequestKeyCandidates
) => {
  const keys = new Set<bigint>()
  // Zero and repeats are redrawn: a handful of rounds at the very most.
  for (let round = 0; keys.size < count && round < 16; round += 1)
    for (const value of crypto.getRandomValues(new Uint16Array(count)))
      if (value !== 0 && keys.size < count) keys.add(BigInt(value))
  if (keys.size < count)
    throw new Error("No fresh recovery request key could be drawn.")
  return [...keys]
}

/**
 * The first candidate whose sequence reads 0 on every chain, each chain's
 * `requestKeySequences` in the candidates' order; null when every candidate
 * was used somewhere. A key at 0 everywhere puts the request's proposal at
 * sequence 0 and its execution at 1 on all of them.
 */
export const selectSliceWalletRecoveryRequestKey = ({
  candidates,
  chains
}: {
  candidates: readonly bigint[]
  /** The chains that hold the same recovery permission: one key's sequences. */
  chains: readonly { requestKeySequences: readonly bigint[] }[]
}) =>
  candidates.find((_key, index) =>
    chains.every(({ requestKeySequences }) => requestKeySequences[index] === 0n)
  ) ?? null

/** The standard timelock a Slice ID recovery permission is installed with. */
const isStandardTimelock = (config: SliceWalletRecoveryConfig) =>
  config.delaySec === sliceRecoveryTimelockDelaySec &&
  config.expirationSec === sliceRecoveryTimelockExpirationSec &&
  isAddressEqual(config.guardian, zeroAddress)

/**
 * Where a recovery by `expectedGuardians` stands on one chain, from one
 * bounded read of its current state; no persisted state mirror, no log.
 *
 * The recovery permission's id names its generation (which setup of these
 * guardians it is), and nothing lists a Kernel account's permissions: so
 * the read asks about every generation at once and keeps the one Kernel
 * holds with exactly these guardians and the standard timelock. For that
 * one it also answers where each of `requestKeys` stands.
 *
 * - `recoverable`: these guardians recover the account here. An account
 *   without code is, when its creation installs them (generation 0).
 * - `other-recovery`: the account is there, and its recovery isn't these
 *   guardians (other ones, or none).
 * - `created-otherwise`: no code, and its creation installs another
 *   recovery: deploying it would not let these guardians in.
 * - `creation-unknown`: no code, and nothing at hand tells how the account
 *   was created, so it can't be deployed from here.
 */
export const readSliceWalletRecoveryContext = async ({
  account,
  chain,
  createdWithRecovery,
  deployed,
  expectedGuardians,
  factoryVersion,
  requestKeys
}: {
  account: Address
  chain: Pick<
    SliceWalletRecoveryChain,
    "chain" | "publicClient" | "signerModule"
  >
  /** The account's creation installs these guardians; null when unknown. */
  createdWithRecovery: boolean | null
  deployed: boolean
  expectedGuardians: SliceWalletRecoveryGuardians
  factoryVersion: string
  /** Candidate nonce keys of a new request (`drawSliceWalletRecoveryRequestKeys`). */
  requestKeys: readonly bigint[]
}): Promise<SliceWalletRecoveryStanding> => {
  const permissions = getSliceWalletRecoveryPermissionGenerations({
    chainId: chain.chain.id,
    factoryVersion,
    recoveryGuardians: expectedGuardians
  })
  if (!deployed) {
    const [creation] = permissions
    return createdWithRecovery === null
      ? { kind: "creation-unknown" }
      : !createdWithRecovery || creation === undefined
        ? { kind: "created-otherwise" }
        : {
            deployed: false,
            epoch: 1n,
            generation: 0,
            kind: "recoverable",
            permissionId: creation.id,
            requestKeySequences: requestKeys.map(() => 0n)
          }
  }
  // Each generation's calls, one after the other: four fixed reads, then
  // the request keys, then the guardians.
  const perGeneration =
    4 + requestKeys.length + expectedGuardians.guardians.length
  const keysOf = (permissionId: Hex) =>
    requestKeys.map((requestKey) =>
      getSliceWalletRecoveryNonceKey({ permissionId, requestKey })
    )
  const contracts: ContractFunctionParameters<typeof recoveryStateAbi>[] =
    permissions.flatMap(({ id: permissionId }) => {
      const id = pad(permissionId, { dir: "right", size: 32 })
      return [
        {
          address: sliceWalletTimelockPolicyAddress,
          abi: recoveryStateAbi,
          functionName: "timelockConfig",
          args: [id, account]
        },
        {
          address: chain.signerModule,
          abi: recoveryStateAbi,
          functionName: "configurationEpoch",
          args: [id, account]
        },
        {
          address: chain.signerModule,
          abi: recoveryStateAbi,
          functionName: "weightedStorage",
          args: [id, account]
        },
        {
          address: account,
          abi: recoveryStateAbi,
          functionName: "validationInfo",
          args: [getKernelPermissionValidationId(permissionId)]
        },
        ...keysOf(permissionId).map(
          (key) =>
            ({
              address: kernelEntryPoint.address,
              abi: recoveryStateAbi,
              functionName: "getNonce",
              args: [account, key]
            }) as const
        ),
        ...expectedGuardians.guardians.map(
          ({ address }) =>
            ({
              address: chain.signerModule,
              abi: recoveryStateAbi,
              functionName: "guardian",
              args: [address, id, account]
            }) as const
        )
      ]
    })
  const values = await chain.publicClient.multicall({
    allowFailure: false,
    batchSize: 0,
    contracts
  })
  for (const [generation, { id: permissionId }] of permissions.entries()) {
    // Viem has decoded these results against their descriptors. The request
    // keys' and guardians' calls widen the array type; each generation's
    // first four positions have fixed ABIs.
    const at = generation * perGeneration
    const config = values[at] as ContractFunctionReturnType<
      typeof recoveryStateAbi,
      "view",
      "timelockConfig"
    >
    const epoch = values[at + 1] as bigint
    const weights = values[at + 2] as ContractFunctionReturnType<
      typeof recoveryStateAbi,
      "view",
      "weightedStorage"
    >
    const validation = values[at + 3] as ContractFunctionReturnType<
      typeof kernelValidationInfoAbi,
      "view",
      "validationInfo"
    >
    // Module storage may remain initialized after Kernel revokes a
    // permission: only one Kernel still holds counts.
    if (
      !config[3] ||
      !hasRecoveryAuthority(validation, chain) ||
      !isStandardTimelock({
        delaySec: Number(config[0]),
        expirationSec: Number(config[1]),
        guardian: config[2],
        initialized: config[3]
      })
    )
      continue
    const keys = keysOf(permissionId)
    const nonces = values.slice(at + 4, at + 4 + keys.length) as bigint[]
    const members = values.slice(
      at + 4 + keys.length,
      at + perGeneration
    ) as readonly ContractFunctionReturnType<
      typeof recoveryStateAbi,
      "view",
      "guardian"
    >[]
    // Check the complete linked list, not just the expected guardians'
    // weights: an extra or cyclic guardian must not disappear from the
    // comparison.
    const list = new Map(
      expectedGuardians.guardians.map(({ address, weight }, index) => {
        const actual = members[index]
        return [
          address.toLowerCase(),
          { expected: weight, weight: actual?.[0], next: actual?.[1] }
        ]
      })
    )
    const seen = new Set<string>()
    let current = weights[2]
    let total = 0
    while (!isAddressEqual(current, account)) {
      const address = current.toLowerCase()
      const guardian = list.get(address)
      if (
        seen.has(address) ||
        guardian?.weight !== guardian?.expected ||
        guardian?.next === undefined
      )
        break
      seen.add(address)
      total += guardian.weight
      current = guardian.next
    }
    if (
      !isAddressEqual(current, account) ||
      seen.size !== list.size ||
      total !== weights[0] ||
      weights[1] !== expectedGuardians.threshold
    )
      continue
    return {
      deployed: true,
      epoch,
      generation,
      kind: "recoverable",
      permissionId,
      requestKeySequences: nonces.map((nonce, index) => {
        const { key, sequence } = splitKernelNonce(nonce)
        if (key !== keys[index])
          throw new Error("EntryPoint returned another key's nonce.")
        return sequence
      })
    }
  }
  return { kind: "other-recovery" }
}

/**
 * Proposal validity, signer epoch and where the request's own key stands,
 * from the same bounded RPC read. `nonce` is the proposal's: its execution's.
 */
export const readSliceWalletRecoveryRequestContext = async ({
  account,
  chain,
  callData,
  nonce,
  permissionId
}: {
  account: Address
  chain: SliceWalletRecoveryChain
  callData: Hex
  nonce: bigint
  /** The request's recovery permission, as installed on this chain. */
  permissionId: Hex
}) => {
  const id = pad(permissionId, { dir: "right", size: 32 })
  const { key } = splitKernelNonce(nonce)
  const [proposalRead, nonceRead, epochRead, validationRead] =
    await chain.publicClient.multicall({
      allowFailure: true,
      batchSize: 0,
      contracts: [
        {
          address: sliceWalletTimelockPolicyAddress,
          abi: timelockPolicyAbi,
          functionName: "getProposal",
          args: [account, callData, nonce, id, account]
        },
        {
          address: kernelEntryPoint.address,
          abi: iEntryPointAbi,
          functionName: "getNonce",
          args: [account, key]
        },
        {
          address: chain.signerModule,
          abi: weightedEcdsaSignerAbi,
          functionName: "configurationEpoch",
          args: [id, account]
        },
        {
          address: account,
          abi: kernelValidationInfoAbi,
          functionName: "validationInfo",
          args: [getKernelPermissionValidationId(permissionId)]
        }
      ] as const
    })
  if (
    proposalRead.status !== "success" ||
    nonceRead.status !== "success" ||
    epochRead.status !== "success"
  )
    throw new Error("The recovery request context could not be read.")
  // An undeployed account has no validation view. A failed view on an existing
  // account is unavailable evidence, rather than proof that it was revoked.
  if (validationRead.status !== "success" && (await chain.readDeployed()))
    throw new Error("The recovery permission authority could not be read.")
  const proposal = proposalRead.result
  const currentNonce = nonceRead.result
  const epoch = epochRead.result
  if (currentNonce >> 64n !== key)
    throw new Error("EntryPoint returned another key's nonce.")
  const status = sliceWalletRecoveryProposalStatuses[proposal[0]]
  if (status === undefined)
    throw new Error(`Unknown recovery proposal status: ${proposal[0]}.`)
  return {
    active:
      validationRead.status === "success" &&
      hasRecoveryAuthority(validationRead.result, chain),
    epoch,
    sequence: currentNonce & ((1n << 64n) - 1n),
    proposal: { status, validAfter: proposal[1], validUntil: proposal[2] }
  }
}
