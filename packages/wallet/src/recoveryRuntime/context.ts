import {
  iEntryPointAbi,
  timelockPolicyAbi,
  weightedSignerAbi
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
  getSliceWalletRecoveryConfigurationHash,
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
  getAbiItem({ abi: weightedSignerAbi, name: "configurationHash" }),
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
 * holds with exactly these guardians and the standard timelock. Exactly
 * these guardians: WeightedSigner's configuration hash for the id is the
 * keccak of the install data, which only the same guardians, weights,
 * threshold and generation give. For that one it also answers where each
 * of `requestKeys` stands.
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
  const configurationOf = (generation: number) =>
    getSliceWalletRecoveryConfigurationHash({
      generation,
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
            generation: 0,
            kind: "recoverable",
            permissionId: creation.id,
            requestKeySequences: requestKeys.map(() => 0n)
          }
  }
  // Each generation's calls, one after the other: three fixed reads, then
  // the request keys.
  const perGeneration = 3 + requestKeys.length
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
          functionName: "configurationHash",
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
    // keys' calls widen the array type; each generation's first three
    // positions have fixed ABIs.
    const at = generation * perGeneration
    const config = values[at] as ContractFunctionReturnType<
      typeof recoveryStateAbi,
      "view",
      "timelockConfig"
    >
    const configuration = values[at + 1] as Hex
    const validation = values[at + 2] as ContractFunctionReturnType<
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
      }) ||
      configuration.toLowerCase() !== configurationOf(generation).toLowerCase()
    )
      continue
    const keys = keysOf(permissionId)
    const nonces = values.slice(at + 3, at + perGeneration) as bigint[]
    return {
      deployed: true,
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
 * Proposal validity, the guardians' configuration hash and where the
 * request's own key stands, from the same bounded RPC read. `nonce` is the
 * proposal's: its execution's.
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
  const [proposalRead, nonceRead, configurationRead, validationRead] =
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
          abi: weightedSignerAbi,
          functionName: "configurationHash",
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
    configurationRead.status !== "success"
  )
    throw new Error("The recovery request context could not be read.")
  // An undeployed account has no validation view. A failed view on an existing
  // account is unavailable evidence, rather than proof that it was revoked.
  if (validationRead.status !== "success" && (await chain.readDeployed()))
    throw new Error("The recovery permission authority could not be read.")
  const proposal = proposalRead.result
  const currentNonce = nonceRead.result
  const configuration = configurationRead.result
  if (currentNonce >> 64n !== key)
    throw new Error("EntryPoint returned another key's nonce.")
  const status = sliceWalletRecoveryProposalStatuses[proposal[0]]
  if (status === undefined)
    throw new Error(`Unknown recovery proposal status: ${proposal[0]}.`)
  return {
    active:
      validationRead.status === "success" &&
      hasRecoveryAuthority(validationRead.result, chain),
    configuration,
    sequence: currentNonce & ((1n << 64n) - 1n),
    proposal: { status, validAfter: proposal[1], validUntil: proposal[2] }
  }
}
