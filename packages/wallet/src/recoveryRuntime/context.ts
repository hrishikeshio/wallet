import type {
  ContractFunctionParameters,
  ContractFunctionReturnType,
  Hex
} from "viem"
import { type Address, isAddressEqual, pad } from "viem"
import type { SliceWalletRecoveryGuardians } from "../protocol/index"
import {
  sliceWalletTimelockPolicyAddress,
  weightedEcdsaSignerAbi
} from "../protocol/index"
import {
  getKernelPermissionValidationId,
  kernelEntryPoint,
  kernelEntryPointNonceAbi,
  kernelValidationInfoAbi,
  splitKernelNonce
} from "../protocol/kernel"
import {
  sliceWalletRecoveryProposalStatuses,
  sliceWalletTimelockPolicyAbi,
  sliceWalletTimelockPolicyConfigAbi
} from "../protocol/recoveryAbi"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import { isSliceWalletRecoveryAuthorityActive } from "../recoveryAuthority"
import type { SliceWalletRecoveryChain } from "../types/recoveryRuntime"

const recoveryStateAbi = [
  ...sliceWalletTimelockPolicyConfigAbi,
  ...weightedEcdsaSignerAbi,
  ...kernelEntryPointNonceAbi,
  ...kernelValidationInfoAbi
] as const

/** Module storage may remain initialized after Kernel revokes a permission. */
const hasRecoveryAuthority = (
  validation: ContractFunctionReturnType<
    typeof kernelValidationInfoAbi,
    "view",
    "validationInfo"
  >,
  chain: SliceWalletRecoveryChain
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
  chains: readonly { requestKeySequences: readonly bigint[] }[]
}) =>
  candidates.find((_key, index) =>
    chains.every(({ requestKeySequences }) => requestKeySequences[index] === 0n)
  ) ?? null

/**
 * One bounded state read per deployed chain; no persisted state mirror. It
 * reads where each of `requestKeys` stands for the recovery permission, in
 * the same multicall. An account without code has run nothing: every key
 * stands at 0 there.
 */
export const readSliceWalletRecoveryContext = async ({
  account,
  chain,
  deployed,
  expectedGuardians,
  createdWithRecovery,
  requestKeys
}: {
  account: Address
  chain: SliceWalletRecoveryChain
  deployed: boolean
  expectedGuardians: SliceWalletRecoveryGuardians
  createdWithRecovery: boolean
  /** Candidate nonce keys of a new request (`drawSliceWalletRecoveryRequestKeys`). */
  requestKeys: readonly bigint[]
}) => {
  if (!deployed)
    return {
      chain,
      config: await chain.readConfig(false),
      epoch: 1n,
      requestKeySequences: requestKeys.map(() => 0n),
      guardians: createdWithRecovery ? expectedGuardians : null
    }
  const id = pad(chain.permissionId, { dir: "right", size: 32 })
  const keys = requestKeys.map((requestKey) =>
    getSliceWalletRecoveryNonceKey({
      permissionId: chain.permissionId,
      requestKey
    })
  )
  const contracts: ContractFunctionParameters<typeof recoveryStateAbi>[] = [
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
      args: [getKernelPermissionValidationId(chain.permissionId)]
    },
    ...keys.map(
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
  const values = await chain.publicClient.multicall({
    allowFailure: false,
    batchSize: 0,
    contracts
  })
  // Viem has decoded these results against their descriptors. The request
  // keys' and guardians' calls widen the array type; the first four
  // positions have fixed ABIs.
  const config = values[0] as ContractFunctionReturnType<
    typeof recoveryStateAbi,
    "view",
    "timelockConfig"
  >
  const epoch = values[1] as bigint
  const weights = values[2] as ContractFunctionReturnType<
    typeof recoveryStateAbi,
    "view",
    "weightedStorage"
  >
  const validation = values[3] as ContractFunctionReturnType<
    typeof kernelValidationInfoAbi,
    "view",
    "validationInfo"
  >
  const nonces = values.slice(4, 4 + keys.length) as readonly bigint[]
  const members = values.slice(
    4 + keys.length
  ) as readonly ContractFunctionReturnType<
    typeof recoveryStateAbi,
    "view",
    "guardian"
  >[]
  const requestKeySequences = nonces.map((nonce, index) => {
    const { key, sequence } = splitKernelNonce(nonce)
    if (key !== keys[index])
      throw new Error("EntryPoint returned another key's nonce.")
    return sequence
  })
  // Check the complete linked list, not just the expected guardians' weights:
  // an extra or cyclic guardian must not disappear from the comparison.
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
  const same =
    isAddressEqual(current, account) &&
    seen.size === list.size &&
    total === weights[0] &&
    weights[1] === expectedGuardians.threshold
  return {
    chain,
    config: {
      delaySec: Number(config[0]),
      expirationSec: Number(config[1]),
      guardian: config[2],
      initialized: config[3] && hasRecoveryAuthority(validation, chain)
    },
    epoch,
    requestKeySequences,
    guardians: same ? expectedGuardians : null
  }
}

/**
 * Proposal validity, signer epoch and where the request's own key stands,
 * from the same bounded RPC read. `nonce` is the proposal's: its execution's.
 */
export const readSliceWalletRecoveryRequestContext = async ({
  account,
  chain,
  callData,
  nonce
}: {
  account: Address
  chain: SliceWalletRecoveryChain
  callData: Hex
  nonce: bigint
}) => {
  const id = pad(chain.permissionId, { dir: "right", size: 32 })
  const { key } = splitKernelNonce(nonce)
  const [proposalRead, nonceRead, epochRead, validationRead] =
    await chain.publicClient.multicall({
      allowFailure: true,
      batchSize: 0,
      contracts: [
        {
          address: sliceWalletTimelockPolicyAddress,
          abi: sliceWalletTimelockPolicyAbi,
          functionName: "getProposal",
          args: [account, callData, nonce, id, account]
        },
        {
          address: kernelEntryPoint.address,
          abi: kernelEntryPointNonceAbi,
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
          args: [getKernelPermissionValidationId(chain.permissionId)]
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
