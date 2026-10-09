import {
  type Address,
  decodeFunctionData,
  encodeFunctionData,
  getAbiItem,
  getAddress,
  type Hex,
  isAddressEqual,
  size,
  slice,
  zeroAddress
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { getLogs, getTransaction } from "viem/actions"
import { getAction } from "viem/utils"
import { encodeSliceWalletRootValidatorData } from "../protocol/accountPrediction"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import {
  decodeKernelStakerFactoryArgs,
  getKernelFactoryArgs,
  kernelEntryPoint,
  kernelFactoryAbi,
  kernelModuleType,
  predictKernelAddress,
  resolveSliceWalletDeployment,
  sliceWalletDeploymentProfiles
} from "../protocol/kernel"
import type { SliceWalletRegisteredRootCredential } from "../protocol/types/account"
import type { SliceKernelInstall } from "../protocol/types/kernel"
import type { SliceWalletPublicClient } from "../types/account"
import type { SliceWalletAccountCreation } from "../types/rotation"

/**
 * The KernelFactory call that creates the account with its first passkey
 * and the recovery it was created with. It derives the account's address
 * on every chain, so it is checked against it.
 */
export const getSliceWalletAccountCreation = ({
  account,
  chainId,
  credential,
  factoryVersion,
  index,
  initConfig = []
}: {
  account?: Address
  chainId: number
  /** The passkey the account was created with. */
  credential: SliceWalletRegisteredRootCredential
  factoryVersion?: string
  index: bigint
  initConfig?: readonly SliceKernelInstall[]
}): SliceWalletAccountCreation => {
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  const packages: readonly SliceKernelInstall[] = [
    {
      internalData: "0x",
      module: deployment.rootValidator,
      moduleData: encodeSliceWalletRootValidatorData(credential),
      moduleType: kernelModuleType.validator
    },
    ...initConfig
  ]
  const derived = predictKernelAddress({
    factory: deployment.factory,
    implementation: deployment.implementation,
    nonce: index,
    packages
  })
  if (account !== undefined && !isAddressEqual(derived, account)) {
    throw new Error("The account's creation does not derive its address.")
  }
  return {
    account: getAddress(derived),
    ...getKernelFactoryArgs({
      factory: deployment.factory,
      nonce: index,
      packages
    })
  }
}

/** Raised for a creation that isn't the canonical deployment of its account. */
export class SliceWalletAccountCreationError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SliceWalletAccountCreationError"
  }
}

/**
 * Refuses a creation unless it is exactly KernelFactory's `deploy` on this
 * chain, for a Slice account whose root is the WebAuthn root validator, and
 * derives the account it names. A log, cached or rebuilt, is not trusted:
 * whoever sends this call signs it with their own key.
 */
export const assertSliceWalletAccountCreation = ({
  account,
  chainId,
  creation
}: {
  /** The account the log belongs to. */
  account: Address
  chainId: number
  creation: SliceWalletAccountCreation
}) => {
  if (!isAddressEqual(creation.account, account)) {
    throw new SliceWalletAccountCreationError(
      "The creation names another account."
    )
  }
  const deployments = sliceWalletDeploymentProfiles.flatMap((profile) => {
    try {
      return [
        resolveSliceWalletDeployment({ chainId, factoryVersion: profile.id })
      ]
    } catch {
      return []
    }
  })
  const deployment = deployments.find((candidate) =>
    isAddressEqual(candidate.factory, creation.factory)
  )
  if (deployment === undefined) {
    throw new SliceWalletAccountCreationError(
      `The creation does not call Slice's KernelFactory on chain ${chainId}.`
    )
  }
  let packages: Parameters<typeof predictKernelAddress>[0]["packages"]
  let index: bigint
  try {
    const decoded = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: creation.factoryData
    })
    if (decoded.functionName !== "deploy") throw new Error("Not deploy.")
    ;[packages, index] = decoded.args
    // The exact encoding: nothing appended to the call.
    if (
      encodeFunctionData({
        abi: kernelFactoryAbi,
        args: decoded.args,
        functionName: "deploy"
      }).toLowerCase() !== creation.factoryData.toLowerCase()
    )
      throw new Error("Not canonical.")
  } catch {
    throw new SliceWalletAccountCreationError(
      "The creation is not KernelFactory's deploy call."
    )
  }
  const root = packages[0]
  if (
    root === undefined ||
    root.moduleType !== kernelModuleType.validator ||
    root.internalData !== "0x" ||
    !isAddressEqual(root.module, deployment.rootValidator)
  ) {
    throw new SliceWalletAccountCreationError(
      "The creation's root is not Slice's WebAuthn root validator."
    )
  }
  const derived = predictKernelAddress({
    factory: deployment.factory,
    implementation: deployment.implementation,
    nonce: index,
    packages
  })
  if (!isAddressEqual(derived, account)) {
    throw new SliceWalletAccountCreationError(
      "The creation does not derive the account."
    )
  }
}

const accountDeployedEvent = getAbiItem({
  abi: entryPoint09Abi,
  name: "AccountDeployed"
})
const kernelDeployedEvent = {
  anonymous: false,
  inputs: [{ indexed: true, name: "kernel", type: "address" }],
  name: "KernelDeployed",
  type: "event"
} as const

/**
 * The KernelFactory calls a transaction made: its own call to the factory,
 * or the factory call in a `handleOps` operation's initCode, direct or
 * through Slice's Staker.
 */
const readFactoryCalls = ({
  input,
  staker,
  to
}: {
  input: Hex
  staker: Address | null
  to: Address | null
}): SliceWalletAccountCreation[] => {
  const calls: SliceWalletAccountCreation[] = []
  const add = (factory: Address, factoryData: Hex) =>
    calls.push({ account: zeroAddress, factory, factoryData })
  if (to !== null) add(to, input)
  try {
    const decoded = decodeFunctionData({ abi: entryPoint09Abi, data: input })
    if (decoded.functionName !== "handleOps") return calls
    for (const op of decoded.args[0]) {
      if (size(op.initCode) <= 20) continue
      const factory = getAddress(slice(op.initCode, 0, 20))
      const factoryData = slice(op.initCode, 20)
      const unwrapped =
        staker === null
          ? null
          : decodeKernelStakerFactoryArgs({ factory, factoryData, staker })
      if (unwrapped === null) add(factory, factoryData)
      else add(unwrapped.factory, unwrapped.factoryData)
    }
  } catch {
    // Not a handleOps call: only its own call can be the factory's.
  }
  return calls
}

/**
 * How a deployed account was created, read from chain data alone: the
 * transaction that deployed it (an EntryPoint deployment or a direct
 * KernelFactory call) holds its creation, checked by deriving the account
 * from it. Null when the account has no deployment here.
 */
/**
 * Where the account was deployed on a chain: an EntryPoint deployment or a
 * direct KernelFactory call, each at most one log. Null without code there.
 */
export const findSliceWalletAccountDeployment = async ({
  account,
  client,
  factory = sliceWalletKernelAddresses.factory
}: {
  account: Address
  client: SliceWalletPublicClient
  factory?: Address
}) => {
  const [viaEntryPoint, direct] = await Promise.all([
    getAction(
      client,
      getLogs,
      "getLogs"
    )({
      address: kernelEntryPoint.address,
      args: { sender: account },
      event: accountDeployedEvent,
      fromBlock: "earliest",
      toBlock: "latest"
    }),
    getAction(
      client,
      getLogs,
      "getLogs"
    )({
      address: factory,
      args: { kernel: account },
      event: kernelDeployedEvent,
      fromBlock: "earliest",
      toBlock: "latest"
    })
  ])
  const [log] = [...viaEntryPoint, ...direct]
  return log?.transactionHash == null || log.blockNumber == null
    ? null
    : { blockNumber: log.blockNumber, transactionHash: log.transactionHash }
}

export const findSliceWalletAccountCreation = async ({
  account,
  chainId,
  client
}: {
  account: Address
  chainId: number
  client: SliceWalletPublicClient
}): Promise<SliceWalletAccountCreation | null> => {
  const deployment = resolveSliceWalletDeployment({ chainId })
  const deployed = await findSliceWalletAccountDeployment({
    account,
    client,
    factory: deployment.factory
  })
  if (deployed === null) return null
  const transaction = await getAction(
    client,
    getTransaction,
    "getTransaction"
  )({ hash: deployed.transactionHash })
  for (const call of readFactoryCalls({
    input: transaction.input,
    staker: deployment.staker,
    to: transaction.to
  })) {
    const creation = { ...call, account: getAddress(account) }
    try {
      assertSliceWalletAccountCreation({ account, chainId, creation })
      return creation
    } catch {
      // Another account's deployment in the same transaction.
    }
  }
  return null
}
