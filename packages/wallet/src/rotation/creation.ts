import {
  type Address,
  decodeFunctionData,
  encodeFunctionData,
  getAddress,
  isAddressEqual
} from "viem"
import { encodeSliceWalletRootValidatorData } from "../protocol/accountPrediction"
import {
  getKernelFactoryArgs,
  kernelFactoryAbi,
  kernelModuleType,
  predictKernelAddress,
  resolveSliceWalletDeployment,
  sliceWalletDeploymentProfiles
} from "../protocol/kernel"
import { buildRecoveryPermissionInitConfig } from "../protocol/recovery"
import type { SliceWalletRegisteredRootCredential } from "../protocol/types/account"
import type { SliceKernelInstall } from "../protocol/types/kernel"
import type { SliceWalletRegistryCredential } from "../types/registry"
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
 * chain, for a Slice account whose root is Slice's root validator
 * (WeightedValidator), and derives the account it names. A creation read
 * from storage, a link or a registry answer is not trusted: whoever sends
 * this call signs it with their own key.
 */
export const assertSliceWalletAccountCreation = ({
  account,
  chainId,
  creation
}: {
  /** The account the creation must derive. */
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
      "The creation's root is not Slice's root validator."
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

/**
 * How the account was created, from the ID registry's rows of its passkeys
 * and with no chain read: the row of the passkey it was created with holds
 * its key, index and the guardians it was created with. No row is trusted:
 * each is tried, and only a creation that derives the account's own address
 * (`assertSliceWalletAccountCreation`) is returned. Null when none does.
 */
export const getSliceWalletRegistryAccountCreation = async ({
  account,
  chainId,
  credentials
}: {
  account: Address
  chainId: number
  /** The registry's rows for the account's passkeys, in any order. */
  credentials: readonly Pick<
    SliceWalletRegistryCredential,
    | "accountIndex"
    | "credentialIdHash"
    | "factoryVersion"
    | "publicKey"
    | "recoveryGuardians"
  >[]
}): Promise<SliceWalletAccountCreation | null> => {
  for (const credential of credentials) {
    try {
      const recovery =
        credential.recoveryGuardians === null
          ? undefined
          : await buildRecoveryPermissionInitConfig({
              chainId,
              factoryVersion: credential.factoryVersion,
              recoveryGuardians: credential.recoveryGuardians
            })
      const creation = getSliceWalletAccountCreation({
        account,
        chainId,
        credential: {
          credentialIdHash: credential.credentialIdHash,
          publicKey: credential.publicKey
        },
        factoryVersion: credential.factoryVersion,
        index: BigInt(credential.accountIndex),
        ...(recovery === undefined ? {} : { initConfig: recovery.initConfig })
      })
      assertSliceWalletAccountCreation({ account, chainId, creation })
      return creation
    } catch {
      // Another passkey's row: it creates no account, or another one.
    }
  }
  return null
}
