import { type Address, getAddress, isAddressEqual } from "viem"
import { encodeSliceWalletRootValidatorData } from "../protocol/accountPrediction"
import {
  getKernelFactoryArgs,
  kernelModuleType,
  predictKernelAddress,
  resolveSliceWalletDeployment
} from "../protocol/kernel"
import type { SliceWalletRegisteredRootCredential } from "../protocol/types/account"
import type { SliceKernelInstall } from "../protocol/types/kernel"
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
