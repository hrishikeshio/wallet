import {
  type Address,
  decodeFunctionData,
  type Hex,
  isAddressEqual,
  keccak256
} from "viem"
import { kernelFactoryAbi } from "./kernel/abi"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import { getKernelStakerFactoryArgs } from "./kernel/factory"
import { assertRecoveryPermissionInitConfig } from "./recovery"
import type { BuildSliceWalletPermissionEnableTypedDataParameters } from "./types/permission"
import {
  readSliceWalletRootInstallData,
  sliceWalletRootCreationSalt
} from "./weightedRoot"

/**
 * Reads a counterfactual account's deployment as proofs and ERC-6492
 * signatures carry it: the KernelFactory call itself, never the Staker that
 * UserOperations deploy through, so it verifies on any chain with Kernel.
 * Its root is its owners under the creation salt (`rootOwners`, each
 * passkey's owner id, `getSliceWalletP256SignerId`, the only part of a key
 * the creation names), and `rootInstallHash` the install hash every
 * approval signs until a recovery installs another.
 */
export const assertSliceWalletFactoryArgs = async ({
  client,
  chainId,
  factory,
  factoryData
}: {
  client: BuildSliceWalletPermissionEnableTypedDataParameters["client"]
  chainId?: number
  factory: Address
  factoryData: Hex
}) => {
  const walletDeployment = resolveSliceWalletDeployment({
    chainId: chainId ?? client.chain?.id ?? 8453
  })
  if (!isAddressEqual(factory, walletDeployment.factory)) {
    throw new Error("Wallet factory must be the pinned KernelUUPS factory.")
  }
  const deployment = decodeFunctionData({
    abi: kernelFactoryAbi,
    data: factoryData
  })
  const [packages, nonce] = deployment.args
  const root = packages[0]
  const rootInstall =
    root === undefined ? null : readSliceWalletRootInstallData(root.moduleData)
  if (
    root === undefined ||
    rootInstall === null ||
    rootInstall.salt.toLowerCase() !== sliceWalletRootCreationSalt ||
    root.moduleType !== 1n ||
    !isAddressEqual(root.module, walletDeployment.rootValidator) ||
    root.internalData !== "0x"
  ) {
    throw new Error(
      "Wallet factory data is not a canonical Slice root account."
    )
  }
  const initConfig = packages.slice(1).map((install) => ({ ...install }))
  // Recovery is optional at creation (enrollment can skip it and the registry
  // records a null recovery), so a root-only account is canonical too. Any
  // other package must be exactly the canonical recovery permission.
  const recovery =
    initConfig.length === 0
      ? { permissionId: null, recoveryGuardians: null }
      : await assertRecoveryPermissionInitConfig({
          chainId: chainId ?? client.chain?.id ?? 8453,
          client,
          factoryVersion: walletDeployment.profile.id,
          initConfig
        })
  if (nonce > 31n) {
    throw new Error("Wallet factory nonce is not a supported account index.")
  }
  return {
    accountIndex: Number(nonce),
    factoryVersion: walletDeployment.profile.id,
    initConfig,
    packages,
    recoveryGuardians: recovery.recoveryGuardians,
    recoveryPermissionId: recovery.permissionId,
    rootInstallHash: keccak256(root.moduleData),
    rootOwners: rootInstall.owners
  }
}

/**
 * How a UserOperation deploys a counterfactual account: its KernelFactory
 * call through the chain's Slice Staker. Null where no Staker is provisioned.
 */
export const getSliceWalletUserOperationFactoryArgs = ({
  chainId,
  factory,
  factoryData,
  factoryVersion
}: {
  chainId: number
  factory: Address
  factoryData: Hex
  factoryVersion?: string
}) => {
  const { staker } = resolveSliceWalletDeployment({ chainId, factoryVersion })
  return staker === null
    ? null
    : getKernelStakerFactoryArgs({ factory, factoryData, staker })
}
