import {
  type Address,
  bytesToBigInt,
  encodeAbiParameters,
  hexToBytes,
  isAddressEqual
} from "viem"
import { assertSliceWalletAccountIndex } from "./accountIndex"
import { kernelModuleType } from "./kernel/constants"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import {
  getKernelProxyInitCodeHash,
  predictKernelAddress
} from "./kernel/factory"
import { buildRecoveryPermissionInitConfig } from "./recovery"
import type { SliceWalletRegisteredRootCredential } from "./types/account"
import type { SliceKernelInstall } from "./types/kernel"
import type {
  PredictSliceWalletKernelAccountAddressParameters,
  SliceWalletRecoveryGuardians
} from "./types/recovery"

export const encodeSliceWalletRootValidatorData = (
  credential: SliceWalletRegisteredRootCredential
) => {
  const bytes = hexToBytes(credential.publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) {
    throw new Error("Expected an uncompressed P-256 root public key.")
  }
  if (hexToBytes(credential.credentialIdHash).length !== 32) {
    throw new Error("Root credential id hash must be 32 bytes.")
  }
  return encodeAbiParameters(
    [
      {
        components: [
          { name: "x", type: "uint256" },
          { name: "y", type: "uint256" }
        ],
        name: "webAuthnData",
        type: "tuple"
      },
      { name: "authenticatorIdHash", type: "bytes32" }
    ],
    [
      {
        x: bytesToBigInt(bytes.slice(1, 33)),
        y: bytesToBigInt(bytes.slice(33, 65))
      },
      credential.credentialIdHash
    ]
  )
}

export const sliceWalletKernelProxyInitCodeHash = getKernelProxyInitCodeHash(
  resolveSliceWalletDeployment({ chainId: 8453 }).implementation
)

const getRootInstall = (
  credential: SliceWalletRegisteredRootCredential,
  rootValidator: `0x${string}`
): SliceKernelInstall => ({
  internalData: "0x",
  module: rootValidator,
  moduleData: encodeSliceWalletRootValidatorData(credential),
  moduleType: kernelModuleType.validator
})

export const predictSliceWalletKernelAccountAddressFromInitConfig = ({
  chainId,
  credential,
  factoryVersion,
  index = 0n,
  initConfig = []
}: {
  chainId: number
  credential: SliceWalletRegisteredRootCredential
  factoryVersion?: string
  index?: bigint
  initConfig?: readonly SliceKernelInstall[]
}) => {
  assertSliceWalletAccountIndex(Number(index))
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  return predictKernelAddress({
    factory: deployment.factory,
    implementation: deployment.implementation,
    nonce: index,
    packages: [
      getRootInstall(credential, deployment.rootValidator),
      ...initConfig
    ]
  })
}

export const deriveSliceWalletRecoveryBootstrap = async ({
  chainId,
  credential,
  factoryVersion,
  index = 0n,
  recoveryGuardians
}: PredictSliceWalletKernelAccountAddressParameters) => {
  assertSliceWalletAccountIndex(Number(index))
  const recovery = await buildRecoveryPermissionInitConfig({
    chainId,
    factoryVersion,
    recoveryGuardians
  })
  return {
    account: predictSliceWalletKernelAccountAddressFromInitConfig({
      chainId,
      credential,
      factoryVersion,
      index,
      initConfig: recovery.initConfig
    }),
    permissionId: recovery.permissionId
  }
}

export const predictSliceWalletKernelAccountAddress = async (
  parameters: Omit<
    PredictSliceWalletKernelAccountAddressParameters,
    "recoveryGuardians"
  > & { recoveryGuardians: SliceWalletRecoveryGuardians | null }
) =>
  parameters.recoveryGuardians === null
    ? predictSliceWalletKernelAccountAddressFromInitConfig(parameters)
    : (
        await deriveSliceWalletRecoveryBootstrap({
          ...parameters,
          recoveryGuardians: parameters.recoveryGuardians
        })
      ).account

// Recovery may be installed at creation or later, or replaced with another key.
// Explicit genesis installs preserve that original lineage; otherwise infer
// recovery-at-creation or root-only creation from the code's original passkey.
// accountIndex belongs to the encoded source account; parameters.index is the
// requested destination/sibling index (default 0), not an alias of accountIndex.
export const resolveSliceWalletRecoveryAccount = async ({
  account,
  accountIndex,
  initConfig: genesis,
  ...parameters
}: PredictSliceWalletKernelAccountAddressParameters & {
  account: Address
  accountIndex: number
  initConfig?: readonly SliceKernelInstall[]
}) => {
  const encoded = { ...parameters, index: BigInt(accountIndex) }
  let initConfig = genesis
  if (initConfig === undefined) {
    const recovery = await buildRecoveryPermissionInitConfig(parameters)
    const initial = predictSliceWalletKernelAccountAddressFromInitConfig({
      ...encoded,
      initConfig: recovery.initConfig
    })
    initConfig = isAddressEqual(initial, account) ? recovery.initConfig : []
  }
  if (
    !isAddressEqual(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        ...encoded,
        initConfig
      }),
      account
    )
  ) {
    throw new Error("Recovery data does not match its passkey account.")
  }
  return {
    account: predictSliceWalletKernelAccountAddressFromInitConfig({
      ...parameters,
      initConfig
    }),
    initConfig
  }
}
