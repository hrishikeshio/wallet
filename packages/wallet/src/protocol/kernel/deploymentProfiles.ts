import { entryPoint09Abi } from "viem/account-abstraction"
import {
  getSliceWalletChainPolicy,
  sliceWalletDevelopmentChainIds
} from "../chains"
import type {
  SliceWalletDeploymentProfile,
  SliceWalletDeploymentProfileId
} from "../types/deploymentProfile"

export const sliceWalletKernelV4Ep09R1DeploymentProfileId =
  "slice-kernel-v4-ep09-r1" as const satisfies SliceWalletDeploymentProfileId

export const sliceWalletCurrentDeploymentProfileId =
  sliceWalletKernelV4Ep09R1DeploymentProfileId

const kernelV4Ep09R1ContractKeys = Object.freeze({
  erc6492BootstrapFactory: "erc6492BootstrapFactory",
  entryPoint: "entryPoint",
  factory: "kernelFactory",
  implementation: "kernelImplementation",
  rootValidator: "weightedValidator",
  staker: "sliceStaker"
} as const)

const kernelV4Ep09R1Profile = Object.freeze({
  // Written out, never read from the manifest: an account created under this
  // profile keeps them however later deployments change it.
  addresses: Object.freeze({
    compositeKeyVerifier: "0xDFe90F3f030a9DD289DfdbE4a7431B7b56313E3E",
    factory: "0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d",
    implementation: "0x6250926dd0309d9DeAaEb4a2c413dA5F3C4de37a",
    leanSphincsVerifier: "0x911A26244ad217f5992b6540c8171560f86c878b",
    p256KeyVerifier: "0x9081FB14d46a9502Dc06705524dA1881080eD6fb",
    rootValidator: "0x83c81ad23A7dA2B73Cb81bd14A2D4CeEE3631866",
    scopedCallPolicy: "0xddDcbF4e7F844a60fB29441d073dc7fD39DF8b58",
    timelockPolicy: "0xe0a3Da23878746eD230A9189674690baA75aBfd7",
    weightedSigner: "0xD026c00C33c06a32b770d68e490cb295583e05Fb"
  }),
  contractKeys: kernelV4Ep09R1ContractKeys,
  entryPointVersion: "0.9",
  id: sliceWalletKernelV4Ep09R1DeploymentProfileId,
  kernelVersion: "0.4.0",
  proxyRuntimeCodeHash:
    "0xaaa52c8cc8a0e3fd27ce756cc6b4e70c51423e9b597b11f32d3e49f8b1fc890d"
} as const satisfies SliceWalletDeploymentProfile)

export const sliceWalletDeploymentProfiles = Object.freeze([
  kernelV4Ep09R1Profile
] as const satisfies readonly SliceWalletDeploymentProfile[])

export class SliceWalletDeploymentProfileError extends Error {}

export const resolveSliceWalletDeploymentProfile = (
  selector?: string,
  defaultSelector: string = sliceWalletCurrentDeploymentProfileId
): SliceWalletDeploymentProfile => {
  const selectedProfile = selector ?? defaultSelector
  const profile = sliceWalletDeploymentProfiles.find(
    (candidate) => candidate.id === selectedProfile
  )
  if (profile === undefined) {
    throw new SliceWalletDeploymentProfileError(
      `Unknown Slice Wallet deployment profile: ${selectedProfile}.`
    )
  }
  return profile
}

export const resolveSliceWalletDeploymentProfileId = (selector?: string) =>
  resolveSliceWalletDeploymentProfile(selector).id

export const resolveSliceWalletDeployment = ({
  chainId,
  factoryVersion
}: {
  chainId: number
  factoryVersion?: string
}) => {
  const profile = resolveSliceWalletDeploymentProfile(factoryVersion)
  const manifest = getSliceWalletChainPolicy(chainId)
  const entryPoint = manifest.contracts[profile.contractKeys.entryPoint]
  const erc6492BootstrapFactory =
    manifest.contracts[profile.contractKeys.erc6492BootstrapFactory]
  const implementation = manifest.contracts[profile.contractKeys.implementation]
  const staker = manifest.contracts[profile.contractKeys.staker]
  if (
    entryPoint.version !== profile.entryPointVersion ||
    implementation.version !== profile.kernelVersion
  ) {
    throw new SliceWalletDeploymentProfileError(
      `Slice Wallet deployment profile ${profile.id} is not provisioned on chain ${chainId}.`
    )
  }
  // A recorded address is not a deployment: outside development chains, a
  // contract counts only once the chain's runtime code was observed.
  const deployed = (contract: { runtimeCodeHash: string | null }) =>
    contract.runtimeCodeHash !== null ||
    sliceWalletDevelopmentChainIds.includes(
      chainId as (typeof sliceWalletDevelopmentChainIds)[number]
    )
  return {
    entryPoint: {
      abi: entryPoint09Abi,
      address: entryPoint.address,
      version: entryPoint.version
    },
    erc6492BootstrapFactory: deployed(erc6492BootstrapFactory)
      ? erc6492BootstrapFactory.address
      : undefined,
    // The profile's own: an account's address and root never follow the
    // manifest once its profile is released.
    factory: profile.addresses.factory,
    implementation: profile.addresses.implementation,
    manifest,
    profile,
    rootValidator: profile.addresses.rootValidator,
    /**
     * Slice's Staker, the factory deployment UserOperations name; null where
     * none is deployed, and accounts there cannot deploy through bundlers.
     */
    staker: deployed(staker) ? staker.address : null
  } as const
}
