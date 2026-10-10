type AdmissionEvidence = {
  runtimeCodeHashes: Readonly<Record<string, string | null>>
  /** Slice Staker state observed on the chain. */
  sliceStaker: {
    kernelFactoryApproved: boolean
    owner: string | null
    stakeWei: string
    unstakeDelaySec: number
  }
  status: string
  verification: {
    kernelReleaseCommit: string
    p256CanaryPassed: boolean
    verifiedAtBlock: number | null
  }
}

/** What the chain's Slice Staker must satisfy: its recorded owner and policy. */
export type SliceStakerAdmissionRequirement = {
  minimumStakeWei: string
  minimumUnstakeDelaySec: number
  owner: string | null
}

/** ERC-7562's MIN_UNSTAKE_DELAY; no chain policy may ask for less. */
export const minimumSliceStakerUnstakeDelaySec = 86_400

const requiredWalletContractNames = [
  "accountChangeLog",
  "callPolicy",
  "entryPoint",
  "kernelFactory",
  "kernelImmutableEcdsa",
  "kernelImplementation",
  "p256Verifier",
  "sliceStaker",
  "soladyP256Verifier",
  "sudoPolicy",
  "timelockPolicy",
  "timestampPolicy",
  "webAuthnRootValidator",
  "webAuthnSigner",
  "weightedEcdsaSigner"
] as const

const hasRuntime = (deployment: AdmissionEvidence, contractName: string) =>
  deployment.runtimeCodeHashes[contractName] !== undefined &&
  deployment.runtimeCodeHashes[contractName] !== null

/**
 * The Staker accounts deploy through is Slice's: owned by the recorded owner,
 * with KernelFactory approved and a stake bundlers accept (ERC-7562 needs a
 * staked factory for a first operation that touches the root validator's
 * storage for the new account).
 */
export const hasAdmittedSliceStaker = (
  deployment: AdmissionEvidence,
  requirement: SliceStakerAdmissionRequirement
) => {
  const { sliceStaker } = deployment
  return (
    requirement.owner !== null &&
    sliceStaker.owner !== null &&
    sliceStaker.owner.toLowerCase() === requirement.owner.toLowerCase() &&
    sliceStaker.kernelFactoryApproved &&
    /^\d+$/.test(sliceStaker.stakeWei) &&
    /^\d+$/.test(requirement.minimumStakeWei) &&
    BigInt(sliceStaker.stakeWei) >= BigInt(requirement.minimumStakeWei) &&
    sliceStaker.unstakeDelaySec >=
      Math.max(
        requirement.minimumUnstakeDelaySec,
        minimumSliceStakerUnstakeDelaySec
      )
  )
}

export const hasCompleteSliceWalletAdmissionEvidence = (
  deployment: AdmissionEvidence,
  sliceStaker: SliceStakerAdmissionRequirement
) =>
  deployment.status === "admitted" &&
  requiredWalletContractNames.every((name) => hasRuntime(deployment, name)) &&
  hasAdmittedSliceStaker(deployment, sliceStaker) &&
  deployment.verification.kernelReleaseCommit ===
    "c960b42d2ed4adb0d5328f6e762962debdf8e57a" &&
  deployment.verification.p256CanaryPassed &&
  deployment.verification.verifiedAtBlock !== null

export const hasVerifiedGenericAuthorityDeployment = (
  deployment: AdmissionEvidence,
  sliceStaker: SliceStakerAdmissionRequirement
) =>
  hasCompleteSliceWalletAdmissionEvidence(deployment, sliceStaker) &&
  hasRuntime(deployment, "rateLimitPolicy") &&
  hasRuntime(deployment, "signatureCallerPolicy")

export const hasVerifiedCheckoutAuthorityDeployment = (
  deployment: AdmissionEvidence,
  sliceStaker: SliceStakerAdmissionRequirement
) =>
  hasCompleteSliceWalletAdmissionEvidence(deployment, sliceStaker) &&
  hasRuntime(deployment, "weightedP256Signer")

export const hasVerifiedManagementAuthorityDeployment = (
  deployment: AdmissionEvidence,
  sliceStaker: SliceStakerAdmissionRequirement
) =>
  hasCompleteSliceWalletAdmissionEvidence(deployment, sliceStaker) &&
  hasRuntime(deployment, "slicerRegistryPolicy")

export const hasAdmittedManagementAuthority = (
  deployment: AdmissionEvidence,
  sliceStaker: SliceStakerAdmissionRequirement,
  validationStorageReadsAllowed: boolean
) =>
  validationStorageReadsAllowed &&
  hasVerifiedManagementAuthorityDeployment(deployment, sliceStaker)
