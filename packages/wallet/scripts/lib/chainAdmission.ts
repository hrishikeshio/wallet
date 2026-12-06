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

/**
 * What every authority relies on: Kernel and the Staker accounts deploy
 * through, the root (WeightedValidator), the verifiers of its owners' keys
 * (CompositeKeyVerifier, P256KeyVerifier and the P-256 verifiers behind it),
 * the bootstrap factory a sign-in goes through for an account without
 * code, recovery's modules (ScopedCallPolicy, TimelockPolicy, WeightedSigner),
 * the signer of a permission's passkey or browser key (WebAuthnSigner), and
 * the validity window scoped permissions carry (TimestampPolicy). A module no
 * SDK path installs yet is not required.
 */
const requiredWalletContractNames = [
  "entryPoint",
  "erc6492BootstrapFactory",
  "compositeKeyVerifier",
  "kernelFactory",
  "kernelImmutableEcdsa",
  "kernelImplementation",
  // leanSPHINCS pending: LeanSphincsVerifier isn't required; an owner key
  // without a leanSPHINCS key signs with its passkey alone.
  "p256KeyVerifier",
  "p256Verifier",
  "scopedCallPolicy",
  "sliceStaker",
  "soladyP256Verifier",
  "timelockPolicy",
  "timestampPolicy",
  "webAuthnSigner",
  "weightedSigner",
  "weightedValidator"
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
    "437075d6fa371e123825a321f78f97c1161f84ac" &&
  deployment.verification.p256CanaryPassed &&
  deployment.verification.verifiedAtBlock !== null

export const hasVerifiedGenericAuthorityDeployment = (
  deployment: AdmissionEvidence,
  sliceStaker: SliceStakerAdmissionRequirement
) =>
  hasCompleteSliceWalletAdmissionEvidence(deployment, sliceStaker) &&
  hasRuntime(deployment, "rateLimitPolicy") &&
  hasRuntime(deployment, "denySignaturePolicy")

export const hasVerifiedCheckoutAuthorityDeployment = (
  deployment: AdmissionEvidence,
  sliceStaker: SliceStakerAdmissionRequirement
) =>
  hasCompleteSliceWalletAdmissionEvidence(deployment, sliceStaker) &&
  hasRuntime(deployment, "cosignedSessionSigner")

export const hasVerifiedManagementAuthorityDeployment = (
  deployment: AdmissionEvidence,
  sliceStaker: SliceStakerAdmissionRequirement
) =>
  hasCompleteSliceWalletAdmissionEvidence(deployment, sliceStaker) &&
  hasRuntime(deployment, "cosignedSessionSigner") &&
  hasRuntime(deployment, "slicerRegistryHook")
