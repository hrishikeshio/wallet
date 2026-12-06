import { describe, expect, test } from "bun:test"
import {
  hasAdmittedSliceStaker,
  hasCompleteSliceWalletAdmissionEvidence,
  hasVerifiedCheckoutAuthorityDeployment,
  hasVerifiedGenericAuthorityDeployment,
  hasVerifiedManagementAuthorityDeployment
} from "./chainAdmission"

const releaseCommit = "437075d6fa371e123825a321f78f97c1161f84ac"
const multisig = "0x5150000000000000000000000000000000000001"
const runtimeCodeHashes = {
  compositeKeyVerifier: "0x1234",
  cosignedSessionSigner: "0x1234",
  entryPoint: "0x1234",
  erc6492BootstrapFactory: "0x1234",
  kernelFactory: "0x1234",
  kernelImmutableEcdsa: "0x1234",
  kernelImplementation: "0x1234",
  leanSphincsVerifier: "0x1234",
  p256KeyVerifier: "0x1234",
  p256Verifier: "0x1234",
  rateLimitPolicy: "0x1234",
  denySignaturePolicy: "0x1234",
  scopedCallPolicy: "0x1234",
  slicerRegistryHook: "0x1234",
  sliceStaker: "0x1234",
  soladyP256Verifier: "0x1234",
  timelockPolicy: "0x1234",
  timestampPolicy: "0x1234",
  webAuthnSigner: "0x1234",
  weightedSigner: "0x1234",
  weightedValidator: "0x1234"
} as const
const sliceStaker = {
  kernelFactoryApproved: true,
  owner: multisig,
  stakeWei: "1000000000000000000",
  unstakeDelaySec: 86_400
}
const requirement = {
  minimumStakeWei: "1000000000000000000",
  minimumUnstakeDelaySec: 86_400,
  owner: multisig
}
const admitted = {
  runtimeCodeHashes,
  sliceStaker,
  status: "admitted",
  verification: {
    kernelReleaseCommit: releaseCommit,
    p256CanaryPassed: true,
    verifiedAtBlock: 1
  }
} as const

describe("Kernel v4 chain admission", () => {
  test("requires the pinned release and base module evidence", () => {
    expect(hasCompleteSliceWalletAdmissionEvidence(admitted, requirement)).toBe(
      true
    )
    expect(
      hasCompleteSliceWalletAdmissionEvidence(
        {
          ...admitted,
          verification: {
            ...admitted.verification,
            kernelReleaseCommit: "untrusted"
          }
        },
        requirement
      )
    ).toBe(false)
    for (const name of [
      "entryPoint",
      "erc6492BootstrapFactory",
      "kernelFactory",
      "kernelImmutableEcdsa",
      "kernelImplementation",
      "p256Verifier",
      "scopedCallPolicy",
      "sliceStaker",
      "soladyP256Verifier",
      "timelockPolicy",
      "timestampPolicy",
      "webAuthnSigner",
      "weightedSigner",
      "weightedValidator"
    ] as const) {
      expect(
        hasCompleteSliceWalletAdmissionEvidence(
          {
            ...admitted,
            runtimeCodeHashes: { ...runtimeCodeHashes, [name]: null }
          },
          requirement
        )
      ).toBe(false)
    }
  })

  test("requires Slice's own Staker, approved and staked", () => {
    expect(hasAdmittedSliceStaker(admitted, requirement)).toBe(true)
    // No owner recorded yet: no Staker can be admitted.
    expect(
      hasAdmittedSliceStaker(admitted, { ...requirement, owner: null })
    ).toBe(false)
    for (const evidence of [
      { ...sliceStaker, owner: "0x9775137314fE595c943712B0b336327dfa80aE8A" },
      { ...sliceStaker, owner: null },
      { ...sliceStaker, kernelFactoryApproved: false },
      { ...sliceStaker, stakeWei: "999999999999999999" },
      { ...sliceStaker, stakeWei: "1e18" },
      { ...sliceStaker, unstakeDelaySec: 86_399 }
    ]) {
      expect(
        hasAdmittedSliceStaker(
          { ...admitted, sliceStaker: evidence },
          requirement
        )
      ).toBe(false)
      expect(
        hasCompleteSliceWalletAdmissionEvidence(
          { ...admitted, sliceStaker: evidence },
          requirement
        )
      ).toBe(false)
    }
    expect(
      hasAdmittedSliceStaker(
        {
          ...admitted,
          sliceStaker: {
            ...sliceStaker,
            owner: multisig.toUpperCase().replace("0X", "0x")
          }
        },
        requirement
      )
    ).toBe(true)
  })

  test("never accepts an unstake delay under a day, whatever the policy", () => {
    const shortDelay = { ...sliceStaker, unstakeDelaySec: 3_600 }
    expect(
      hasAdmittedSliceStaker(
        { ...admitted, sliceStaker: shortDelay },
        { ...requirement, minimumUnstakeDelaySec: 3_600 }
      )
    ).toBe(false)
    expect(
      hasAdmittedSliceStaker(
        {
          ...admitted,
          sliceStaker: { ...sliceStaker, unstakeDelaySec: 86_400 }
        },
        { ...requirement, minimumUnstakeDelaySec: 7 * 86_400 }
      )
    ).toBe(false)
  })

  test("requires authority-specific modules", () => {
    expect(hasVerifiedGenericAuthorityDeployment(admitted, requirement)).toBe(
      true
    )
    expect(hasVerifiedCheckoutAuthorityDeployment(admitted, requirement)).toBe(
      true
    )
    expect(
      hasVerifiedManagementAuthorityDeployment(admitted, requirement)
    ).toBe(true)
    expect(
      hasVerifiedCheckoutAuthorityDeployment(
        {
          ...admitted,
          runtimeCodeHashes: {
            ...runtimeCodeHashes,
            cosignedSessionSigner: null
          }
        },
        requirement
      )
    ).toBe(false)
    // An app grant needs both: its rate limit, and the policy that keeps its
    // key from signing messages for the account.
    for (const name of ["rateLimitPolicy", "denySignaturePolicy"] as const) {
      expect(
        hasVerifiedGenericAuthorityDeployment(
          {
            ...admitted,
            runtimeCodeHashes: { ...runtimeCodeHashes, [name]: null }
          },
          requirement
        )
      ).toBe(false)
    }
  })

  test("doesn't wait for modules no SDK path installs yet", () => {
    const withoutUnusedModules = {
      ...admitted,
      runtimeCodeHashes: {
        ...runtimeCodeHashes,
        domainSignaturePolicy: null,
        gasPolicy: null,
        grantSignaturePolicy: null,
        parentExecutor: null,
        spendingLimitHook: null
      }
    }
    expect(
      hasVerifiedGenericAuthorityDeployment(withoutUnusedModules, requirement)
    ).toBe(true)
    expect(
      hasVerifiedCheckoutAuthorityDeployment(withoutUnusedModules, requirement)
    ).toBe(true)
    expect(
      hasVerifiedManagementAuthorityDeployment(
        withoutUnusedModules,
        requirement
      )
    ).toBe(true)
  })

  test("admits wallet authority without the revocation registry, which belongs to the authorization chain", () => {
    expect(
      hasVerifiedCheckoutAuthorityDeployment(
        {
          ...admitted,
          runtimeCodeHashes: {
            ...runtimeCodeHashes,
            authorizationRevocationRegistry: null
          }
        },
        requirement
      )
    ).toBe(true)
    expect(
      hasVerifiedManagementAuthorityDeployment(
        {
          ...admitted,
          runtimeCodeHashes: {
            ...runtimeCodeHashes,
            authorizationRevocationRegistry: null
          }
        },
        requirement
      )
    ).toBe(true)
  })

  test("admits store management once its hook and its co-signed signer are deployed", () => {
    for (const name of [
      "slicerRegistryHook",
      "cosignedSessionSigner"
    ] as const) {
      expect(
        hasVerifiedManagementAuthorityDeployment(
          {
            ...admitted,
            runtimeCodeHashes: { ...runtimeCodeHashes, [name]: null }
          },
          requirement
        )
      ).toBe(false)
    }
    // Its signer refuses account messages itself: no DenySignaturePolicy.
    expect(
      hasVerifiedManagementAuthorityDeployment(
        {
          ...admitted,
          runtimeCodeHashes: { ...runtimeCodeHashes, denySignaturePolicy: null }
        },
        requirement
      )
    ).toBe(true)
  })
})
