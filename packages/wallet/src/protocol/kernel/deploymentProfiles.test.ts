import { describe, expect, test } from "bun:test"
import { withUndeployedSliceFactories } from "../test/undeployedSliceFactories"
import {
  resolveSliceWalletDeployment,
  resolveSliceWalletDeploymentProfile,
  sliceWalletCurrentDeploymentProfileId,
  sliceWalletDeploymentProfiles,
  sliceWalletKernelV4Ep09R1DeploymentProfileId
} from "./deploymentProfiles"

describe("Slice Wallet deployment profiles", () => {
  test("resolves only the exact immutable r1 id", () => {
    expect(
      resolveSliceWalletDeploymentProfile(
        sliceWalletKernelV4Ep09R1DeploymentProfileId
      ).id
    ).toBe(sliceWalletKernelV4Ep09R1DeploymentProfileId)
    for (const selector of [
      "0.4.0",
      "Kernel 0.4.0",
      "4.0",
      "kernel 0.4.0",
      " 0.4.0",
      "0.4.1"
    ]) {
      expect(() => resolveSliceWalletDeploymentProfile(selector)).toThrow(
        "Unknown Slice Wallet deployment profile"
      )
    }
  })

  test("gives an explicit persisted selector precedence over the default", () => {
    expect(
      resolveSliceWalletDeploymentProfile(
        sliceWalletKernelV4Ep09R1DeploymentProfileId,
        "future-default"
      ).id
    ).toBe(sliceWalletKernelV4Ep09R1DeploymentProfileId)
    expect(() =>
      resolveSliceWalletDeploymentProfile(undefined, "future-default")
    ).toThrow("Unknown Slice Wallet deployment profile")
  })

  test("names, until it is released, the addresses the manifest records", () => {
    const { addresses } = resolveSliceWalletDeploymentProfile(
      sliceWalletCurrentDeploymentProfileId
    )
    const { contracts } = resolveSliceWalletDeployment({
      chainId: 8453
    }).manifest
    expect(addresses).toEqual({
      compositeKeyVerifier: contracts.compositeKeyVerifier.address,
      factory: contracts.kernelFactory.address,
      implementation: contracts.kernelImplementation.address,
      leanSphincsVerifier: contracts.leanSphincsVerifier.address,
      p256KeyVerifier: contracts.p256KeyVerifier.address,
      rootValidator: contracts.weightedValidator.address,
      scopedCallPolicy: contracts.scopedCallPolicy.address,
      timelockPolicy: contracts.timelockPolicy.address,
      weightedSigner: contracts.weightedSigner.address
    })
    expect(Object.isFrozen(addresses)).toBe(true)
  })

  // Every account of a released profile depends on its addresses: none may
  // change, and code that acts for an existing account must read its root,
  // verifiers and recovery modules from its own profile before a second
  // profile with other addresses is added (plans/slice-id/
  // plan_P1_slice-id-post-quantum.md, "Accounts outlive deployments").
  test("keeps one set of addresses until accounts resolve their own", () => {
    const sets = new Set(
      sliceWalletDeploymentProfiles.map(({ addresses }) =>
        JSON.stringify(addresses)
      )
    )
    expect(sets.size).toBe(1)
  })

  test("freezes r1 and resolves its chain facts through the manifest", () => {
    const profile = sliceWalletDeploymentProfiles[0]
    expect(sliceWalletCurrentDeploymentProfileId).toBe(profile.id)
    expect(Object.isFrozen(sliceWalletDeploymentProfiles)).toBe(true)
    expect(Object.isFrozen(profile)).toBe(true)
    expect(Object.isFrozen(profile.contractKeys)).toBe(true)

    const deployment = resolveSliceWalletDeployment({
      chainId: 8453,
      factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId
    })
    expect(deployment.factory).toBe(
      deployment.manifest.contracts.kernelFactory.address
    )
    expect(deployment.implementation).toBe(
      deployment.manifest.contracts.kernelImplementation.address
    )
    expect(deployment.rootValidator).toBe(
      deployment.manifest.contracts.weightedValidator.address
    )
    expect(deployment.entryPoint.address).toBe(
      deployment.manifest.contracts.entryPoint.address
    )
    // Slice's Staker on Base, and its bootstrap factory once Base's record
    // holds that factory's runtime.
    expect(deployment.erc6492BootstrapFactory).toBe(
      deployment.manifest.contracts.erc6492BootstrapFactory.runtimeCodeHash ===
        null
        ? undefined
        : "0x44c4910510C26E84670478d3538eCc1a810C3B7b"
    )
    expect(deployment.staker).toBe("0x6A050D4D492735F8CDec62fdB118FDbeA59daAff")

    const developmentDeployment = resolveSliceWalletDeployment({
      chainId: 31337
    })
    expect(developmentDeployment.erc6492BootstrapFactory).toBe(
      developmentDeployment.manifest.contracts.erc6492BootstrapFactory.address
    )
    expect(developmentDeployment.staker).toBe(
      developmentDeployment.manifest.contracts.sliceStaker.address
    )
    expect(developmentDeployment.staker).not.toBeNull()
  })

  test("counts a recorded address as no deployment until its runtime is recorded", async () => {
    await withUndeployedSliceFactories(8453, () => {
      const deployment = resolveSliceWalletDeployment({ chainId: 8453 })
      expect(deployment.manifest.contracts.sliceStaker.address).toBe(
        "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff"
      )
      expect(
        deployment.manifest.contracts.erc6492BootstrapFactory.address
      ).toBe("0x44c4910510C26E84670478d3538eCc1a810C3B7b")
      expect(deployment.erc6492BootstrapFactory).toBeUndefined()
      expect(deployment.staker).toBeNull()
    })
    // Development chains count their recorded addresses: seeding deploys
    // them, and Anvil's Staker has no recorded runtime.
    const development = resolveSliceWalletDeployment({ chainId: 31337 })
    expect(
      development.manifest.contracts.sliceStaker.runtimeCodeHash
    ).toBeNull()
    expect(development.staker).toBe(
      "0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929"
    )
  })
})
