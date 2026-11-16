import { type Address, pad } from "viem"
import { multicall } from "viem/actions"
import { getAction } from "viem/utils"
import { kernelValidationInfoAbi } from "./kernel/abi"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import { getKernelPermissionValidationId } from "./kernel/permissionState"
import { getSliceWalletRecoveryPermissionGenerations } from "./recovery"
import {
  sliceWalletCallPolicyStatusAbi,
  sliceWalletTimelockPolicyConfigAbi
} from "./recoveryAbi"
import { weightedEcdsaSignerAbi } from "./recoveryGuardians"
import type { SliceKernelClient } from "./types/kernel"
import type {
  SliceTimelockPolicyParameters,
  SliceWalletRecoveryGeneration,
  SliceWalletRecoveryGuardians
} from "./types/recovery"

/** ScopedCallPolicy's `Status`: 0 is an id it never installed. */
const callPolicyUnused = 0

/** What one generation reads: Kernel's record, then each module's. */
const readsPerGeneration = 4

/**
 * Where each generation of one recovery configuration stands for an account
 * on a chain, in one call: Kernel's own record of the permission, and what
 * each of its three modules keeps for its id.
 *
 * - `installed`: Kernel holds the permission.
 * - `fresh`: no module ever held that id for the account, so it can be
 *   installed: ScopedCallPolicy's status is unused, the timelock has no
 *   configuration and the guardians' signer no guardian.
 * - `retired`: installed once and removed, or left behind by a removal
 *   whose cleanup failed. ScopedCallPolicy refuses a removed id for good, and the
 *   timelock and the signer refuse one they still hold.
 *
 * An account without code there has installed nothing: every generation
 * reads fresh, and what its creation will install is the caller's to know.
 */
export const readSliceWalletRecoveryGenerations = async ({
  account,
  chainId,
  client,
  factoryVersion,
  recoveryGuardians,
  recoveryTimelock
}: {
  account: Address
  chainId: number
  client: SliceKernelClient
  factoryVersion?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  recoveryTimelock?: SliceTimelockPolicyParameters
}): Promise<SliceWalletRecoveryGeneration[]> => {
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  const { contracts } = deployment.manifest
  const permissions = getSliceWalletRecoveryPermissionGenerations({
    chainId,
    factoryVersion: deployment.profile.id,
    recoveryGuardians,
    ...(recoveryTimelock === undefined ? {} : { recoveryTimelock })
  })
  const results = await getAction(
    client,
    multicall,
    "multicall"
  )({
    allowFailure: true,
    // One call, at one block: never split into several.
    batchSize: 0,
    contracts: permissions.flatMap(({ id }) => {
      const moduleId = pad(id, { dir: "right", size: 32 })
      return [
        {
          abi: kernelValidationInfoAbi,
          address: account,
          args: [getKernelPermissionValidationId(id)],
          functionName: "validationInfo"
        },
        {
          abi: sliceWalletCallPolicyStatusAbi,
          address: contracts.scopedCallPolicy.address,
          args: [moduleId, account],
          functionName: "status"
        },
        {
          abi: sliceWalletTimelockPolicyConfigAbi,
          address: contracts.timelockPolicy.address,
          args: [moduleId, account],
          functionName: "timelockConfig"
        },
        {
          abi: weightedEcdsaSignerAbi,
          address: contracts.weightedEcdsaSigner.address,
          args: [moduleId, account],
          functionName: "weightedStorage"
        }
      ] as const
    })
  })
  const read = (generation: number, offset: number) =>
    results[generation * readsPerGeneration + offset]
  // An account without code answers no view: it has installed nothing.
  const deployed = permissions.some(
    (_, generation) => read(generation, 0)?.status === "success"
  )
  return permissions.map(({ id }, generation) => {
    const validation = read(generation, 0)
    const status = read(generation, 1)
    const timelock = read(generation, 2)
    const signer = read(generation, 3)
    if (
      status?.status !== "success" ||
      timelock?.status !== "success" ||
      signer?.status !== "success" ||
      (deployed && validation?.status !== "success")
    )
      throw new Error("The account's recovery settings could not be read.")
    const installed =
      validation?.status === "success" &&
      (validation.result as { installed: boolean }).installed
    const unused =
      Number(status.result) === callPolicyUnused &&
      !(timelock.result as readonly [number, number, Address, boolean])[3] &&
      (signer.result as readonly [number, number, Address])[0] === 0
    return {
      generation,
      permissionId: id,
      state: installed ? "installed" : unused ? "fresh" : "retired"
    }
  })
}

/**
 * The generation one setup installs on every chain it runs on: the lowest
 * that every chain either holds already or has never used. One generation
 * for all of them keeps the permission id, and so the signed change, the
 * same everywhere. Null when the configuration ran out of generations.
 */
export const selectSliceWalletRecoveryGeneration = (
  chains: readonly (readonly Pick<
    SliceWalletRecoveryGeneration,
    "generation" | "state"
  >[])[]
) => {
  const usable = (generation: number) =>
    chains.every((states) => {
      const state = states.find(
        (candidate) => candidate.generation === generation
      )?.state
      return state === "installed" || state === "fresh"
    })
  const [first] = chains
  return (
    first
      ?.map(({ generation }) => generation)
      .sort((left, right) => left - right)
      .find(usable) ?? null
  )
}
