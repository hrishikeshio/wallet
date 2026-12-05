import { timelockPolicyAbi, weightedValidatorAbi } from "@slicekit/abi/wallet"
import { decodeFunctionData, type Hex, isAddressEqual, slice } from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { isSliceWalletRip7212Available } from "../p256"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { maxAcceptedSliceCallsPerBatch } from "../protocol/execution/utils/sliceUserOperationLimits"
import { kernelValidationManagementAbi } from "../protocol/kernel"
import { decodeSliceWalletRecoveryGuardians } from "../protocol/recovery"
import type { SliceKernelCall } from "../protocol/types/kernel"
import { sliceWalletRelayLimits } from "../relay/limits"

/**
 * The gas an account change is signed with, fixed by its calls so it needs
 * no chain and no bundler before it is signed. `AccountChangeGas.t.sol`
 * (packages/contracts/wallet) measures each kind of call alone in an
 * operation on Kernel v4 and EntryPoint 0.9; these are those measurements
 * and about a quarter more, so the calls run, and no more, since EntryPoint
 * 0.9 charges a tenth of the call gas an operation leaves unused, all of it,
 * once more than about 40,000 is unused.
 *
 * - `verificationGasLimit`: the passkey's approval on a change of ten
 *   calls, the most call data one signs. With the precompile
 *   (`isSliceWalletRip7212Available`) 133,506 measured; without it, where
 *   Solady's verifier contract checks the signature and its cost varies with
 *   the signature, the most over eight signatures, 306,613. Each level of a
 *   proof of one approval of several operations adds a hash.
 * - `callGasLimit`, by each call's kind: an owner's addition (41,731
 *   measured), its removal (24,160 with three owners: WeightedValidator
 *   walks its list of owners to find the one before, a cold read for each),
 *   the target's two markers (52,623), a burn of a nonce key (26,304), a
 *   recovery method's install (551,913 with one guardian, about 29,000 more
 *   for each further one, 986,006 with sixteen) and its uninstall (185,328
 *   with sixteen guardians), and Kernel's execution of the batch. A call of
 *   no kind here takes the most any call does. The total is within the
 *   relay's cap (`sliceWalletRelayLimits.operation.callGasLimit`).
 */
export const sliceWalletAccountChangeGas = {
  callGasLimit: {
    batch: 40_000n,
    burn: 35_000n,
    cancel: 60_000n,
    marker: 35_000n,
    ownerAddition: 55_000n,
    ownerRemoval: 35_000n,
    /** WeightedValidator's list walk of a removal, for each owner the root holds. */
    ownerRemovalPerOwner: 3_000n,
    recoveryInstall: 700_000n,
    /** A recovery method's install, for each guardian after the first. */
    recoveryInstallPerGuardian: 30_000n,
    recoveryUninstall: 90_000n
  },
  verificationGasLimit: {
    /**
     * An operation that deploys the account runs its creation within its
     * validation: Slice's Staker forwarding KernelFactory's deployment of
     * the proxy and Kernel's install of the root (`deployment`), and of the
     * recovery method it is created with, if any (the call budgets above).
     */
    deployment: 400_000n,
    /**
     * An owner's leanSPHINCS signature, besides its passkey's: about 140,000
     * measured with LeanSphincsVerifier, its 7,740 bytes copied twice.
     */
    leanSphincs: 250_000n,
    perProofLevel: 2_000n,
    precompile: 170_000n,
    solidity: 385_000n
  }
} as const

const budget = sliceWalletAccountChangeGas.callGasLimit

/** What each contract a change calls is asked, or null for none of its functions. */
const validatorFunctionOf = (data: Hex) => {
  try {
    return decodeFunctionData({ abi: weightedValidatorAbi, data })
  } catch {
    return null
  }
}

const entryPointFunctionOf = (data: Hex) => {
  try {
    return decodeFunctionData({ abi: entryPoint09Abi, data }).functionName
  } catch {
    return null
  }
}

const timelockFunctionOf = (data: Hex) => {
  try {
    return decodeFunctionData({ abi: timelockPolicyAbi, data }).functionName
  } catch {
    return null
  }
}

const accountFunctionOf = (data: Hex) => {
  try {
    return decodeFunctionData({ abi: kernelValidationManagementAbi, data })
  } catch {
    return null
  }
}

/** A recovery method's install, by its guardians; null for any other install. */
const recoveryInstallGasOf = (
  packages: readonly { module: Hex; moduleData: Hex }[]
) => {
  const signer = packages.at(-1)
  if (
    signer === undefined ||
    !isAddressEqual(signer.module, sliceWalletKernelAddresses.weightedSigner)
  )
    return null
  try {
    // The guardians follow the permission's 32-byte id in its install data.
    const { recoveryGuardians } = decodeSliceWalletRecoveryGuardians(
      slice(signer.moduleData, 32)
    )
    return (
      budget.recoveryInstall +
      budget.recoveryInstallPerGuardian *
        BigInt(Math.max(0, recoveryGuardians.guardians.length - 1))
    )
  } catch {
    return null
  }
}

/** The call gas of one call of a change, by its kind. */
const callGasOf = (
  { data = "0x", to }: Pick<SliceKernelCall, "data" | "to">,
  owners: number
) => {
  const cap = sliceWalletRelayLimits.operation.callGasLimit
  if (isAddressEqual(to, sliceWalletKernelAddresses.weightedValidator)) {
    const call = validatorFunctionOf(data)
    if (call?.functionName === "addOwner") return budget.ownerAddition
    if (call?.functionName === "removeOwner")
      return budget.ownerRemoval + budget.ownerRemovalPerOwner * BigInt(owners)
    return cap
  }
  if (isAddressEqual(to, entryPoint09Address))
    return entryPointFunctionOf(data) === "incrementNonce" ? budget.burn : cap
  if (isAddressEqual(to, sliceWalletKernelAddresses.timelockPolicy))
    return timelockFunctionOf(data) === "cancelProposal" ? budget.cancel : cap
  const call = accountFunctionOf(data)
  if (call?.functionName === "setNonce") return budget.marker
  if (call?.functionName === "uninstallModule") return budget.recoveryUninstall
  if (call?.functionName === "installModule")
    return recoveryInstallGasOf(call.args[0]) ?? cap
  return cap
}

/**
 * What an account's creation costs within the validation of the operation
 * that deploys it, or the relayer's deployment of it: Slice's Staker
 * forwarding KernelFactory's deployment of the proxy and Kernel's install
 * of the root, and of the recovery method it is created with, by its
 * `guardians` (0 for none).
 */
export const getSliceWalletAccountCreationGas = (guardians: number) =>
  sliceWalletAccountChangeGas.verificationGasLimit.deployment +
  (guardians === 0
    ? 0n
    : budget.recoveryInstall +
      budget.recoveryInstallPerGuardian * BigInt(guardians - 1))

/**
 * The verification gas of an owner's approval of any other operation,
 * creating the account with `creation` where it deploys it. It is fixed, not
 * estimated: an estimate's approval is wrong, and a wrong one is refused
 * before its checks are done (`getSliceWalletRootDummySignature`).
 */
export const getSliceWalletRootVerificationGas = ({
  chainId,
  creation
}: {
  chainId: number
  creation: readonly { module: Hex; moduleData: Hex }[] | null
}) => {
  const { deployment, leanSphincs, precompile, solidity } =
    sliceWalletAccountChangeGas.verificationGasLimit
  return (
    leanSphincs +
    (isSliceWalletRip7212Available(chainId) ? precompile : solidity) +
    (creation === null
      ? 0n
      : deployment + (recoveryInstallGasOf(creation) ?? 0n))
  )
}

/**
 * An account change's gas limits on `chainId`, for its `calls` and the
 * number of owners the root holds there before it (`owners`), the levels of
 * its signature's proof (`proofLevels`, 0 for an approval of the operation
 * alone) and, for an operation that deploys the account, the guardians of
 * the recovery method it is created with (`deploys`: 0 for none): what each
 * call costs, by its kind (`sliceWalletAccountChangeGas`), within the
 * relay's cap on call gas, and what the creation costs in validation. With
 * `chainId` null, the gas of an operation replayable on every chain (a
 * catch-up copy): its approval is checked without the precompile, and its
 * calls are not bounded in number as a chain's own operation's are, since
 * a copy makes the whole change from the settings it starts from (a
 * recovered passkey's first change removes every owner the recovery
 * replaced).
 */
export const getSliceWalletAccountChangeGas = ({
  calls,
  chainId,
  deploys,
  owners,
  proofLevels = 0
}: {
  calls: readonly Pick<SliceKernelCall, "data" | "to">[]
  chainId: number | null
  deploys?: { guardians: number }
  owners: number
  proofLevels?: number
}) => {
  if (
    calls.length < 1 ||
    (chainId !== null && calls.length > maxAcceptedSliceCallsPerBatch) ||
    !Number.isSafeInteger(owners) ||
    owners < 0 ||
    !Number.isSafeInteger(proofLevels) ||
    proofLevels < 0 ||
    proofLevels > 255 ||
    (deploys !== undefined &&
      (!Number.isSafeInteger(deploys.guardians) || deploys.guardians < 0))
  )
    throw new Error(
      `An account change makes 1 to ${maxAcceptedSliceCallsPerBatch} calls.`
    )
  const cap = sliceWalletRelayLimits.operation.callGasLimit
  const callGasLimit = calls.reduce<bigint>(
    (total, call) => total + callGasOf(call, owners),
    budget.batch
  )
  const { leanSphincs, perProofLevel, precompile, solidity } =
    sliceWalletAccountChangeGas.verificationGasLimit
  const creation =
    deploys === undefined
      ? 0n
      : getSliceWalletAccountCreationGas(deploys.guardians)
  const verificationGasLimit =
    (chainId !== null && isSliceWalletRip7212Available(chainId)
      ? precompile
      : solidity) +
    perProofLevel * BigInt(proofLevels) +
    leanSphincs +
    creation
  // The budgets' sum passes the relay's cap, which a creation by a composite
  // owner with the most guardians fits where the chain has the P-256
  // precompile, as every supported chain does (`AccountChangeGas.t.sol`,
  // `CompositeKeyGas.t.sol`).
  const verificationCap = sliceWalletRelayLimits.operation.verificationGasLimit
  return {
    callGasLimit: callGasLimit < cap ? callGasLimit : cap,
    verificationGasLimit:
      verificationGasLimit < verificationCap
        ? verificationGasLimit
        : verificationCap
  }
}
