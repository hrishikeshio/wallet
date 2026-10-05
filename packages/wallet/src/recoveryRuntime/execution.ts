import type { Hex } from "viem"
import { buildRecoveryUserOperation } from "../recovery"
import type {
  RecoveryUserOperationGas,
  SliceWalletRecoveryCall
} from "../types/recovery"

type RecoveryUserOperationAccount = Parameters<
  typeof buildRecoveryUserOperation
>[0]["account"]
type RecoveryUserOperation = Awaited<
  ReturnType<typeof buildRecoveryUserOperation>
>

const authorizationInvalidationRetryMessage =
  "Authorization invalidation could not be confirmed. Retry invalidating app authorizations."
const obsoleteBatchedRecoveryProposalMessage =
  "This recovery proposal includes a call outside the installed guardian policy and cannot be executed. Re-propose recovery to continue."

const readAuthorizationEpochOrRetry = async (
  readAuthorizationEpoch: () => Promise<number>
) => {
  try {
    return await readAuthorizationEpoch()
  } catch {
    throw new Error(authorizationInvalidationRetryMessage)
  }
}

/** Refuses to execute anything but the rotation the proposal committed to. */
export const assertSliceWalletRecoveryProposalCallData = async ({
  encodeCalls,
  invalidationCall,
  proposedCallData,
  rotationCalls
}: {
  encodeCalls: (calls: readonly SliceWalletRecoveryCall[]) => Promise<Hex>
  /** The sign-out call an obsolete proposal batched with its rotation. */
  invalidationCall: SliceWalletRecoveryCall
  proposedCallData: Hex
  rotationCalls: readonly SliceWalletRecoveryCall[]
}) => {
  if ((await encodeCalls(rotationCalls)) === proposedCallData) return

  const obsoleteBatchedCallData = await encodeCalls([
    ...rotationCalls,
    invalidationCall
  ])
  if (obsoleteBatchedCallData === proposedCallData) {
    throw new Error(obsoleteBatchedRecoveryProposalMessage)
  }
  throw new Error(
    "The local replacement credential does not match the proposal."
  )
}

export const executeSliceWalletRecoveryRotation = async (
  {
    chainId,
    gas,
    recoveryAccount,
    rotationCalls,
    rotationPending,
    submit
  }: {
    chainId: number
    gas: RecoveryUserOperationGas
    recoveryAccount: RecoveryUserOperationAccount
    rotationCalls: readonly SliceWalletRecoveryCall[]
    rotationPending: boolean
    submit: (userOperation: RecoveryUserOperation) => Promise<Hex>
  },
  {
    buildUserOperation = buildRecoveryUserOperation
  }: { buildUserOperation?: typeof buildRecoveryUserOperation } = {}
) => {
  if (!rotationPending) return

  await submit(
    await buildUserOperation({
      account: recoveryAccount,
      calls: rotationCalls,
      chainId,
      gas
    })
  )
}

/** Advances the account's authorization epoch with the recovered root. */
export const invalidateSliceWalletRecoveredRootAuthorizations = async (
  {
    chainId,
    gas,
    invalidationCall,
    readAuthorizationEpoch,
    rootAccount,
    submit
  }: {
    chainId: number
    gas: RecoveryUserOperationGas
    invalidationCall: SliceWalletRecoveryCall
    readAuthorizationEpoch: () => Promise<number>
    rootAccount: RecoveryUserOperationAccount
    submit: (userOperation: RecoveryUserOperation) => Promise<Hex>
  },
  {
    buildUserOperation = buildRecoveryUserOperation
  }: { buildUserOperation?: typeof buildRecoveryUserOperation } = {}
) => {
  const epochBeforeInvalidation = await readAuthorizationEpochOrRetry(
    readAuthorizationEpoch
  )

  try {
    await submit(
      await buildUserOperation({
        account: rootAccount,
        calls: [invalidationCall],
        chainId,
        gas
      })
    )
  } catch (error) {
    // The cause tells a cancelled passkey prompt from a failed transaction.
    throw new Error(
      "Authorization invalidation failed. Retry invalidating app authorizations.",
      { cause: error }
    )
  }
  const invalidationEpoch = await readAuthorizationEpochOrRetry(
    readAuthorizationEpoch
  )
  if (invalidationEpoch <= epochBeforeInvalidation) {
    throw new Error(
      "The authorization epoch advance was not observed. Retry invalidating app authorizations."
    )
  }
  return invalidationEpoch
}
