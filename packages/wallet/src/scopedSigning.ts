import { type Hex, isAddressEqual } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import { decodeKernelCalls } from "./kernel/execution"
import { sliceWalletEntryPoint } from "./protocol/constants"
import { getKernelNonceFeeWindow } from "./protocol/kernel/nonce"
import { assertWalletCallsMatchPolicy } from "./protocol/policy"
import type { SliceWalletFrameSession } from "./protocol/types/frame"
import type { WalletCall } from "./protocol/types/policy"
import type { SliceWalletUnsignedUserOperation } from "./types/frame"

/** Validate the complete operation before invoking a frame, local key or HSM. */
export const signSliceWalletScopedUserOperation = async ({
  decodeCalls = decodeKernelCalls,
  now = Math.floor(Date.now() / 1_000),
  session,
  signHash,
  userOperation
}: {
  decodeCalls?: (callData: Hex) => readonly WalletCall[]
  now?: number
  session: SliceWalletFrameSession
  signHash: (hash: Hex) => Promise<Hex>
  userOperation: SliceWalletUnsignedUserOperation
}) => {
  if (session.grantKind !== "generic") {
    throw new Error(
      "A checkout or store-management key's operations are co-signed by Slice."
    )
  }
  if (!isAddressEqual(userOperation.sender, session.account)) {
    throw new Error("User operation sender does not match the wallet session.")
  }
  if (
    !isAddressEqual(session.policy.account, session.account) ||
    session.policy.chainId !== session.chainId ||
    session.policy.grantKind !== session.grantKind ||
    session.policy.validUntil !== session.expiresAt
  ) {
    throw new Error("Wallet session metadata does not match its policy.")
  }
  // EntryPoint v0.9 and Kernel open the window strictly after validAfter.
  if (now <= session.policy.validAfter || now >= session.expiresAt) {
    throw new Error("Wallet session is outside its validity window.")
  }
  assertWalletCallsMatchPolicy(
    decodeCalls(userOperation.callData),
    session.policy
  )
  // A sponsor-only grant's GasPolicy refuses another paymaster, or none, at
  // validation: an operation that can't be included is never signed.
  const fee = session.policy.feeLimit
  if (
    fee !== undefined &&
    !("allowance" in fee) &&
    (userOperation.paymaster === undefined ||
      !isAddressEqual(userOperation.paymaster, fee.sponsor))
  ) {
    throw new Error(
      "This permission's fees are paid by its sponsor's paymaster."
    )
  }
  // GasPolicy charges an operation the account pays to the fee period its
  // nonce names, and the key signs the nonce: only the current period, by
  // this clock, is signed, so no app spends a later period's allowance with
  // a signature it holds today.
  if (
    fee !== undefined &&
    "allowance" in fee &&
    userOperation.paymaster === undefined &&
    getKernelNonceFeeWindow(userOperation.nonce) !==
      BigInt(Math.floor(now / fee.periodSec))
  ) {
    throw new Error(
      "This operation is charged to a fee period other than the current one."
    )
  }
  assertSliceWalletExecutionSafety({ chainId: session.chainId, userOperation })
  const userOperationHash = getUserOperationHash({
    chainId: session.chainId,
    entryPointAddress: sliceWalletEntryPoint.address,
    entryPointVersion: sliceWalletEntryPoint.version,
    userOperation: { ...userOperation, signature: "0x" }
  })
  return { signature: await signHash(userOperationHash), userOperationHash }
}
