import type { Hex } from "viem"
import {
  getUserOperationHash,
  type SmartAccount
} from "viem/account-abstraction"
import { isSliceBundlerNonceUsedRejection } from "../execution/utils/bundlerRejection"

/**
 * Sends an account's operation (`send` builds, signs and submits it) and,
 * when the bundler refuses it because another operation at its nonce ran
 * first, builds and signs it once more on the account's next nonce: the
 * passkey prompts again. That happens when the account sends from another
 * page while this one's prompt is open.
 *
 * The refused operation can never run, unless it is the one that ran: a
 * fallback bundler refuses as used an operation the first bundler took and
 * mined. Its receipt is read first, and where it can't be read the refusal
 * stands.
 */
export const sendAgainOnUsedNonce = async ({
  account,
  chainId,
  hasReceipt,
  send
}: {
  account: SmartAccount
  chainId: number
  hasReceipt: (hash: Hex) => Promise<boolean>
  send: (account: SmartAccount) => Promise<Hex>
}) => {
  let signed: Hex | null = null
  const observed: SmartAccount = {
    ...account,
    signUserOperation: async (parameters) => {
      const signature = await account.signUserOperation(parameters)
      // Slice accounts run on EntryPoint 0.9 (`createSliceWalletAccountBundler`).
      signed = getUserOperationHash({
        chainId,
        entryPointAddress: account.entryPoint.address,
        entryPointVersion: "0.9",
        userOperation: {
          ...parameters,
          sender: parameters.sender ?? account.address,
          signature
        }
      })
      return signature
    }
  }
  try {
    return await send(observed)
  } catch (error) {
    const refused = signed
    if (refused === null || !isSliceBundlerNonceUsedRejection(error))
      throw error
    let ran: boolean
    try {
      ran = await hasReceipt(refused)
    } catch {
      throw error
    }
    if (ran) return refused
    return send(account)
  }
}
