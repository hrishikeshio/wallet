import { type Hex, hexToBigInt, type Transport } from "viem"
import {
  createBundlerClient,
  entryPoint09Address,
  formatUserOperationRequest
} from "viem/account-abstraction"
import type { SliceWalletPublicClient } from "../types/account"
import type { SliceWalletRotationGas } from "../types/rotation"
import { estimateSliceWalletRotationFees } from "./change"
import { toSliceWalletReplayableViemUserOperation } from "./operation"

/** Room above an estimate: a chain applied later may need a little more. */
const withHeadroom = (value: bigint) => (value * 13n) / 10n

/**
 * A chain's gas for a replayable operation: the bundler's estimate of it,
 * signed with `stubSignature`, plus room, and the chain's fees. Only a chain
 * at the operation's nonce can estimate it.
 */
export const estimateSliceWalletReplayableGas = async ({
  client,
  stubSignature,
  transport,
  userOperation
}: {
  client: SliceWalletPublicClient
  stubSignature: Hex
  transport: Transport
  userOperation: { callData: Hex; nonce: bigint; sender: `0x${string}` }
}): Promise<SliceWalletRotationGas> => {
  const fees = await estimateSliceWalletRotationFees(client)
  const bundler = createBundlerClient({ client, transport })
  const estimate = await bundler.request({
    method: "eth_estimateUserOperationGas",
    params: [
      formatUserOperationRequest(
        toSliceWalletReplayableViemUserOperation({
          ...fees,
          ...userOperation,
          callGasLimit: 0n,
          preVerificationGas: 0n,
          signature: stubSignature,
          verificationGasLimit: 0n
        })
      ),
      entryPoint09Address
    ]
  })
  return {
    ...fees,
    callGasLimit: withHeadroom(hexToBigInt(estimate.callGasLimit)),
    preVerificationGas: withHeadroom(hexToBigInt(estimate.preVerificationGas)),
    verificationGasLimit: withHeadroom(
      hexToBigInt(estimate.verificationGasLimit)
    )
  }
}
