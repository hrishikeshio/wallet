import { productsModuleAbi } from "@slicekit/abi"
import { getProductsModuleAddress } from "@slicekit/abi/deployments"
import { encodeFunctionData, zeroAddress, zeroHash } from "viem"
import { encodeKernelCalls } from "../../kernel/execution"

export const checkoutCeremonyFixture = () => {
  const account = "0x1111111111111111111111111111111111111111" as const
  const calls = [
    {
      to: getProductsModuleAddress(31337),
      data: encodeFunctionData({
        abi: productsModuleAbi,
        functionName: "pay",
        args: [
          account,
          [
            {
              amount: 5n,
              currency: zeroAddress,
              data: [],
              recipient: account,
              slicerId: 1n
            }
          ],
          []
        ]
      }),
      value: 5n
    }
  ]
  const request = {
    account,
    calls,
    chainId: 31337,
    expiresAt: Date.now() + 60_000,
    nonce: zeroHash,
    surface: "checkout_frame",
    type: "slice-wallet:checkout-request",
    version: 1
  } as const
  const userOperation = {
    sender: account,
    callData: encodeKernelCalls(calls),
    callGasLimit: 100_000n,
    verificationGasLimit: 200_000n,
    preVerificationGas: 50_000n,
    maxFeePerGas: 2n,
    maxPriorityFeePerGas: 1n,
    nonce: 0n
  }
  return { request, userOperation }
}
