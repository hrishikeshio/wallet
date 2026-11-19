import { http } from "viem"
import {
  createBundlerClient,
  createPaymasterClient,
  formatUserOperationRequest,
  type UserOperation
} from "viem/account-abstraction"
import { createSliceWalletUserOperationFees } from "../../protocol/execution/utils/userOperationFees"
import { sliceKernelConfig } from "../../protocol/index"
import type {
  CreateSliceKernelPasskeyBundlerClient,
  CreateSliceKernelPasskeyPaymasterClient
} from "../../types/accountClient"

/** The bundler and paymaster clients a Kernel passkey transport uses unless given its own. */
export const createDefaultSliceKernelPasskeyBundlerClient: CreateSliceKernelPasskeyBundlerClient =
  ({ bundlerUrl, chain, client }) => {
    const bundlerClient = createBundlerClient({
      chain,
      client,
      transport: http(bundlerUrl),
      userOperation: createSliceWalletUserOperationFees(client)
    })

    return {
      prepareUserOperation: (parameters) => {
        const { account, paymaster, paymasterContext } = parameters
        if (parameters.calls !== undefined) {
          return bundlerClient.prepareUserOperation({
            account,
            calls: parameters.calls,
            ...(paymaster === undefined ? {} : { paymaster }),
            ...(paymasterContext === undefined ? {} : { paymasterContext })
          }) as Promise<UserOperation<"0.9">>
        }
        return bundlerClient.prepareUserOperation({
          account,
          callData: parameters.callData,
          ...(parameters.factory === undefined
            ? {}
            : { factory: parameters.factory }),
          ...(parameters.factoryData === undefined
            ? {}
            : { factoryData: parameters.factoryData }),
          nonce: parameters.nonce,
          ...(parameters.parameters === undefined
            ? {}
            : { parameters: parameters.parameters }),
          ...(paymaster === undefined ? {} : { paymaster }),
          ...(paymasterContext === undefined ? {} : { paymasterContext })
        }) as Promise<UserOperation<"0.9">>
      },
      sendPreparedUserOperation: (userOperation) =>
        bundlerClient.request(
          {
            method: "eth_sendUserOperation",
            params: [
              formatUserOperationRequest(userOperation),
              sliceKernelConfig.entryPoint
            ]
          },
          { retryCount: 0 }
        ),
      sendUserOperation: async ({
        account,
        calls,
        paymaster,
        paymasterContext
      }) =>
        bundlerClient.sendUserOperation({
          account,
          calls,
          ...(paymaster !== undefined ? { paymaster } : {}),
          ...(paymasterContext === undefined ? {} : { paymasterContext })
        }),
      waitForUserOperationReceipt: ({ hash }) =>
        bundlerClient.waitForUserOperationReceipt({ hash })
    }
  }

export const createDefaultSliceKernelPasskeyPaymasterClient: CreateSliceKernelPasskeyPaymasterClient =
  ({ paymasterUrl }) => {
    const paymasterClient = createPaymasterClient({
      // A refusal is the answer: asking again changes nothing.
      transport: http(paymasterUrl, { retryCount: 0 })
    })

    return {
      getPaymasterData: (parameters) =>
        paymasterClient.getPaymasterData(parameters),
      getPaymasterStubData: (parameters) =>
        paymasterClient.getPaymasterStubData(parameters)
    }
  }
