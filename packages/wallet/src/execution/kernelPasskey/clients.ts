import { type Hex, hexToBigInt, http, isHex, numberToHex } from "viem"
import {
  createBundlerClient,
  createPaymasterClient,
  formatUserOperationRequest,
  type GetPaymasterStubDataParameters,
  type GetPaymasterStubDataReturnType,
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
  ({
    fetchSponsorshipRequest,
    paymasterUrl,
    signSponsorshipRequest,
    transport
  }) => {
    const paymasterClient = createPaymasterClient({
      // A refusal is the answer: asking again changes nothing.
      transport:
        transport === undefined
          ? http(paymasterUrl, {
              retryCount: 0,
              ...(fetchSponsorshipRequest === undefined &&
              signSponsorshipRequest === undefined
                ? {}
                : {
                    fetchFn: async (input, init) => {
                      const request = () =>
                        new Request(input, { ...init, redirect: "error" })
                      if (fetchSponsorshipRequest !== undefined)
                        return fetchSponsorshipRequest(request())
                      const signed =
                        (await signSponsorshipRequest?.(request()).catch(
                          request
                        )) ?? request()
                      return fetch(signed, { redirect: "error" })
                    }
                  })
            })
          : (parameters) => transport({ ...parameters, retryCount: 0 })
    })

    const requestPaymaster = async (
      method: "pm_getPaymasterData" | "pm_getPaymasterStubData",
      {
        chainId,
        context,
        entryPointAddress,
        ...operation
      }: GetPaymasterStubDataParameters
    ) => {
      const rpc = formatUserOperationRequest(operation)
      if (
        method === "pm_getPaymasterData" &&
        rpc.paymasterSignature !== undefined
      )
        rpc.paymasterSignature = "0x"
      const result = await paymasterClient.request({
        method,
        params: [
          {
            ...rpc,
            callGasLimit: rpc.callGasLimit ?? "0x0",
            preVerificationGas: rpc.preVerificationGas ?? "0x0",
            verificationGasLimit: rpc.verificationGasLimit ?? "0x0"
          },
          entryPointAddress,
          numberToHex(chainId),
          context
        ]
      })
      const metadata = {
        ...("isFinal" in result && typeof result.isFinal === "boolean"
          ? { isFinal: result.isFinal }
          : {}),
        ...("sponsor" in result && result.sponsor
          ? { sponsor: result.sponsor }
          : {})
      }
      if (result.paymasterAndData)
        return { ...metadata, paymasterAndData: result.paymasterAndData }
      return {
        ...metadata,
        ...(result.paymaster ? { paymaster: result.paymaster } : {}),
        ...(result.paymasterData
          ? { paymasterData: result.paymasterData }
          : {}),
        ...(result.paymasterPostOpGasLimit
          ? {
              paymasterPostOpGasLimit: hexToBigInt(
                result.paymasterPostOpGasLimit
              )
            }
          : {}),
        ...(result.paymasterVerificationGasLimit
          ? {
              paymasterVerificationGasLimit: hexToBigInt(
                result.paymasterVerificationGasLimit
              )
            }
          : {}),
        ...("paymasterSignature" in result &&
        isHex(result.paymasterSignature, { strict: true })
          ? { paymasterSignature: result.paymasterSignature }
          : {})
      } as GetPaymasterStubDataReturnType & { paymasterSignature?: Hex }
    }
    return {
      getPaymasterData: (parameters) =>
        requestPaymaster("pm_getPaymasterData", parameters),
      getPaymasterStubData: (parameters) =>
        requestPaymaster("pm_getPaymasterStubData", parameters)
    }
  }
