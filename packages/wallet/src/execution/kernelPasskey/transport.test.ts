import { describe, expect, it, mock } from "bun:test"
import {
  type Address,
  createPublicClient,
  type Hex,
  http,
  RpcRequestError
} from "viem"
import {
  entryPoint09Address,
  type GetPaymasterDataReturnType,
  type GetPaymasterStubDataReturnType,
  type UserOperation
} from "viem/account-abstraction"
import { anvil, base } from "viem/chains"
import { getSliceWalletPaymasterUrl } from "../../protocol/chains"
import {
  type SliceBundlerRetryReason,
  sliceBundlerRetryDataCode,
  sliceBundlerRetryRpcCode,
  sliceKernelPasskeyBackend
} from "../../protocol/execution"
import { createTestTransactionReceipt } from "../../test/transactionReceipt"
import type { SliceWalletKernelAccount } from "../../types/account"
import type {
  SliceKernelPasskeyBundlerClient,
  SliceKernelPasskeyBundlerReceipt,
  SliceKernelPasskeyPaymasterClient,
  SliceKernelPasskeySendUserOperationParameters
} from "../../types/accountClient"
import { SliceAccountClientExecutionError } from "../utils/sliceAccountClient"
import {
  getSliceWalletPermissionUnavailableReason,
  SliceWalletExecutionKeyRemovedError
} from "../utils/slicePermissionErrors"
import { createSliceKernelPasskeyTransport } from "./transport"

const accountAddress =
  "0x0000000000000000000000000000000000000001" satisfies Address
const otherAddress =
  "0x0000000000000000000000000000000000000002" satisfies Address
const targetAddress =
  "0x0000000000000000000000000000000000000003" satisfies Address
const bundlerUrl = "https://shop.test/api/bundler"
const paymasterUrl = "https://shop.test/api/paymaster"
const userOperationHash =
  "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" satisfies Hex
const replacementUserOperationHash =
  "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" satisfies Hex
const transactionHash =
  "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" satisfies Hex
const paymasterData = {
  paymasterAndData: "0x"
} satisfies GetPaymasterDataReturnType
const paymasterStubData = {
  paymasterAndData: "0x"
} satisfies GetPaymasterStubDataReturnType
const transactionReceipt = createTestTransactionReceipt(transactionHash)
const successfulBundlerReceipt = {
  // A paymaster paid: the account paid nothing.
  actualGasCost: 0n,
  receipt: transactionReceipt,
  success: true
} satisfies SliceKernelPasskeyBundlerReceipt
const client = createPublicClient({
  chain: base,
  transport: http("https://base.test")
})
const account = {
  address: accountAddress
} as never as SliceWalletKernelAccount
const call = {
  data: "0x1234",
  to: targetAddress,
  value: 1n
} satisfies { data: Hex; to: Address; value: bigint }
const preparedUserOperation = {
  callData: "0x1234",
  callGasLimit: 100_000n,
  maxFeePerGas: 1n,
  maxPriorityFeePerGas: 1n,
  nonce: 0n,
  preVerificationGas: 50_000n,
  sender: accountAddress,
  signature: "0x",
  verificationGasLimit: 100_000n
} satisfies UserOperation<"0.9">
const preparedUserOperationHash =
  "0x460aed4edc349926c5aec7198805621e49186b26609e610e38e2603c4d68c353" satisfies Hex
const signingAccount = {
  ...account,
  signUserOperation: mock(async () => "0x1234" as Hex)
} as SliceWalletKernelAccount

const createKernelUserOperationRequest = (
  accountOverride: Address = accountAddress
) => ({
  account: accountOverride,
  backend: sliceKernelPasskeyBackend,
  calls: [call],
  chainId: base.id
})

const createRetryRpcError = (reason: SliceBundlerRetryReason) =>
  new RpcRequestError({
    body: {
      id: 1,
      jsonrpc: "2.0",
      method: "eth_sendUserOperation",
      params: []
    },
    error: {
      code: sliceBundlerRetryRpcCode,
      data: {
        code: sliceBundlerRetryDataCode,
        provider: "alto-v2",
        reason,
        version: "1"
      },
      message: "Bundler rejected the user operation fee parameters."
    },
    url: bundlerUrl
  })

describe("createSliceKernelPasskeyTransport", () => {
  it("sends user operations through the configured bundler and paymaster", async () => {
    const paymaster = {
      getPaymasterData: mock(async () => paymasterData),
      getPaymasterStubData: mock(async () => paymasterStubData)
    } satisfies SliceKernelPasskeyPaymasterClient
    const sendUserOperation = mock(
      async (
        parameters: SliceKernelPasskeySendUserOperationParameters
      ): Promise<Hex> => {
        expect(parameters).toEqual({
          account,
          calls: [call],
          paymaster
        })
        return userOperationHash
      }
    )
    const bundlerClient = {
      sendUserOperation,
      waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
    } satisfies SliceKernelPasskeyBundlerClient
    const createBundlerClient = mock(() => bundlerClient)
    const createPaymasterClient = mock(() => paymaster)
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl,
      client,
      createBundlerClient,
      createPaymasterClient
    })

    const result = await transport.submitCalls({
      ...createKernelUserOperationRequest(),
      paymasterUrl
    })

    expect(result).toEqual({ executionId: userOperationHash })
    expect(createBundlerClient).toHaveBeenCalledWith({
      bundlerUrl,
      chain: base,
      client
    })
    expect(createPaymasterClient).toHaveBeenCalledWith({ paymasterUrl })
    expect(sendUserOperation).toHaveBeenCalledTimes(1)
  })

  it("uses an explicit request-scoped paymaster on non-Base chains", async () => {
    const paymaster = {
      getPaymasterData: mock(async () => paymasterData),
      getPaymasterStubData: mock(async () => paymasterStubData)
    } satisfies SliceKernelPasskeyPaymasterClient
    const sendUserOperation = mock(
      async (
        parameters: SliceKernelPasskeySendUserOperationParameters
      ): Promise<Hex> => {
        expect(parameters).toEqual({ account, calls: [call], paymaster })
        return userOperationHash
      }
    )
    const bundlerClient = {
      sendUserOperation,
      waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
    } satisfies SliceKernelPasskeyBundlerClient
    const createPaymasterClient = mock(() => paymaster)
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl,
      chain: anvil,
      client,
      createBundlerClient: () => bundlerClient,
      createPaymasterClient
    })

    const result = await transport.submitCalls({
      ...createKernelUserOperationRequest(),
      chainId: anvil.id,
      paymasterUrl
    })

    expect(result).toEqual({ executionId: userOperationHash })
    expect(createPaymasterClient).toHaveBeenCalledWith({ paymasterUrl })
  })

  it("maps EntryPoint receipt success, revert reason, and transaction hash", async () => {
    const bundlerClient = {
      sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
      waitForUserOperationReceipt: mock(
        async ({
          hash
        }: {
          hash: Hex
        }): Promise<SliceKernelPasskeyBundlerReceipt> => {
          expect(hash).toBe(userOperationHash)
          return {
            actualGasCost: 0n,
            reason: "Slice purchase reverted",
            receipt: transactionReceipt,
            success: false
          }
        }
      )
    } satisfies SliceKernelPasskeyBundlerClient
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl,
      client,
      createBundlerClient: () => bundlerClient
    })

    await expect(
      transport.waitForExecutionReceipt({ executionId: userOperationHash })
    ).resolves.toEqual({
      receipt: transactionReceipt,
      revertReason: "Slice purchase reverted",
      success: false,
      transactionHash
    })
  })

  it("reports the fee the account paid where no paymaster paid it", async () => {
    const transportPaidBy = (paymaster?: Address) =>
      createSliceKernelPasskeyTransport({
        account,
        bundlerUrl,
        client,
        createBundlerClient: () => ({
          sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
          waitForUserOperationReceipt: mock(async () => ({
            actualGasCost: 1_400_000_000_000n,
            ...(paymaster === undefined ? {} : { paymaster }),
            receipt: transactionReceipt,
            success: true
          }))
        })
      })
    const read = (paymaster?: Address) =>
      transportPaidBy(paymaster).waitForExecutionReceipt({
        executionId: userOperationHash
      })

    expect((await read()).accountPaidFee).toBe(1_400_000_000_000n)
    expect(
      (await read("0x0000000000000000000000000000000000000000")).accountPaidFee
    ).toBe(1_400_000_000_000n)
    expect(await read(otherAddress)).not.toHaveProperty("accountPaidFee")
  })

  it("sends to the passkey what the account can't fund, and what Slice's co-signer refuses past the key's limits", async () => {
    // Slice ID's paymaster refuses this one operation, naming no pause, so
    // the transport prepares it again for the account to pay.
    const refusedBySliceId = new RpcRequestError({
      body: { id: 1, jsonrpc: "2.0", method: "pm_getPaymasterStubData" },
      error: {
        code: -32000,
        message: "No Slice ID paymaster sponsors this operation"
      },
      url: getSliceWalletPaymasterUrl(base.id) ?? ""
    })
    const failPreparation = async (failure: Error, sponsored: boolean) =>
      (await createSliceKernelPasskeyTransport({
        account: signingAccount,
        bundlerUrl,
        client,
        createPaymasterClient: () => ({
          getPaymasterData: mock(async () => paymasterData),
          getPaymasterStubData: mock(async () => paymasterStubData)
        }),
        createBundlerClient: () => ({
          prepareUserOperation: mock(
            async (parameters: {
              paymaster?: SliceKernelPasskeyPaymasterClient
            }) => {
              if (!sponsored && parameters.paymaster !== undefined)
                throw refusedBySliceId
              throw failure
            }
          ),
          sendPreparedUserOperation: mock(
            async (): Promise<Hex> => userOperationHash
          ),
          sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
          waitForUserOperationReceipt: mock(
            async () => successfulBundlerReceipt
          )
        })
      })
        .submitCalls({
          ...createKernelUserOperationRequest(),
          ...(sponsored ? { paymasterUrl } : {})
        })
        .then(
          () => null,
          (caught: SliceAccountClientExecutionError) => caught
        )) as SliceAccountClientExecutionError
    const unfunded = new Error("UserOperation reverted during simulation", {
      cause: new Error("AA21 didn't pay prefund")
    })

    // Slice ID's paymaster doesn't sponsor it: the account pays.
    const accountPays = await failPreparation(unfunded, false)
    expect(accountPays.fallbackReason).toBe("unfunded")
    expect(accountPays.wasBroadcast).toBe(false)
    // Where a paymaster pays, the account's balance isn't why it failed.
    expect((await failPreparation(unfunded, true)).fallbackReason).toBeNull()
    for (const code of ["fee_allowance_exceeded", "gas_limits_exceeded"])
      expect(
        (await failPreparation(new Error(`{"error":"${code}"}`), true))
          .fallbackReason
      ).toBe("outside-policy")
  })

  it("marks preparation failures as definitely not broadcast", async () => {
    const sendPreparedUserOperation = mock(
      async (): Promise<Hex> => userOperationHash
    )
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation: mock(async () => {
          throw new Error("gas estimation rejected")
        }),
        sendPreparedUserOperation,
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })

    const error = await transport
      .submitCalls(createKernelUserOperationRequest())
      .then(
        () => null,
        (caught: Error) => caught
      )

    expect(error).toBeInstanceOf(SliceAccountClientExecutionError)
    expect((error as SliceAccountClientExecutionError).wasBroadcast).toBe(false)
    expect(
      (error as SliceAccountClientExecutionError).fallbackReason
    ).toBeNull()
    expect(sendPreparedUserOperation).not.toHaveBeenCalled()
  })

  it("reports a removed execution key as unsent, with the key's error as its cause", async () => {
    const removed = new SliceWalletExecutionKeyRemovedError({
      account: accountAddress,
      chainId: base.id,
      permissionId: "0x12345678"
    })
    const sendPreparedUserOperation = mock(
      async (): Promise<Hex> => userOperationHash
    )
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      beforeSubmitUserOperation: mock(async () => undefined),
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        // viem's preparation asks the account for its stub signature first.
        prepareUserOperation: mock(async () => {
          throw removed
        }),
        sendPreparedUserOperation,
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })

    const error = await transport
      .submitCalls(createKernelUserOperationRequest())
      .then(
        () => null,
        (caught: Error) => caught
      )

    expect(error).toBeInstanceOf(SliceAccountClientExecutionError)
    expect(error).toMatchObject({
      cause: removed,
      fallbackReason: null,
      wasBroadcast: false
    })
    expect(getSliceWalletPermissionUnavailableReason(error as Error)).toBe(
      "revoked"
    )
    expect(sendPreparedUserOperation).not.toHaveBeenCalled()
  })

  it("drops orphan paymaster estimates from self-funded operations", async () => {
    const selfFundedEstimate = {
      ...preparedUserOperation,
      paymasterData: "0x",
      paymasterPostOpGasLimit: 0n,
      paymasterVerificationGasLimit: 0n
    } satisfies UserOperation<"0.9">
    const signUserOperation = mock(async (operation: UserOperation<"0.9">) => {
      expect(operation).toEqual(preparedUserOperation)
      return "0x1234" as Hex
    })
    const sendPreparedUserOperation = mock(
      async (): Promise<Hex> => userOperationHash
    )
    const transport = createSliceKernelPasskeyTransport({
      account: {
        ...account,
        signUserOperation
      } as SliceWalletKernelAccount,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation: mock(async () => selfFundedEstimate),
        sendPreparedUserOperation,
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })

    await expect(
      transport.submitCalls(createKernelUserOperationRequest())
    ).resolves.toEqual({ executionId: userOperationHash })

    expect(signUserOperation).toHaveBeenCalledTimes(1)
    expect(sendPreparedUserOperation).toHaveBeenCalledWith({
      ...preparedUserOperation,
      signature: "0x1234"
    })
  })

  it.each([
    {
      code: -32500,
      message: "AA24 signature error",
      reason: "bundler-rejected"
    },
    {
      code: -32000,
      message:
        "precheck failed: sender balance and deposit together is 0 but must be at least 120 to pay for this operation",
      reason: "unfunded"
    }
  ])(
    "classifies a refused submission as $reason",
    async ({ code, message, reason }) => {
      const rpcError = new RpcRequestError({
        body: {
          id: 1,
          jsonrpc: "2.0",
          method: "eth_sendUserOperation",
          params: []
        },
        error: { code, message },
        url: bundlerUrl
      })
      const transport = createSliceKernelPasskeyTransport({
        account: signingAccount,
        bundlerUrl,
        client,
        createBundlerClient: () => ({
          prepareUserOperation: mock(async () => preparedUserOperation),
          sendPreparedUserOperation: mock(async (): Promise<Hex> => {
            throw rpcError
          }),
          sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
          waitForUserOperationReceipt: mock(
            async () => successfulBundlerReceipt
          )
        })
      })

      const error = await transport
        .submitCalls(createKernelUserOperationRequest())
        .then(
          () => null,
          (caught: Error) => caught
        )

      expect(error).toBeInstanceOf(SliceAccountClientExecutionError)
      expect((error as SliceAccountClientExecutionError).wasBroadcast).toBe(
        false
      )
      expect((error as SliceAccountClientExecutionError).fallbackReason).toBe(
        reason
      )
    }
  )

  it("reprices exactly once after an explicit fee-floor rejection", async () => {
    const repricedUserOperation = {
      ...preparedUserOperation,
      maxFeePerGas: 2n,
      maxPriorityFeePerGas: 2n,
      paymasterData: "0x",
      paymasterPostOpGasLimit: 0n,
      paymasterVerificationGasLimit: 0n
    } satisfies UserOperation<"0.9">
    const prepareUserOperation = mock(
      async (
        parameters: Parameters<
          NonNullable<SliceKernelPasskeyBundlerClient["prepareUserOperation"]>
        >[0]
      ) =>
        parameters.calls === undefined
          ? repricedUserOperation
          : preparedUserOperation
    )
    const sendPreparedUserOperation = mock(
      async (operation: UserOperation<"0.9">): Promise<Hex> => {
        if (operation.maxFeePerGas === 1n) {
          throw createRetryRpcError("fee_floor")
        }
        return replacementUserOperationHash
      }
    )
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation,
        sendPreparedUserOperation,
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })

    await expect(
      transport.submitCalls(createKernelUserOperationRequest())
    ).resolves.toEqual({ executionId: replacementUserOperationHash })
    expect(prepareUserOperation).toHaveBeenCalledTimes(2)
    expect(prepareUserOperation.mock.calls[1]?.[0]).toMatchObject({
      callData: preparedUserOperation.callData,
      nonce: preparedUserOperation.nonce,
      parameters: ["fees", "gas", "paymaster", "signature"]
    })
    expect(sendPreparedUserOperation).toHaveBeenCalledTimes(2)
  })

  it("freezes canonical paymaster context across preparation and repricing", async () => {
    const context = {
      policy: { tier: "checkout", version: 1 },
      projectId: "slice"
    }
    const stubContexts: string[] = []
    const dataContexts: string[] = []
    const getPaymasterStubData = mock(
      async (
        parameters: Parameters<
          SliceKernelPasskeyPaymasterClient["getPaymasterStubData"]
        >[0]
      ) => {
        stubContexts.push(JSON.stringify(parameters.context))
        return paymasterStubData
      }
    )
    const getPaymasterData = mock(
      async (
        parameters: Parameters<
          SliceKernelPasskeyPaymasterClient["getPaymasterData"]
        >[0]
      ) => {
        dataContexts.push(JSON.stringify(parameters.context))
        return paymasterData
      }
    )
    const prepareUserOperation = mock(
      async (
        parameters: Parameters<
          NonNullable<SliceKernelPasskeyBundlerClient["prepareUserOperation"]>
        >[0]
      ) => {
        const paymasterParameters = {
          ...preparedUserOperation,
          chainId: base.id,
          context: parameters.paymasterContext,
          entryPointAddress: entryPoint09Address
        }
        await parameters.paymaster?.getPaymasterStubData(paymasterParameters)
        await parameters.paymaster?.getPaymasterData(paymasterParameters)
        return parameters.calls === undefined
          ? { ...preparedUserOperation, maxFeePerGas: 2n }
          : preparedUserOperation
      }
    )
    let sendCount = 0
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation,
        sendPreparedUserOperation: mock(async (): Promise<Hex> => {
          sendCount += 1
          if (sendCount === 1) {
            context.projectId = "mutated"
            throw createRetryRpcError("fee_floor")
          }
          return replacementUserOperationHash
        }),
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      }),
      createPaymasterClient: () => ({
        getPaymasterData,
        getPaymasterStubData
      })
    })

    await expect(
      transport.submitCalls({
        ...createKernelUserOperationRequest(),
        paymasterContext: context,
        paymasterUrl
      })
    ).resolves.toEqual({ executionId: replacementUserOperationHash })
    expect(stubContexts).toEqual([
      '{"policy":{"tier":"checkout","version":1},"projectId":"slice"}',
      '{"policy":{"tier":"checkout","version":1},"projectId":"slice"}'
    ])
    expect(dataContexts).toEqual(stubContexts)
    expect(getPaymasterStubData).toHaveBeenCalledTimes(2)
    expect(getPaymasterData).toHaveBeenCalledTimes(2)
  })

  it("does not retry an untracked replacement or malformed retry marker", async () => {
    for (const [rpcError, definiteRefusal] of [
      [createRetryRpcError("replacement_underpriced"), true],
      [
        new RpcRequestError({
          body: { id: 1, jsonrpc: "2.0", method: "eth_sendUserOperation" },
          error: {
            code: sliceBundlerRetryRpcCode,
            data: {
              code: sliceBundlerRetryDataCode,
              provider: "alto-v2",
              reason: "fee_floor-near-match",
              version: "1"
            },
            message: "Bundler rejected the user operation fee parameters."
          },
          url: bundlerUrl
        }),
        false
      ]
    ] as const) {
      const prepareUserOperation = mock(async () => preparedUserOperation)
      const sendPreparedUserOperation = mock(async () => {
        throw rpcError
      })
      const transport = createSliceKernelPasskeyTransport({
        account: signingAccount,
        bundlerUrl,
        client,
        createBundlerClient: () => ({
          prepareUserOperation,
          sendPreparedUserOperation,
          sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
          waitForUserOperationReceipt: mock(
            async () => successfulBundlerReceipt
          )
        })
      })

      const refusal = transport.submitCalls(createKernelUserOperationRequest())
      if (definiteRefusal)
        await expect(refusal).rejects.toMatchObject({ wasBroadcast: false })
      else await expect(refusal).rejects.toBe(rpcError)
      expect(prepareUserOperation).toHaveBeenCalledTimes(1)
      expect(sendPreparedUserOperation).toHaveBeenCalledTimes(1)
    }
  })

  it("rejects a repriced operation that changes proposal-bound fields", async () => {
    const changedUserOperation = {
      ...preparedUserOperation,
      callData: "0xabcd",
      maxFeePerGas: 2n
    } satisfies UserOperation<"0.9">
    const prepareUserOperation = mock(
      async (
        parameters: Parameters<
          NonNullable<SliceKernelPasskeyBundlerClient["prepareUserOperation"]>
        >[0]
      ) =>
        parameters.calls === undefined
          ? changedUserOperation
          : preparedUserOperation
    )
    const sendPreparedUserOperation = mock(async () => {
      throw createRetryRpcError("fee_floor")
    })
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation,
        sendPreparedUserOperation,
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })

    await expect(
      transport.submitCalls(createKernelUserOperationRequest())
    ).rejects.toThrow("Repriced user operation changed proposal-bound fields.")
    expect(sendPreparedUserOperation).toHaveBeenCalledTimes(1)
  })

  it("retries a tracked same-proposal replacement and watches both hashes", async () => {
    const repricedUserOperation = {
      ...preparedUserOperation,
      maxFeePerGas: 2n,
      maxPriorityFeePerGas: 2n
    } satisfies UserOperation<"0.9">
    const prepareUserOperation = mock(
      async (
        parameters: Parameters<
          NonNullable<SliceKernelPasskeyBundlerClient["prepareUserOperation"]>
        >[0]
      ) =>
        parameters.calls === undefined
          ? repricedUserOperation
          : preparedUserOperation
    )
    let sendCount = 0
    const sendPreparedUserOperation = mock(async (): Promise<Hex> => {
      sendCount += 1
      if (sendCount === 1) return userOperationHash
      if (sendCount === 2) {
        throw createRetryRpcError("replacement_underpriced")
      }
      return replacementUserOperationHash
    })
    const receiptHashes: Hex[] = []
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation,
        sendPreparedUserOperation,
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async ({ hash }) => {
          receiptHashes.push(hash)
          if (hash === userOperationHash) throw new Error("not included")
          return successfulBundlerReceipt
        })
      })
    })

    await transport.submitCalls(createKernelUserOperationRequest())
    const replacement = await transport.submitCalls(
      createKernelUserOperationRequest()
    )
    await expect(
      transport.waitForExecutionReceipt(replacement)
    ).resolves.toMatchObject({ success: true })
    expect(sendPreparedUserOperation).toHaveBeenCalledTimes(3)
    expect(receiptHashes).toEqual([
      userOperationHash,
      replacementUserOperationHash
    ])
  })

  it("uses the quote from the mined candidate of a tracked replacement, even if it reverted", async () => {
    const repricedUserOperation = {
      ...preparedUserOperation,
      maxFeePerGas: 2n,
      maxPriorityFeePerGas: 2n
    } satisfies UserOperation<"0.9">
    const prepareUserOperation = mock(
      async (
        parameters: Parameters<
          NonNullable<SliceKernelPasskeyBundlerClient["prepareUserOperation"]>
        >[0]
      ) =>
        parameters.calls === undefined
          ? repricedUserOperation
          : preparedUserOperation
    )
    let sendCount = 0
    const sendPreparedUserOperation = mock(async (): Promise<Hex> => {
      sendCount += 1
      if (sendCount === 1) return userOperationHash
      if (sendCount === 2) {
        throw createRetryRpcError("replacement_underpriced")
      }
      return replacementUserOperationHash
    })
    const receiptHashes: Hex[] = []
    // As the permission account does: each quote belongs to the very object
    // it signed.
    const quotes = new WeakMap<object, "EUR" | "USD">()
    const transport = createSliceKernelPasskeyTransport({
      account: {
        ...signingAccount,
        signUserOperation: mock(
          async (
            operation: Parameters<
              SliceWalletKernelAccount["signUserOperation"]
            >[0]
          ) => {
            quotes.set(operation, operation.maxFeePerGas === 1n ? "EUR" : "USD")
            return "0x1234" as Hex
          }
        ),
        takeFeeQuote: (operation) => {
          const currency = quotes.get(operation)
          return currency === undefined ? undefined : { currency, price: 2000 }
        }
      },
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation,
        sendPreparedUserOperation,
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async ({ hash }) => {
          receiptHashes.push(hash)
          if (hash === replacementUserOperationHash)
            throw new Error("not included")
          return {
            ...successfulBundlerReceipt,
            actualGasCost: 1_000_000_000_000n,
            success: false
          }
        })
      })
    })

    await transport.submitCalls(createKernelUserOperationRequest())
    const replacement = await transport.submitCalls(
      createKernelUserOperationRequest()
    )
    await expect(
      transport.waitForExecutionReceipt(replacement)
    ).resolves.toMatchObject({
      accountPaidFee: 1_000_000_000_000n,
      accountPaidFeeFiat: { currency: "EUR", value: 0.002 },
      success: false
    })
    expect(sendPreparedUserOperation).toHaveBeenCalledTimes(3)
    expect(receiptHashes).toEqual([
      userOperationHash,
      replacementUserOperationHash
    ])
  })

  it("awaits persistence of the exact immutable signed payment before its only submission", async () => {
    const events: string[] = []
    let releasePersistence = () => {}
    let enteredPersistence = () => {}
    const persisted = new Promise<void>((resolve) => {
      releasePersistence = resolve
    })
    const entered = new Promise<void>((resolve) => {
      enteredPersistence = resolve
    })
    const beforeSubmitUserOperation = mock(
      async (parameters: {
        account: Address
        chainId: number
        userOperation: Readonly<UserOperation<"0.9">>
        userOperationHash: Hex
      }) => {
        events.push("persist")
        expect(parameters).toEqual({
          account: accountAddress,
          chainId: base.id,
          userOperation: { ...preparedUserOperation, signature: "0x1234" },
          userOperationHash: preparedUserOperationHash
        })
        expect(Object.isFrozen(parameters.userOperation)).toBe(true)
        enteredPersistence()
        await persisted
        events.push("persisted")
      }
    )
    const sendPreparedUserOperation = mock(
      async (operation: UserOperation<"0.9">): Promise<Hex> => {
        events.push("submit")
        expect(operation).toEqual({
          ...preparedUserOperation,
          signature: "0x1234"
        })
        expect(Object.isFrozen(operation)).toBe(true)
        return preparedUserOperationHash
      }
    )
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      beforeSubmitUserOperation,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation: mock(async () => preparedUserOperation),
        sendPreparedUserOperation,
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })
    const result = transport.submitCalls(createKernelUserOperationRequest())
    await entered
    expect(sendPreparedUserOperation).not.toHaveBeenCalled()
    releasePersistence()
    expect(await result).toEqual({ executionId: preparedUserOperationHash })
    expect(events).toEqual(["persist", "persisted", "submit"])
    expect(sendPreparedUserOperation).toHaveBeenCalledTimes(1)
  })

  it("never broadcasts when persistence fails or prepared submission is unavailable", async () => {
    const sendPreparedUserOperation = mock(
      async (): Promise<Hex> => preparedUserOperationHash
    )
    const sendUserOperation = mock(async (): Promise<Hex> => userOperationHash)
    const beforeSubmitUserOperation = mock(async () => {
      throw new Error("Payment journal could not be saved")
    })
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      beforeSubmitUserOperation,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation: mock(async () => preparedUserOperation),
        sendPreparedUserOperation,
        sendUserOperation,
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })
    const error = await transport
      .submitCalls(createKernelUserOperationRequest())
      .catch((caught: Error) => caught)
    expect(error).toBeInstanceOf(SliceAccountClientExecutionError)
    expect(error).toMatchObject({
      account: accountAddress,
      userOperationHash: preparedUserOperationHash,
      wasBroadcast: false
    })
    expect(sendPreparedUserOperation).not.toHaveBeenCalled()
    const unsupported = createSliceKernelPasskeyTransport({
      account: signingAccount,
      beforeSubmitUserOperation,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        sendUserOperation,
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })
    await expect(
      unsupported.submitCalls(createKernelUserOperationRequest())
    ).rejects.toMatchObject({ wasBroadcast: false })
    expect(sendUserOperation).not.toHaveBeenCalled()
    expect(beforeSubmitUserOperation).toHaveBeenCalledTimes(1)
  })

  it("retains the exact payment hash after unknown submission and disables repricing retries", async () => {
    const internalError = new RpcRequestError({
      body: {
        id: 1,
        jsonrpc: "2.0",
        method: "eth_sendUserOperation",
        params: []
      },
      error: {
        code: -32603,
        message: "Internal server failure after admission"
      },
      url: bundlerUrl
    })
    const serverError = new RpcRequestError({
      body: {
        id: 1,
        jsonrpc: "2.0",
        method: "eth_sendUserOperation",
        params: []
      },
      error: {
        code: -32000,
        message: "Upstream response lost after admission"
      },
      url: bundlerUrl
    })
    for (const submissionError of [
      new Error("Response lost"),
      internalError,
      serverError,
      createRetryRpcError("fee_floor")
    ]) {
      const prepareUserOperation = mock(async () => preparedUserOperation)
      const sendPreparedUserOperation = mock(async (): Promise<Hex> => {
        throw submissionError
      })
      const transport = createSliceKernelPasskeyTransport({
        account: signingAccount,
        beforeSubmitUserOperation: mock(async () => {}),
        bundlerUrl,
        client,
        createBundlerClient: () => ({
          prepareUserOperation,
          sendPreparedUserOperation,
          sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
          waitForUserOperationReceipt: mock(
            async () => successfulBundlerReceipt
          )
        })
      })
      const error = await transport
        .submitCalls(createKernelUserOperationRequest())
        .catch((caught: Error) => caught)
      expect(error).toMatchObject({
        account: accountAddress,
        userOperationHash: preparedUserOperationHash,
        wasBroadcast:
          !(submissionError instanceof RpcRequestError) ||
          [-32603, -32000].includes(submissionError.code)
      })
      expect(prepareUserOperation).toHaveBeenCalledTimes(1)
      expect(sendPreparedUserOperation).toHaveBeenCalledTimes(1)
    }
  })

  it("does not substitute a different bundler hash for the persisted signed payment", async () => {
    const transport = createSliceKernelPasskeyTransport({
      account: signingAccount,
      beforeSubmitUserOperation: mock(async () => {}),
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        prepareUserOperation: mock(async () => preparedUserOperation),
        sendPreparedUserOperation: mock(
          async (): Promise<Hex> => userOperationHash
        ),
        sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })
    await expect(
      transport.submitCalls(createKernelUserOperationRequest())
    ).rejects.toMatchObject({
      userOperationHash: preparedUserOperationHash,
      wasBroadcast: true
    })
  })

  it("emits optional user operation lifecycle events", async () => {
    const onUserOperationEvent = mock(() => {})
    const bundlerClient = {
      sendUserOperation: mock(async (): Promise<Hex> => userOperationHash),
      waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
    } satisfies SliceKernelPasskeyBundlerClient
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl,
      client,
      createBundlerClient: () => bundlerClient,
      onUserOperationEvent
    })

    await transport.submitCalls(createKernelUserOperationRequest())
    await transport.waitForExecutionReceipt({ executionId: userOperationHash })

    expect(onUserOperationEvent).toHaveBeenCalledWith({
      account: accountAddress,
      type: "userOperationSubmitted",
      userOperationHash
    })
    expect(onUserOperationEvent).toHaveBeenCalledWith({
      account: accountAddress,
      success: true,
      transactionHash,
      type: "userOperationReceipt",
      userOperationHash
    })
  })

  it("rejects requests for another account before submitting", async () => {
    const sendUserOperation = mock(async (): Promise<Hex> => userOperationHash)
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        sendUserOperation,
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })

    await expect(
      transport.submitCalls(createKernelUserOperationRequest(otherAddress))
    ).rejects.toThrow("Kernel passkey transport received a mismatched account.")
    expect(sendUserOperation).not.toHaveBeenCalled()
  })

  it("rejects requests for another chain before submitting", async () => {
    const sendUserOperation = mock(async (): Promise<Hex> => userOperationHash)
    const transport = createSliceKernelPasskeyTransport({
      account,
      bundlerUrl,
      client,
      createBundlerClient: () => ({
        sendUserOperation,
        waitForUserOperationReceipt: mock(async () => successfulBundlerReceipt)
      })
    })

    await expect(
      transport.submitCalls({
        ...createKernelUserOperationRequest(),
        chainId: 1
      })
    ).rejects.toThrow("Kernel passkey transport received a mismatched chain.")
    expect(sendUserOperation).not.toHaveBeenCalled()
  })
})
