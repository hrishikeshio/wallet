import { describe, expect, test } from "bun:test"
import {
  createPublicClient,
  createWalletClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeErrorResult,
  encodeEventTopics,
  type Hex,
  keccak256,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { encodeKernelCalls } from "../kernel/execution"
import { getKernelReplayableRootNonceKey } from "../protocol/kernel"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import { getSliceWalletReplayableEntryPointHash } from "./operation"
import {
  createSliceWalletEoaRotationPayer,
  SliceWalletRotationPayerRefusalError
} from "./payers"

const chainId = base.id
const account = "0x7100000000000000000000000000000000000001" as const
const payer = privateKeyToAccount(
  "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356"
)
const userOperation: SliceWalletReplayableUserOperation = {
  callData: encodeKernelCalls([{ data: "0x", to: account, value: 0n }]),
  callGasLimit: 300_000n,
  maxFeePerGas: 2_000_000n,
  maxPriorityFeePerGas: 1_000_000n,
  nonce: getKernelReplayableRootNonceKey() << 64n,
  preVerificationGas: 60_000n,
  sender: account,
  signature: `0x${"ab".repeat(192)}`,
  verificationGasLimit: 200_000n
}
const operationHash = getSliceWalletReplayableEntryPointHash({
  chainId,
  userOperation
})

/**
 * A chain that answers what the payer asks, `dryRun` saying how EntryPoint
 * takes its `handleOps`: every request is kept, in order.
 */
const chainOf = (dryRun: () => void) => {
  const requests: { method: string; params: readonly unknown[] }[] = []
  let sent: Hex | null = null
  const request = async ({
    method,
    params = []
  }: {
    method: string
    params?: readonly unknown[]
  }) => {
    requests.push({ method, params })
    switch (method) {
      case "eth_chainId":
        return toHex(chainId)
      case "eth_blockNumber":
        return "0x10"
      case "eth_getBlockByNumber":
        return {
          baseFeePerGas: "0x3b9aca00",
          hash: `0x${"0b".repeat(32)}`,
          number: "0x10",
          timestamp: "0x1"
        }
      case "eth_maxPriorityFeePerGas":
        return "0xf4240"
      case "eth_getBalance":
        return toHex(10n ** 18n)
      case "eth_getTransactionCount":
        return "0x0"
      case "eth_call": {
        const [{ data, to }] = params as [{ data: Hex; to: Hex }]
        const decoded = decodeFunctionData({ abi: entryPoint09Abi, data })
        if (to.toLowerCase() !== entryPoint09Address.toLowerCase())
          throw new Error("A call to another contract.")
        // The account's deposit covers the prefund: no top-up is sent.
        if (decoded.functionName === "balanceOf")
          return encodeAbiParameters([{ type: "uint256" }], [10n ** 18n])
        if (decoded.functionName !== "handleOps")
          throw new Error(`Unexpected call: ${decoded.functionName}`)
        dryRun()
        return "0x"
      }
      case "eth_sendRawTransaction": {
        const [raw] = params as [Hex]
        sent = keccak256(raw)
        return sent
      }
      case "eth_getTransactionReceipt":
        return sent === null
          ? null
          : {
              blockHash: `0x${"0b".repeat(32)}`,
              blockNumber: "0x10",
              contractAddress: null,
              cumulativeGasUsed: "0x60000",
              effectiveGasPrice: "0x3b9aca00",
              from: payer.address,
              gasUsed: "0x60000",
              logs: [
                {
                  address: entryPoint09Address,
                  blockHash: `0x${"0b".repeat(32)}`,
                  blockNumber: "0x10",
                  data: encodeAbiParameters(
                    [
                      { type: "uint256" },
                      { type: "bool" },
                      { type: "uint256" },
                      { type: "uint256" }
                    ],
                    [userOperation.nonce, true, 5n, 300_000n]
                  ),
                  logIndex: "0x0",
                  removed: false,
                  topics: encodeEventTopics({
                    abi: entryPoint09Abi,
                    args: {
                      paymaster: "0x0000000000000000000000000000000000000000",
                      sender: account,
                      userOpHash: operationHash
                    },
                    eventName: "UserOperationEvent"
                  }),
                  transactionHash: sent,
                  transactionIndex: "0x0"
                }
              ],
              logsBloom: `0x${"00".repeat(256)}`,
              status: "0x1",
              to: entryPoint09Address,
              transactionHash: sent,
              transactionIndex: "0x0",
              type: "0x2"
            }
      default:
        throw new Error(`Unexpected request: ${method}`)
    }
  }
  const transport = custom({ request })
  return {
    payer: createSliceWalletEoaRotationPayer({
      account,
      chainId,
      client: createPublicClient({ chain: base, transport }),
      walletClient: createWalletClient({
        account: payer,
        chain: base,
        transport
      })
    }),
    requests
  }
}

/** The revert a node answers a call with: EntryPoint's error data. */
const reverting = (data: Hex) => () => {
  throw Object.assign(new Error("execution reverted"), { code: 3, data })
}

describe("an externally owned account paying for a change", () => {
  test("runs handleOps before it signs anything, and reads the operation's event", async () => {
    const { payer: eoa, requests } = chainOf(() => {})
    expect(await eoa.submit(userOperation)).toEqual({
      blockNumber: 16n,
      success: true,
      transactionHash: expect.stringMatching(/^0x[0-9a-f]{64}$/)
    })
    const methods = requests.map(({ method }) => method)
    const dryRun = requests.findIndex(
      ({ method, params }) =>
        method === "eth_call" &&
        decodeFunctionData({
          abi: entryPoint09Abi,
          data: (params as [{ data: Hex }])[0].data
        }).functionName === "handleOps"
    )
    expect(dryRun).toBeGreaterThan(-1)
    expect(dryRun).toBeLessThan(methods.indexOf("eth_sendRawTransaction"))
    // The dry run is the transaction it then sends: from the payer, to
    // EntryPoint, the operation repaying the payer.
    const asked = requests[dryRun]
    if (asked === undefined) throw new Error("No dry run.")
    const [call] = asked.params as [{ data: Hex; from: Hex }]
    expect(call.from).toBe(payer.address)
    const decoded = decodeFunctionData({
      abi: entryPoint09Abi,
      data: call.data
    })
    expect(decoded.functionName === "handleOps" && decoded.args[1]).toBe(
      payer.address
    )
  })

  test("sends nothing EntryPoint would refuse, and names its AA code", async () => {
    const { payer: eoa, requests } = chainOf(
      reverting(
        encodeErrorResult({
          abi: entryPoint09Abi,
          args: [0n, "AA21 didn't pay prefund"],
          errorName: "FailedOp"
        })
      )
    )
    const refused = eoa.submit(userOperation)
    await expect(refused).rejects.toThrow(SliceWalletRotationPayerRefusalError)
    await expect(refused).rejects.toThrow("AA21")
    expect(
      requests.some(({ method }) => method === "eth_sendRawTransaction")
    ).toBe(false)
  })

  test("sends nothing for a revert that names no operation", async () => {
    const { payer: eoa, requests } = chainOf(reverting("0x"))
    await expect(eoa.submit(userOperation)).rejects.toThrow(
      `EntryPoint would refuse the operation on chain ${chainId}.`
    )
    expect(
      requests.some(({ method }) => method === "eth_sendRawTransaction")
    ).toBe(false)
  })

  test("reports a node that doesn't answer the dry run as no refusal, and sends nothing", async () => {
    const { payer: eoa, requests } = chainOf(() => {
      throw new Error("fetch failed")
    })
    const failed = eoa.submit(userOperation)
    await expect(failed).rejects.toThrow("fetch failed")
    await expect(failed).rejects.not.toBeInstanceOf(
      SliceWalletRotationPayerRefusalError
    )
    expect(
      requests.some(({ method }) => method === "eth_sendRawTransaction")
    ).toBe(false)
  })
})
