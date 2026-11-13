import {
  BaseError,
  type Chain,
  numberToHex,
  RpcError,
  RpcRequestError,
  type Transport
} from "viem"
import type { SliceWalletProviderValue } from "../types"
import { SliceWalletProviderRpcError } from "./errors"

const forwardedRpcMethods = new Set([
  "eth_blockNumber",
  "eth_call",
  "eth_estimateGas",
  "eth_feeHistory",
  "eth_gasPrice",
  "eth_getBalance",
  "eth_getBlockByHash",
  "eth_getBlockByNumber",
  "eth_getBlockTransactionCountByHash",
  "eth_getBlockTransactionCountByNumber",
  "eth_getCode",
  "eth_getFilterChanges",
  "eth_getFilterLogs",
  "eth_getLogs",
  "eth_getProof",
  "eth_getStorageAt",
  "eth_getTransactionByHash",
  "eth_getTransactionCount",
  "eth_getTransactionReceipt",
  "eth_maxPriorityFeePerGas",
  "eth_newBlockFilter",
  "eth_newFilter",
  "eth_newPendingTransactionFilter",
  "eth_sendRawTransaction",
  "eth_syncing",
  "eth_uninstallFilter",
  "web3_clientVersion"
])

export const isSliceWalletForwardedRpcMethod = (method: string) =>
  forwardedRpcMethods.has(method)

export const forwardSliceWalletRpc = async ({
  fetch,
  method,
  params,
  rpcUrl
}: {
  fetch: typeof globalThis.fetch
  method: string
  params: SliceWalletProviderValue | undefined
  rpcUrl: string
}) => {
  if (!isSliceWalletForwardedRpcMethod(method)) {
    return { handled: false as const }
  }
  const response = await fetch(rpcUrl, {
    body: JSON.stringify(
      { id: 1, jsonrpc: "2.0", method, params: params ?? [] },
      (_key, value) => (typeof value === "bigint" ? numberToHex(value) : value)
    ),
    headers: { "content-type": "application/json" },
    method: "POST"
  })
  const payload = (await response.json()) as SliceWalletProviderValue
  if (
    typeof payload !== "object" ||
    payload === null ||
    Array.isArray(payload)
  ) {
    throw new SliceWalletProviderRpcError(
      -32603,
      "RPC returned an invalid response."
    )
  }
  const responseRecord = payload as {
    readonly [key: string]: SliceWalletProviderValue | undefined
  }
  if (responseRecord.error !== undefined) {
    const error = responseRecord.error
    if (typeof error === "object" && error !== null && !Array.isArray(error)) {
      const errorRecord = error as {
        readonly [key: string]: SliceWalletProviderValue | undefined
      }
      throw new SliceWalletProviderRpcError(
        typeof errorRecord.code === "number" ? errorRecord.code : -32603,
        typeof errorRecord.message === "string"
          ? errorRecord.message
          : "RPC request failed."
      )
    }
    throw new SliceWalletProviderRpcError(-32603, "RPC request failed.")
  }
  return { handled: true as const, result: responseRecord.result ?? null }
}

/**
 * Forwards a read the wallet doesn't answer itself through the app's own
 * transport (wagmi's), as `forwardSliceWalletRpc` does over an RPC URL.
 */
export const forwardSliceWalletRpcThrough = async ({
  chain,
  method,
  params,
  transport
}: {
  chain: Chain
  method: string
  params: SliceWalletProviderValue | undefined
  transport: Transport
}) => {
  if (!isSliceWalletForwardedRpcMethod(method)) {
    return { handled: false as const }
  }
  const { request } = transport({ chain, retryCount: 0 })
  try {
    const result = await request({
      method,
      // Callers may hand quantities as bigints; JSON-RPC takes hex.
      params: JSON.parse(
        JSON.stringify(params ?? [], (_key, value) =>
          typeof value === "bigint" ? numberToHex(value) : value
        )
      ) as SliceWalletProviderValue
    })
    return {
      handled: true as const,
      result: (result ?? null) as SliceWalletProviderValue
    }
  } catch (error) {
    // The innermost error carrying a code is the node's (an HTTP transport's
    // RpcRequestError) or the EIP-1193 transport's own, which viem wraps.
    let code = -32603
    let message = "RPC request failed."
    if (error instanceof BaseError)
      error.walk((cause) => {
        if (cause instanceof RpcRequestError || cause instanceof RpcError) {
          code = cause.code
          message = cause.details
        } else if (
          cause instanceof Error &&
          "code" in cause &&
          typeof cause.code === "number"
        ) {
          code = cause.code
          message = cause.message
        }
        return false
      })
    throw new SliceWalletProviderRpcError(code, message)
  }
}
