import type { SliceWalletRpcValue as JsonRpcValue } from "../types/rpc"
import { getWalletSimulationLayout } from "./simulationRpc"

type JsonRpcRecord = { readonly [key: string]: JsonRpcValue }

const allowedRpcMethods = new Set([
  "eth_blockNumber",
  "eth_call",
  "eth_chainId",
  "eth_getBalance",
  "eth_getBlockByNumber",
  "eth_getCode",
  "eth_getStorageAt",
  "eth_getTransactionReceipt",
  "eth_gasPrice",
  "eth_maxPriorityFeePerGas",
  "eth_simulateV1"
])
const maximumRpcBatchSize = 80

const hasAllowedRpcParams = (
  method: string,
  params: readonly JsonRpcValue[]
) => {
  if (method === "eth_simulateV1") {
    if (
      params.length !== 2 ||
      (params[1] !== "latest" &&
        (typeof params[1] !== "string" ||
          !/^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(params[1])))
    ) {
      return false
    }
    const simulation = params[0]
    if (
      typeof simulation !== "object" ||
      simulation === null ||
      Array.isArray(simulation)
    ) {
      return false
    }
    const input = simulation as { readonly [key: string]: JsonRpcValue }
    if (
      Object.keys(input).sort().join(",") !==
        "blockStateCalls,traceTransfers,validation" ||
      input.traceTransfers !== true ||
      input.validation !== false ||
      !Array.isArray(input.blockStateCalls) ||
      input.blockStateCalls.length !== 1
    ) {
      return false
    }
    const block = input.blockStateCalls[0]
    if (typeof block !== "object" || block === null || Array.isArray(block)) {
      return false
    }
    // Baseline reads, execution, and after-reads run as sequential calls in
    // one simulated block so they share its number, timestamp, and base fee.
    return getWalletSimulationLayout(block as JsonRpcRecord) !== null
  }
  if (method === "eth_getBlockByNumber") {
    return (
      params.length === 2 &&
      (params[0] === "latest" ||
        params[0] === "pending" ||
        params[0] === "safe" ||
        params[0] === "finalized" ||
        params[0] === "earliest" ||
        (typeof params[0] === "string" &&
          /^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(params[0]))) &&
      params[1] === false
    )
  }
  if (method === "eth_getTransactionReceipt") {
    return (
      params.length === 1 &&
      typeof params[0] === "string" &&
      /^0x[0-9a-fA-F]{64}$/.test(params[0])
    )
  }
  if (
    method === "eth_blockNumber" ||
    method === "eth_gasPrice" ||
    method === "eth_maxPriorityFeePerGas"
  ) {
    return params.length === 0
  }
  return true
}

const isJsonRpcRequest = (
  value: JsonRpcValue
): value is {
  id: number | string
  jsonrpc: "2.0"
  method: string
  params?: readonly JsonRpcValue[]
} => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false
  }
  const input = value as { readonly [key: string]: JsonRpcValue }
  const params = input.params === undefined ? [] : input.params
  return (
    Object.keys(input).every((key) =>
      ["id", "jsonrpc", "method", "params"].includes(key)
    ) &&
    (typeof input.id === "number" || typeof input.id === "string") &&
    input.jsonrpc === "2.0" &&
    typeof input.method === "string" &&
    allowedRpcMethods.has(input.method) &&
    Array.isArray(params) &&
    hasAllowedRpcParams(input.method, params)
  )
}

export const parseJsonRpcPayload = (value: JsonRpcValue) => {
  const requests = Array.isArray(value) ? value : [value]
  if (
    requests.length === 0 ||
    requests.length > maximumRpcBatchSize ||
    !requests.every(isJsonRpcRequest)
  ) {
    return null
  }
  const normalized = requests.map((request) => ({
    ...request,
    params: request.params ?? []
  }))
  const ids = new Set<string>()
  for (const request of normalized) {
    const key = `${typeof request.id}:${String(request.id)}`
    if (ids.has(key)) return null
    ids.add(key)
  }
  return Array.isArray(value) ? normalized : normalized[0]
}
