import { concat, createClient, custom, type Hex, keccak256, toHex } from "viem"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletRelayNode,
  SliceWalletRelayNodeAnswer
} from "../types/relay"
import type { SliceWalletRpcValue } from "../types/rpc"
import { getSliceWalletRelayFees } from "./fees"

/** A node is given this long to answer one request. */
const nodeTimeoutMs = 8_000

/**
 * JSON-RPC's internal error: the node failed, and says nothing of the
 * chain. A transaction it answers so may have been taken.
 */
const internalErrorCode = -32_603

const isRecord = (
  value: SliceWalletRpcValue | undefined
): value is { readonly [key: string]: SliceWalletRpcValue } =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/** A JSON-RPC quantity (`0x…`) as a bigint; null for anything else. */
export const readSliceWalletRpcQuantity = (
  value: SliceWalletRpcValue | undefined
) =>
  typeof value === "string" && /^0x[0-9a-f]+$/i.test(value)
    ? BigInt(value)
    : null

/** `keccak256(chainId ‖ to ‖ data)`, the chain id as 32 bytes: a transaction's name. */
export const getSliceWalletRelayFingerprint = (
  chainId: number,
  to: Hex,
  data: Hex
) => keccak256(concat([toHex(chainId, { size: 32 }), to, data]))

/**
 * A chain's node as the relayer asks it: one HTTP request for each call,
 * never repeated, so what a relay costs in requests is what it makes. An
 * answer is the node's result, the node's own refusal (`error`), or
 * `unreachable` when no answer of the chain's came back in time: nothing at
 * all, an HTTP error (a provider's 429 or 5xx, whatever its body says) or
 * the node's internal error (-32603). A transaction the node refused was not
 * sent, and one that got no answer may have been. Each request's timer is
 * cleared once its answer is read, so no request outlives its answer.
 */
export const createSliceWalletRelayNode = ({
  fetch: fetchNode = (input, init) => fetch(input, init),
  headers = {},
  url
}: {
  fetch?: (input: string, init: RequestInit) => Promise<Response>
  /** Sent with every request: a provider's authentication. */
  headers?: Readonly<Record<string, string>>
  url: string
}): SliceWalletRelayNode => {
  let id = 0
  return {
    request: async (method, params): Promise<SliceWalletRelayNodeAnswer> => {
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), nodeTimeoutMs)
      try {
        const response = await fetchNode(url, {
          body: JSON.stringify({ id: ++id, jsonrpc: "2.0", method, params }),
          headers: { "content-type": "application/json", ...headers },
          method: "POST",
          redirect: "manual",
          signal: controller.signal
        })
        if (!response.ok) {
          await response.body?.cancel()
          return { unreachable: true }
        }
        const answer = (await response.json()) as SliceWalletRpcValue
        if (!isRecord(answer)) return { unreachable: true }
        const { error } = answer
        if (isRecord(error)) {
          const code = typeof error.code === "number" ? error.code : 0
          if (code === internalErrorCode) return { unreachable: true }
          return {
            error: {
              code,
              message: typeof error.message === "string" ? error.message : ""
            }
          }
        }
        return "result" in answer
          ? { result: answer.result ?? null }
          : { unreachable: true }
      } catch {
        // No answer: a timeout, a dropped connection, a body that is none.
        return { unreachable: true }
      } finally {
        clearTimeout(timer)
      }
    }
  }
}

/** The node's result, or null for a refusal or no answer. */
export const readSliceWalletRelayNodeResult = async (
  node: SliceWalletRelayNode,
  method: string,
  params: readonly SliceWalletRpcValue[]
) => {
  const answer = await node.request(method, params)
  return "result" in answer ? answer.result : null
}

/** The node as the wallet SDK's reads take it: it throws for no result. */
export const toSliceWalletRelayClient = (
  node: SliceWalletRelayNode
): SliceWalletPublicClient =>
  createClient({
    transport: custom(
      {
        request: async ({ method, params }) => {
          const answer = await node.request(
            method,
            (params ?? []) as readonly SliceWalletRpcValue[]
          )
          if ("result" in answer) return answer.result
          throw new Error(
            "error" in answer
              ? `The node refused ${method}: ${answer.error.message}`
              : `The node did not answer ${method}.`
          )
        }
      },
      { retryCount: 0 }
    )
  })

/**
 * The relayer's fees on a chain now (`getSliceWalletRelayFees`), from two
 * reads of its node: the next block's base fee (`eth_feeHistory` of the
 * latest block: a simulation run without validation reports none) and the
 * tip the node suggests, both answered too: a quote and a worth check
 * price on them. `unreadable` when the node answers neither; `above_cap`
 * when the chain asks more than its fee cap allows, and nothing is sent.
 */
export const readSliceWalletRelayFees = async (
  node: SliceWalletRelayNode,
  chainId: number
): Promise<
  | {
      /** The next block's base fee. */
      baseFeePerGas: bigint
      fees: { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }
      status: "priced"
      /** The node's suggested tip, before the chain's cap. */
      tip: bigint
    }
  | { status: "above_cap" | "unreadable" }
> => {
  const [history, tip] = await Promise.all([
    readSliceWalletRelayNodeResult(node, "eth_feeHistory", [
      "0x1",
      "latest",
      []
    ]),
    readSliceWalletRelayNodeResult(node, "eth_maxPriorityFeePerGas", [])
  ])
  const record = history ?? undefined
  const baseFees =
    isRecord(record) && Array.isArray(record.baseFeePerGas)
      ? (record.baseFeePerGas as readonly SliceWalletRpcValue[])
      : []
  // One block of history answers two base fees: its own, and the next's.
  const baseFeePerGas =
    baseFees.length === 2 ? readSliceWalletRpcQuantity(baseFees[1]) : null
  const maxPriorityFeePerGas = readSliceWalletRpcQuantity(tip ?? undefined)
  if (baseFeePerGas === null || maxPriorityFeePerGas === null)
    return { status: "unreadable" }
  const fees = getSliceWalletRelayFees({
    baseFeePerGas,
    chainId,
    maxPriorityFeePerGas
  })
  return fees === null
    ? { status: "above_cap" }
    : { baseFeePerGas, fees, status: "priced", tip: maxPriorityFeePerGas }
}
