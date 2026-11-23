import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  type Chain,
  concat,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  getAbiItem,
  type Hex,
  isAddressEqual,
  multicall3Abi,
  parseAbi,
  zeroAddress,
  zeroHash
} from "viem"
import { base } from "viem/chains"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { getSliceWalletP256SignerId } from "../protocol/p256Server"
import {
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "../protocol/weightedRoot"
import type { SliceWalletPublicClient } from "../types/account"

/** The views a root read calls: Kernel v4's `root` and WeightedValidator's. */
const viewAbi = [
  ...parseAbi(["function root() view returns (bytes21)"]),
  getAbiItem({ abi: weightedValidatorAbi, name: "installHash" }),
  getAbiItem({ abi: weightedValidatorAbi, name: "owners" }),
  getAbiItem({ abi: weightedValidatorAbi, name: "weightedStorage" })
] as const

/** One account on one chain, as far as its root goes. */
export type RootChainState = {
  /** Whether the account has code: without it, it answers nothing. */
  deployed: boolean
  /**
   * The passkeys owning the account's root, by their uncompressed keys, or
   * `other` for an account whose root is another validation.
   */
  owners: readonly Hex[] | "other"
  /**
   * The passkeys the root was installed with, whose install data its
   * install hash is the keccak of: `owners` unless given. Owners added or
   * removed since keep that hash.
   */
  installed?: readonly Hex[]
  /** The salt the root was installed under: the creation's unless given. */
  salt?: Hex
  /** The weight the owners' approvals must reach: 1 unless given. */
  threshold?: number
}

/**
 * A chain that answers a root read for `account` from `state`, which a test
 * may replace between reads: Multicall3's `aggregate3` of the account's
 * `root()` and WeightedValidator's `installHash`, `weightedStorage` and
 * `owners`, each owner at weight 1, and
 * `eth_getCode`. It records every request's method.
 */
export const createRootChain = ({
  account,
  chain: viemChain = base,
  state: initialState
}: {
  account: Address
  /** The chain the client is on: Base unless given, with its Multicall3. */
  chain?: Chain
  state: RootChainState
}): {
  client: SliceWalletPublicClient
  requests: string[]
  state: RootChainState
} => {
  const chain = { requests: [] as string[], state: initialState }
  const answer = (target: Address, callData: Hex): Hex => {
    const { state } = chain
    const call = decodeFunctionData({ abi: viewAbi, data: callData })
    if (isAddressEqual(target, account)) {
      // An address without code returns nothing, successfully.
      if (!state.deployed) return "0x"
      return encodeFunctionResult({
        abi: viewAbi,
        functionName: "root",
        result:
          state.owners === "other"
            ? `0x02${"ab".repeat(4)}${"00".repeat(16)}`
            : concat(["0x01", sliceWalletKernelAddresses.weightedValidator])
      })
    }
    if (!isAddressEqual(target, sliceWalletKernelAddresses.weightedValidator))
      throw new Error(`Unexpected view ${call.functionName} on ${target}`)
    const owners =
      state.deployed && state.owners !== "other" ? state.owners : []
    if (call.functionName === "installHash")
      return encodeFunctionResult({
        abi: viewAbi,
        functionName: "installHash",
        result:
          owners.length === 0
            ? zeroHash
            : getSliceWalletRootInstallHash({
                owners: (state.installed ?? owners).map((publicKey) => ({
                  publicKey
                })),
                salt: state.salt ?? sliceWalletRootCreationSalt
              })
      })
    if (call.functionName === "weightedStorage")
      return encodeFunctionResult({
        abi: viewAbi,
        functionName: "weightedStorage",
        result:
          owners.length === 0
            ? [0, 0, zeroAddress, 0]
            : [
                owners.length,
                state.threshold ?? 1,
                getSliceWalletP256SignerId(owners[0] as Hex),
                owners.length
              ]
      })
    if (call.functionName === "owners") {
      const [owner] = call.args
      const held = owners.some((publicKey) =>
        isAddressEqual(getSliceWalletP256SignerId(publicKey), owner)
      )
      return encodeFunctionResult({
        abi: viewAbi,
        functionName: "owners",
        result: [held ? 1 : 0, account, false]
      })
    }
    throw new Error(`Unexpected view ${call.functionName} on ${target}`)
  }
  const client = createPublicClient({
    chain: viemChain,
    transport: custom({
      async request({ method, params }) {
        chain.requests.push(method)
        if (method === "eth_getCode")
          return chain.state.deployed ? "0x01" : "0x"
        if (method !== "eth_call")
          throw new Error(`Unexpected RPC request: ${method}`)
        const [{ data }] = params as [{ data: Hex; to: Address }]
        const { args } = decodeFunctionData({ abi: multicall3Abi, data })
        return encodeFunctionResult({
          abi: multicall3Abi,
          functionName: "aggregate3",
          result: (
            args[0] as readonly { callData: Hex; target: Address }[]
          ).map(({ callData, target }) => ({
            returnData: answer(target, callData),
            success: true
          }))
        })
      }
    })
  })
  return Object.assign(chain, { client })
}
