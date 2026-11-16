import {
  type Address,
  bytesToBigInt,
  type Chain,
  concat,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  type Hex,
  hexToBytes,
  isAddressEqual,
  multicall3Abi,
  parseAbi,
  zeroAddress
} from "viem"
import { base } from "viem/chains"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { kernelEntryPoint } from "../protocol/kernel"
import { getSliceWalletP256SignerId } from "../protocol/p256Server"
import {
  getSliceWalletRootConfigurationHash,
  sliceWalletRootCreationSalt
} from "../protocol/weightedRoot"
import type { SliceWalletPublicClient } from "../types/account"

/**
 * The views a device state read calls, as the contracts declare them
 * (Kernel v4 c960b42, WeightedValidator, the WebAuthn signer, EntryPoint
 * v0.9): written
 * apart from the reader's own, so a test checks the reader against them.
 */
const viewAbi = parseAbi([
  "function getNonce(address sender, uint192 key) view returns (uint256)",
  "function nonce(uint192 key) view returns (uint256)",
  "function root() view returns (bytes21)",
  "function validNonceFrom() view returns (uint64)",
  "function validationInfo(bytes21 vId) view returns ((uint32 nonce, bool installed, address scopedExecutionHook, address signer, address[] policies))",
  "function webAuthnSignerStorage(bytes32 id, address kernel) view returns (uint256 pubKeyX, uint256 pubKeyY)",
  "function configurationHash(address kernel) view returns (bytes32)",
  "function weightedStorage(address kernel) view returns (uint24 totalWeight, uint24 threshold, address firstGuardian)"
])

const toCoordinates = (publicKey: Hex | null) => {
  if (publicKey === null) return [0n, 0n] as const
  const bytes = hexToBytes(publicKey)
  return [
    bytesToBigInt(bytes.slice(1, 33)),
    bytesToBigInt(bytes.slice(33, 65))
  ] as const
}

/** One account on one chain, as far as a device passkey's state goes. */
export type DeviceChainState = {
  /** Whether the account has code: without it, it answers nothing. */
  deployed: boolean
  /** EntryPoint's next sequence on the device's enabling and plain keys. */
  entryPointSequence?: { enabling?: bigint; plain?: bigint }
  /** Kernel's `validNonceFrom`. */
  floor?: bigint
  /** The sequence Kernel keeps for each install-nonce key, by key. */
  installSequences?: ReadonlyMap<bigint, bigint>
  /** An account that answers `root()` and none of its other views. */
  partial?: boolean
  /**
   * The device's permission as the account holds it: the key its signer
   * keeps, under these policies. Null when it holds none.
   */
  permission?: {
    policies?: readonly Address[]
    publicKey: Hex
    signer?: Address
  } | null
  /**
   * The passkey holding the account's root alone in WeightedValidator, or
   * `other` for an account whose root is another validation.
   */
  root: Hex | "other"
  /** The salt the root is installed under: the creation's unless given. */
  rootSalt?: Hex
}

/**
 * A chain that answers a device state read for `account` from `state`, which
 * a test may replace between reads. It answers Multicall3's `aggregate3`
 * and `eth_getCode` alone, and records every request's method.
 */
export const createDeviceChain = ({
  account,
  chain: viemChain = base,
  state: initialState
}: {
  account: Address
  /** The chain the client is on: Base unless given, with its Multicall3. */
  chain?: Chain
  state: DeviceChainState
}): {
  client: SliceWalletPublicClient
  requests: string[]
  state: DeviceChainState
} => {
  const chain = { requests: [] as string[], state: initialState }
  const answer = (target: Address, callData: Hex): Hex => {
    const { state } = chain
    const call = decodeFunctionData({ abi: viewAbi, data: callData })
    const result = <Name extends (typeof viewAbi)[number]["name"]>(
      functionName: Name,
      value: unknown
    ) =>
      encodeFunctionResult({
        abi: viewAbi,
        functionName,
        result: value as never
      })
    if (isAddressEqual(target, account)) {
      // An address without code returns nothing, successfully.
      if (!state.deployed) return "0x"
      if (state.partial === true && call.functionName !== "root") return "0x"
      switch (call.functionName) {
        case "root":
          return result(
            "root",
            state.root === "other"
              ? `0x02${"ab".repeat(4)}${"00".repeat(16)}`
              : concat(["0x01", sliceWalletKernelAddresses.weightedValidator])
          )
        case "validationInfo":
          return result("validationInfo", {
            installed: state.permission != null,
            nonce: 1,
            policies:
              state.permission == null
                ? []
                : (state.permission.policies ?? [
                    sliceWalletKernelAddresses.devicePolicy
                  ]),
            scopedExecutionHook: zeroAddress,
            signer:
              state.permission == null
                ? zeroAddress
                : (state.permission.signer ??
                  sliceWalletKernelAddresses.webAuthnSigner)
          })
        case "nonce": {
          const [key] = call.args
          const sequence = state.installSequences?.get(key) ?? 0n
          const floor = state.floor ?? 0n
          return result(
            "nonce",
            (key << 64n) | (floor > sequence ? floor : sequence)
          )
        }
        case "validNonceFrom":
          return result("validNonceFrom", state.floor ?? 0n)
        default:
          throw new Error(`Unexpected account view: ${call.functionName}`)
      }
    }
    if (isAddressEqual(target, sliceWalletKernelAddresses.weightedValidator)) {
      const root = state.deployed && state.root !== "other" ? state.root : null
      if (call.functionName === "configurationHash")
        return result(
          "configurationHash",
          root === null
            ? `0x${"00".repeat(32)}`
            : getSliceWalletRootConfigurationHash({
                publicKey: root,
                salt: state.rootSalt ?? sliceWalletRootCreationSalt
              })
        )
      if (call.functionName === "weightedStorage")
        return result(
          "weightedStorage",
          root === null
            ? [0, 0, zeroAddress]
            : [1, 1, getSliceWalletP256SignerId(root)]
        )
    }
    if (
      isAddressEqual(target, sliceWalletKernelAddresses.webAuthnSigner) &&
      call.functionName === "webAuthnSignerStorage"
    ) {
      return result(
        "webAuthnSignerStorage",
        toCoordinates(
          state.deployed ? (state.permission?.publicKey ?? null) : null
        )
      )
    }
    if (
      isAddressEqual(target, kernelEntryPoint.address) &&
      call.functionName === "getNonce"
    ) {
      const [, key] = call.args
      // The key's first byte is the operation's mode: 0x0c enables.
      const sequence =
        key >> 184n === 0x0cn
          ? state.entryPointSequence?.enabling
          : state.entryPointSequence?.plain
      return result("getNonce", (key << 64n) | (sequence ?? 0n))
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
        const [{ data, to }] = params as [{ data: Hex; to: Address }]
        if (!isAddressEqual(to, base.contracts.multicall3.address))
          throw new Error(`Unexpected eth_call to ${to}`)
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
