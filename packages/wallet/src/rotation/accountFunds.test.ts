import { describe, expect, test } from "bun:test"
import { iEntryPointAbi } from "@slicekit/abi/wallet"
import {
  decodeFunctionData,
  getAbiItem,
  isAddressEqual,
  multicall3Abi
} from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { sliceWalletSimulationMulticall } from "../protocol/constants"
import {
  encodeSliceWalletAccountStateRead,
  getSliceWalletAccountChangeScope,
  readSliceWalletAccountState
} from "./state"
import {
  type AccountChain,
  account,
  createChains,
  creation
} from "./test/accountChangeFixtures"

const scope = getSliceWalletAccountChangeScope({ account, creation })
const readState = (chain: AccountChain) =>
  readSliceWalletAccountState({
    account,
    chainId: chain.chainId,
    client: chain.client,
    scope
  })
const views = [
  getAbiItem({ abi: iEntryPointAbi, name: "balanceOf" }),
  getAbiItem({ abi: multicall3Abi, name: "getEthBalance" })
]

describe("what the account holds to pay its own operations", () => {
  test("is read in the same call: its ETH from Multicall3, its deposit from EntryPoint", () => {
    const { data } = encodeSliceWalletAccountStateRead({ account, scope })
    const decoded = decodeFunctionData({ abi: multicall3Abi, data })
    if (decoded.functionName !== "aggregate3") throw new Error("No read.")
    const [calls] = decoded.args
    const asked = calls.flatMap(({ callData, target }) => {
      try {
        const decoded = decodeFunctionData({ abi: views, data: callData })
        return [{ args: decoded.args, name: decoded.functionName, target }]
      } catch {
        return []
      }
    })
    const balance = asked.filter(({ name }) => name === "getEthBalance")
    expect(balance).toHaveLength(1)
    expect(balance[0]?.args).toEqual([account])
    expect(
      isAddressEqual(balance[0]?.target ?? "0x", sliceWalletSimulationMulticall)
    ).toBe(true)
    const deposit = asked.filter(({ name }) => name === "balanceOf")
    expect(deposit).toHaveLength(1)
    expect(deposit[0]?.args).toEqual([account])
    expect(
      isAddressEqual(deposit[0]?.target ?? "0x", entryPoint09Address)
    ).toBe(true)
  })

  test("is answered with the state, and left out of its digest", async () => {
    const [chain] = createChains()
    if (chain === undefined) throw new Error("Missing chain fixture.")
    const empty = await readState(chain)
    expect(empty.funds).toEqual({ balance: 0n, deposit: 0n })
    chain.model.mutate(({ setFunds }) =>
      setFunds({ balance: 7_000_000n, deposit: 3_000n })
    )
    const funded = await readState(chain)
    expect(funded.funds).toEqual({ balance: 7_000_000n, deposit: 3_000n })
    // Two chains differing only in what the account holds are in the same
    // settings: a change signed for one is the other's too.
    expect(funded.digest).toBe(empty.digest)
  })

  test("is read where the account has no code yet", async () => {
    const [chain] = createChains([])
    if (chain === undefined) throw new Error("Missing chain fixture.")
    chain.model.mutate(({ setFunds }) => setFunds({ balance: 5n, deposit: 0n }))
    const state = await readState(chain)
    expect(state.deployed).toBe(false)
    expect(state.funds).toEqual({ balance: 5n, deposit: 0n })
  })
})
