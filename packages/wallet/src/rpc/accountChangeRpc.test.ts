import { describe, expect, it } from "bun:test"
import {
  type Address,
  decodeFunctionData,
  encodeFunctionData,
  type Hex,
  multicall3Abi
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import {
  sliceWalletSimulationCaller,
  sliceWalletSimulationMulticall
} from "../protocol/constants"
import {
  resolveSliceWalletAccountChangeReference,
  syncSliceWalletAccountChanges
} from "../rotation/accountChanges"
import {
  getSliceWalletAccountChangeScope,
  readSliceWalletAccountState
} from "../rotation/state"
import {
  account,
  createChains,
  createStore,
  creation,
  device,
  first,
  include,
  signChange
} from "../rotation/test/accountChangeFixtures"
import {
  sliceWalletAccountChangeReplayBalance,
  sliceWalletAccountChangeReplayLimit
} from "./accountChangeRpc"
import { parseJsonRpcPayload } from "./readPayload"

type Call = { data: Hex; from: Address; gas: Hex; to: Address }
type Simulation = [
  {
    blockStateCalls: [
      { calls: Call[]; stateOverrides: Record<string, Record<string, string>> }
    ]
    traceTransfers: boolean
    validation: boolean
  },
  string
]

const request = (method: string, params: unknown) =>
  parseJsonRpcPayload({ id: 1, jsonrpc: "2.0", method, params } as never)

/**
 * The requests an account change makes of a chain behind: its state read
 * and the replay it checks, as the wallet builds them. Base has no account
 * yet, so the replay deploys it first.
 */
const record = async () => {
  const chains = createChains([1, 10])
  const [ethereum, optimism, base] = chains
  if (ethereum === undefined || optimism === undefined || base === undefined)
    throw new Error("missing chain")
  const install = await signChange({
    calls: device(0x22).install,
    sequence: 0n,
    signer: first
  })
  const store = createStore()
  store.write(install)
  include(ethereum, install)
  include(optimism, install)
  const candidates = store.read()
  const scope = getSliceWalletAccountChangeScope({
    account,
    creation,
    entries: candidates
  })
  const states = await Promise.all(
    chains.map(({ chainId, client }) =>
      readSliceWalletAccountState({ account, chainId, client, scope })
    )
  )
  const reference = resolveSliceWalletAccountChangeReference({
    anchorChainIds: [1],
    scope,
    states
  })
  if (reference === null) throw new Error("missing reference")
  await syncSliceWalletAccountChanges({
    account,
    candidates,
    creation,
    reference,
    scope,
    targets: chains.map((chain, index) => ({
      chainId: chain.chainId,
      client: chain.client,
      payer: chain.payerWithDeployment,
      state: states[index] as (typeof states)[number]
    }))
  })
  const find = (method: string) => {
    const found = base.requests.find((candidate) => candidate.method === method)
    if (found === undefined) throw new Error(`no ${method}`)
    return found.params
  }
  return {
    read: find("eth_call") as [{ data: Hex; to: Address }, string],
    simulation: find("eth_simulateV1") as Simulation
  }
}

/** The simulation with one field of its block replaced. */
const withBlock = (
  simulation: Simulation,
  change: (
    block: Simulation[0]["blockStateCalls"][0]
  ) => Record<string, unknown>
) => [
  {
    ...simulation[0],
    blockStateCalls: [change(simulation[0].blockStateCalls[0])]
  },
  simulation[1]
]

describe("an account change's reads through Slice's RPC", () => {
  it("relays the state read: one call to Multicall3", async () => {
    const { read } = await record()
    expect(request("eth_call", read)).not.toBeNull()
    // And the same read pinned at a receipt's block.
    expect(request("eth_call", [read[0], "0x10"])).not.toBeNull()
  })

  it("relays the replay of an account's changes, deployment first", async () => {
    const { simulation } = await record()
    const [deploy, change, state] = simulation[0].blockStateCalls[0].calls
    expect(simulation[0].blockStateCalls[0].calls).toHaveLength(3)
    expect(deploy?.to.toLowerCase()).toBe(creation.factory.toLowerCase())
    expect(change?.to.toLowerCase()).toBe(entryPoint09Address.toLowerCase())
    expect(state?.from).toBe(sliceWalletSimulationCaller)
    expect(simulation[0].blockStateCalls[0].stateOverrides).toEqual({
      [account]: { balance: sliceWalletAccountChangeReplayBalance }
    })
    expect(request("eth_simulateV1", simulation)).not.toBeNull()
    // Without the deployment: a chain that has the account.
    expect(
      request(
        "eth_simulateV1",
        withBlock(simulation, (block) => ({
          ...block,
          calls: block.calls.slice(1)
        }))
      )
    ).not.toBeNull()
  })

  it("verifies an undeployed target's genesis before sending its first change", async () => {
    const chains = createChains([1, 10])
    const [ethereum, , base] = chains
    if (ethereum === undefined || base === undefined)
      throw new Error("missing chain")
    const pending = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      entries: [pending]
    })
    const read = ({ chainId, client }: (typeof chains)[number]) =>
      readSliceWalletAccountState({ account, chainId, client, scope })
    const [reference, state] = await Promise.all([read(ethereum), read(base)])
    if (reference === undefined || state === undefined)
      throw new Error("missing state")
    const outcomes = await syncSliceWalletAccountChanges({
      account,
      creation,
      pending: [pending],
      reference,
      scope,
      targets: [
        {
          chainId: base.chainId,
          client: base.client,
          payer: base.payerWithDeployment,
          state
        }
      ]
    })
    expect(outcomes[0]?.status).toBe("synced")
    expect(outcomes[0]?.applied).toBe(1)
    expect(base.model.deployed).toBe(true)
    const simulation = base.requests.find(
      ({ method }) => method === "eth_simulateV1"
    )?.params as Simulation
    const calls = simulation[0].blockStateCalls[0].calls
    expect(calls).toHaveLength(2)
    expect(calls[0]?.to.toLowerCase()).toBe(creation.factory.toLowerCase())
    expect(calls[0]?.data).toBe(creation.factoryData)
    expect(calls[1]?.to).toBe(sliceWalletSimulationMulticall)
    expect(request("eth_simulateV1", simulation)).not.toBeNull()
    expect(base.methods()).toEqual(["eth_call", "eth_simulateV1", "eth_call"])
  })

  it("relays nothing broader", async () => {
    const { simulation } = await record()
    const [deploy, change, state] = simulation[0].blockStateCalls[0].calls
    if (deploy === undefined || change === undefined || state === undefined)
      throw new Error("missing call")
    const other = "0x00000000000000000000000000000000000000b2" as const
    const handleOps = decodeFunctionData({
      abi: entryPoint09Abi,
      data: change.data
    })
    if (handleOps.functionName !== "handleOps") throw new Error("not handleOps")
    const [[operation], beneficiary] = handleOps.args
    if (operation === undefined) throw new Error("missing operation")
    const run = (
      operations: readonly (typeof operation)[],
      to: Address = beneficiary
    ) => ({
      ...change,
      data: encodeFunctionData({
        abi: entryPoint09Abi,
        args: [operations, to],
        functionName: "handleOps"
      })
    })
    const reads = decodeFunctionData({ abi: multicall3Abi, data: state.data })
    if (reads.functionName !== "aggregate3") throw new Error("not aggregate3")
    const aggregate = (
      calls: readonly {
        allowFailure: boolean
        callData: Hex
        target: Address
      }[]
    ) => ({
      ...state,
      data: encodeFunctionData({
        abi: multicall3Abi,
        args: [calls],
        functionName: "aggregate3"
      })
    })
    const [firstRead] = reads.args[0]
    if (firstRead === undefined) throw new Error("missing read")
    const refused: Record<string, unknown> = {
      "a block override": withBlock(simulation, (block) => ({
        ...block,
        blockOverrides: { baseFeePerGas: "0x1" }
      })),
      "a call from another sender": withBlock(simulation, (block) => ({
        ...block,
        calls: [deploy, { ...change, from: other }, state]
      })),
      "a call that carries value": withBlock(simulation, (block) => ({
        ...block,
        calls: [deploy, { ...change, value: "0x1" }, state]
      })),
      "a code override": withBlock(simulation, (block) => ({
        ...block,
        stateOverrides: { [account]: { code: "0x00" } }
      })),
      "a deployment of another account": withBlock(simulation, (block) => ({
        ...block,
        stateOverrides: {
          [other]: { balance: sliceWalletAccountChangeReplayBalance }
        }
      })),
      "a paymaster": withBlock(simulation, (block) => ({
        ...block,
        calls: [
          deploy,
          run([{ ...operation, paymasterAndData: `0x${"11".repeat(52)}` }]),
          state
        ]
      })),
      "a read of another contract": withBlock(simulation, (block) => ({
        ...block,
        calls: [
          deploy,
          change,
          aggregate([...reads.args[0], { ...firstRead, target: other }])
        ]
      })),
      "a read that may not fail": withBlock(simulation, (block) => ({
        ...block,
        calls: [
          deploy,
          change,
          aggregate([{ ...firstRead, allowFailure: false }])
        ]
      })),
      "a second override": withBlock(simulation, (block) => ({
        ...block,
        stateOverrides: {
          ...block.stateOverrides,
          [other]: { balance: sliceWalletAccountChangeReplayBalance }
        }
      })),
      "another account's operation": withBlock(simulation, (block) => ({
        ...block,
        calls: [deploy, run([{ ...operation, sender: other }]), state]
      })),
      "another balance": withBlock(simulation, (block) => ({
        ...block,
        stateOverrides: { [account]: { balance: "0xffffffffffffffffffffff" } }
      })),
      "another beneficiary": withBlock(simulation, (block) => ({
        ...block,
        calls: [deploy, run([operation], other), state]
      })),
      "an operation that deploys": withBlock(simulation, (block) => ({
        ...block,
        calls: [
          deploy,
          run([{ ...operation, initCode: `0x${"11".repeat(40)}` }]),
          state
        ]
      })),
      "an operation that isn't an account change": withBlock(
        simulation,
        (block) => ({
          ...block,
          calls: [deploy, run([{ ...operation, callData: "0x1234" }]), state]
        })
      ),
      "an operation with a chain-bound nonce": withBlock(
        simulation,
        (block) => ({
          ...block,
          calls: [deploy, run([{ ...operation, nonce: 0n }]), state]
        })
      ),
      "more changes than one sync replays": withBlock(simulation, (block) => ({
        ...block,
        calls: [
          ...Array.from(
            { length: sliceWalletAccountChangeReplayLimit + 1 },
            () => change
          ),
          state
        ]
      })),
      "neither a canonical deployment nor a change": withBlock(
        simulation,
        (block) => ({
          ...block,
          calls: [state]
        })
      ),
      "no state override": withBlock(simulation, ({ calls }) => ({ calls })),
      "no state read": withBlock(simulation, (block) => ({
        ...block,
        calls: [deploy, change]
      })),
      "outsized gas": withBlock(simulation, (block) => ({
        ...block,
        calls: [deploy, { ...change, gas: "0xffffffff" }, state]
      })),
      "two operations in one handleOps": withBlock(simulation, (block) => ({
        ...block,
        calls: [deploy, run([operation, operation]), state]
      })),
      validation: [{ ...simulation[0], validation: true }, simulation[1]]
    }
    for (const [name, params] of Object.entries(refused))
      expect([name, request("eth_simulateV1", params)]).toEqual([name, null])
  })

  it("relays no scan of an account's operations it didn't already", () => {
    // The owner's flows ask for no log at all; an unbounded one stays refused.
    expect(
      request("eth_getLogs", [
        {
          address: entryPoint09Address,
          fromBlock: "earliest",
          toBlock: "latest",
          topics: [null, null, null]
        }
      ])
    ).toBeNull()
  })
})
