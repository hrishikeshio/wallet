import { describe, expect, it } from "bun:test"
import {
  concat,
  encodeEventTopics,
  encodeFunctionData,
  getAbiItem,
  pad,
  serializeTransaction,
  toEventSelector
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { parseJsonRpcPayload } from "./readPayload"
import {
  isSliceWalletRecoveryDiscoveryLogFilter,
  isSliceWalletRecoveryRawTransaction
} from "./recoveryRpc"

const signer = privateKeyToAccount(`0x${"33".repeat(32)}`)
const account = "0x1111111111111111111111111111111111111111" as const
const handleOps = encodeFunctionData({
  abi: entryPoint09Abi,
  args: [
    [
      {
        accountGasLimits: pad("0x01"),
        callData: "0x1234",
        gasFees: pad("0x01"),
        initCode: "0x",
        nonce: 1n,
        paymasterAndData: "0x",
        preVerificationGas: 1n,
        sender: account,
        signature: "0xabcd"
      }
    ],
    signer.address
  ],
  functionName: "handleOps"
})
const depositTo = encodeFunctionData({
  abi: entryPoint09Abi,
  args: [account],
  functionName: "depositTo"
})
const base = {
  chainId: 8453,
  gas: 7_000_000n,
  maxFeePerGas: 2n,
  maxPriorityFeePerGas: 1n,
  nonce: 0,
  type: "eip1559" as const
}
const signed = (
  transaction: Partial<Parameters<typeof signer.signTransaction>[0]>
) => signer.signTransaction({ ...base, ...transaction } as never)

const request = (method: string, params: readonly unknown[]) =>
  parseJsonRpcPayload({ id: 1, jsonrpc: "2.0", method, params } as never)

describe("recovery transactions through Slice's RPC", () => {
  it("relays only a signed EntryPoint deposit or value-free handleOps", async () => {
    expect(
      isSliceWalletRecoveryRawTransaction(
        await signed({ data: handleOps, to: entryPoint09Address })
      )
    ).toBe(true)
    expect(
      isSliceWalletRecoveryRawTransaction(
        await signed({ data: depositTo, to: entryPoint09Address, value: 5n })
      )
    ).toBe(true)
    expect(
      request("eth_sendRawTransaction", [
        await signed({ data: handleOps, to: entryPoint09Address })
      ])
    ).not.toBeNull()
  })

  it("refuses every other transaction shape", async () => {
    const withdraw = encodeFunctionData({
      abi: entryPoint09Abi,
      args: [account, 1n],
      functionName: "withdrawTo"
    })
    for (const transaction of [
      // Another target, even with EntryPoint calldata.
      await signed({ data: handleOps, to: account }),
      // Value to another target.
      await signed({ to: account, value: 1n }),
      // Contract creation.
      await signed({ data: "0x6000" }),
      // handleOps with value.
      await signed({ data: handleOps, to: entryPoint09Address, value: 1n }),
      // Another EntryPoint call.
      await signed({ data: withdraw, to: entryPoint09Address }),
      // Bytes appended to an allowed call.
      await signed({
        data: concat([depositTo, "0xdeadbeef"]),
        to: entryPoint09Address
      }),
      // Unsigned.
      serializeTransaction({
        ...base,
        data: handleOps,
        to: entryPoint09Address
      }),
      // An authorization list delegates the sender's code.
      await signer.signTransaction({
        ...base,
        authorizationList: [
          await signer.signAuthorization({
            address: account,
            chainId: 8453,
            nonce: 1
          })
        ],
        data: handleOps,
        to: entryPoint09Address,
        type: "eip7702"
      }),
      "0x1234",
      "not hex"
    ]) {
      expect(isSliceWalletRecoveryRawTransaction(transaction)).toBe(false)
      expect(request("eth_sendRawTransaction", [transaction])).toBeNull()
    }
  })

  it("reads the key's nonce and estimates one plain call", () => {
    expect(
      request("eth_getTransactionCount", [signer.address, "pending"])
    ).not.toBeNull()
    expect(
      request("eth_estimateGas", [
        { data: depositTo, from: signer.address, to: entryPoint09Address }
      ])
    ).not.toBeNull()
    expect(request("eth_getTransactionCount", ["0x12", "pending"])).toBeNull()
    // State overrides are not part of a plain estimate.
    expect(
      request("eth_estimateGas", [
        { to: entryPoint09Address },
        "latest",
        { [account]: { balance: "0x1" } }
      ])
    ).toBeNull()
    expect(
      request("eth_estimateGas", [{ to: entryPoint09Address, code: "0x00" }])
    ).toBeNull()
  })
})

describe("finding a recovery wallet's accounts through Slice's RPC", () => {
  const id = pad("0x12345678", { dir: "right", size: 32 })
  const installs = {
    address: sliceWalletKernelAddresses.timelockPolicy,
    fromBlock: "earliest",
    toBlock: "latest",
    topics: [
      toEventSelector(
        "TimelockConfigUpdated(address,bytes32,uint256,uint256,address,uint256)"
      ),
      null,
      id
    ]
  }
  const deployment = {
    address: entryPoint09Address,
    fromBlock: "earliest",
    toBlock: "latest",
    topics: encodeEventTopics({
      abi: [getAbiItem({ abi: entryPoint09Abi, name: "AccountDeployed" })],
      args: { sender: account }
    })
  }

  it("queries one permission id's installs and one account's deployment", () => {
    expect(isSliceWalletRecoveryDiscoveryLogFilter(installs)).toBe(true)
    expect(isSliceWalletRecoveryDiscoveryLogFilter(deployment)).toBe(true)
    expect(request("eth_getLogs", [installs])).not.toBeNull()
    expect(
      request("eth_getTransactionByHash", [`0x${"0d".repeat(32)}`])
    ).not.toBeNull()
  })

  it("refuses broader log queries", () => {
    for (const filter of [
      // Every install, of any permission.
      { ...installs, topics: [installs.topics[0], null, null] },
      // Another event of the policy.
      {
        ...installs,
        topics: [
          toEventSelector("TimelockConfigRemoved(address,bytes32,uint256)"),
          null,
          id
        ]
      },
      // Another contract.
      { ...installs, address: account },
      // Several contracts at once.
      { ...installs, address: [installs.address, entryPoint09Address] },
      // Every deployment.
      { ...deployment, topics: [deployment.topics[0]] },
      // Topic alternatives.
      { ...installs, topics: [installs.topics[0], null, [id, id]] },
      // A block hash or unknown key.
      { ...installs, blockHash: `0x${"01".repeat(32)}` }
    ]) {
      expect(isSliceWalletRecoveryDiscoveryLogFilter(filter as never)).toBe(
        false
      )
      expect(request("eth_getLogs", [filter])).toBeNull()
    }
    expect(request("eth_getTransactionByHash", ["0x12"])).toBeNull()
  })
})
