import { describe, expect, it } from "bun:test"
import {
  concat,
  encodeEventTopics,
  encodeFunctionData,
  getAbiItem,
  numberToHex,
  pad,
  serializeTransaction,
  toEventSelector
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import {
  kernelFactoryAbi,
  kernelValidationInfoAbi
} from "../protocol/kernel/abi"
import { getKernelPermissionValidationId } from "../protocol/kernel/permission"
import { parseJsonRpcPayload } from "./readPayload"
import { isSliceWalletRecoveryRawTransaction } from "./recoveryRpc"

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

  it("relays a value-free KernelFactory deploy of a Slice account", async () => {
    const packages = [
      {
        internalData: "0x",
        module: sliceWalletKernelAddresses.weightedValidator,
        moduleData: "0x1234",
        moduleType: 1n
      }
    ] as const
    const deploy = encodeFunctionData({
      abi: kernelFactoryAbi,
      args: [packages, 0n],
      functionName: "deploy"
    })
    const factory = sliceWalletKernelAddresses.factory
    expect(
      isSliceWalletRecoveryRawTransaction(
        await signed({ data: deploy, to: factory })
      )
    ).toBe(true)
    for (const transaction of [
      // With value.
      { data: deploy, to: factory, value: 1n },
      // Trailing bytes.
      { data: concat([deploy, "0x00"]), to: factory },
      // Another root.
      {
        data: encodeFunctionData({
          abi: kernelFactoryAbi,
          args: [[{ ...packages[0], module: account }], 0n],
          functionName: "deploy"
        }),
        to: factory
      },
      // The same call to another contract.
      { data: deploy, to: account }
    ])
      expect(
        isSliceWalletRecoveryRawTransaction(await signed(transaction))
      ).toBe(false)
  })

  it("bounds a transaction's size and shape before decoding it", async () => {
    // Oversized: refused on its length, before any hex or RLP parsing.
    expect(
      isSliceWalletRecoveryRawTransaction(`0x${"zz".repeat(64 * 1024 + 1)}`)
    ).toBe(false)
    const operation = {
      accountGasLimits: pad("0x01"),
      callData: "0x1234" as const,
      gasFees: pad("0x01"),
      initCode: "0x" as const,
      nonce: 1n,
      paymasterAndData: "0x" as const,
      preVerificationGas: 1n,
      sender: account,
      signature: "0xabcd" as const
    }
    // Two operations in one handleOps: a payer sends one.
    const twoOperations = encodeFunctionData({
      abi: entryPoint09Abi,
      args: [[operation, operation], signer.address],
      functionName: "handleOps"
    })
    expect(
      isSliceWalletRecoveryRawTransaction(
        await signed({ data: twoOperations, to: entryPoint09Address })
      )
    ).toBe(false)
    // An operations array claiming more entries than it holds.
    const claimed = `${handleOps.slice(0, 10 + 64 * 2)}${numberToHex(
      2n ** 64n,
      {
        size: 32
      }
    ).slice(2)}${handleOps.slice(10 + 64 * 3)}` as `0x${string}`
    expect(
      isSliceWalletRecoveryRawTransaction(
        await signed({ data: claimed, to: entryPoint09Address })
      )
    ).toBe(false)
    // A deposit with anything past its one word.
    expect(
      isSliceWalletRecoveryRawTransaction(
        await signed({
          data: concat([depositTo, "0x00"]),
          to: entryPoint09Address,
          value: 1n
        })
      )
    ).toBe(false)
    // A deploy with more packages than a Slice account's creation.
    const install = {
      internalData: "0x" as const,
      module: sliceWalletKernelAddresses.weightedValidator,
      moduleData: "0x1234" as const,
      moduleType: 1n
    }
    expect(
      isSliceWalletRecoveryRawTransaction(
        await signed({
          data: encodeFunctionData({
            abi: kernelFactoryAbi,
            args: [Array.from({ length: 9 }, () => install), 0n],
            functionName: "deploy"
          }),
          to: sliceWalletKernelAddresses.factory
        })
      )
    ).toBe(false)
    // A deploy call over its size bound.
    expect(
      isSliceWalletRecoveryRawTransaction(
        await signed({
          data: encodeFunctionData({
            abi: kernelFactoryAbi,
            args: [[{ ...install, moduleData: `0x${"11".repeat(9000)}` }], 0n],
            functionName: "deploy"
          }),
          to: sliceWalletKernelAddresses.factory
        })
      )
    ).toBe(false)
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

describe("log queries through Slice's RPC", () => {
  it("relays none, however narrow: nothing Slice ID runs scans a chain", () => {
    const id = pad("0x12345678", { dir: "right", size: 32 })
    for (const filter of [
      // One permission id's timelock installs.
      {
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
      },
      // One account's deployment.
      {
        address: entryPoint09Address,
        fromBlock: "earliest",
        toBlock: "latest",
        topics: encodeEventTopics({
          abi: [getAbiItem({ abi: entryPoint09Abi, name: "AccountDeployed" })],
          args: { sender: account }
        })
      },
      // One account's guardian additions.
      {
        address: sliceWalletKernelAddresses.weightedSigner,
        fromBlock: "earliest",
        toBlock: "latest",
        topics: [
          toEventSelector("SignerAdded(bytes32,address,address,uint24,uint8)"),
          null,
          null,
          pad(account, { size: 32 })
        ]
      },
      // A single block.
      { address: entryPoint09Address, fromBlock: "0x10", toBlock: "0x10" }
    ])
      expect(request("eth_getLogs", [filter])).toBeNull()
  })
})

describe("reading an account at a given block through Slice's RPC", () => {
  it("relays a call at a block number, as a change is read back at its receipt's block", () => {
    // An account change reads the account's state once more at the block of
    // its last receipt (`readSliceWalletAccountState` with `blockNumber`):
    // the relay must serve a call at a block number as well as at the head.
    const call = (block: string) => ({
      id: 1,
      jsonrpc: "2.0",
      method: "eth_call",
      params: [
        {
          data: encodeFunctionData({
            abi: kernelValidationInfoAbi,
            args: [getKernelPermissionValidationId("0x99999999")],
            functionName: "validationInfo"
          }),
          to: account
        },
        block
      ]
    })
    for (const block of ["0x1", numberToHex(21_000_000), "latest"])
      expect(parseJsonRpcPayload(call(block) as never)).not.toBeNull()
  })
})
