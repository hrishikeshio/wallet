import { describe, expect, test } from "bun:test"
import {
  type Address,
  concat,
  type Hex,
  numberToHex,
  pad,
  slice,
  toFunctionSelector,
  toHex
} from "viem"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import {
  buildSliceWalletChangeRecordCall,
  sliceWalletAccountChangeLogAbi
} from "../protocol/accountChangeLog"
import { getSliceWalletChainPolicy } from "../protocol/chains"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { getSliceSmartAccountCalls } from "../protocol/execution/utils/sliceSmartAccountCalls"
import { maxAcceptedSliceCallsPerBatch } from "../protocol/execution/utils/sliceUserOperationLimits"
import { isAcceptedSliceRotationUserOperation } from "../protocol/execution/utils/sliceUserOperationPolicy"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  kernelBatchExecutionMode
} from "../protocol/kernel"
import {
  getSliceWalletChangeInstallKeys,
  SliceWalletUnreadableInstallError
} from "./installs"
import {
  buildSliceWalletRotationNonceBurnCall,
  encodeSliceWalletChangeCallData,
  isSliceWalletChangeCallData
} from "./operation"
import { changeRecordVariants } from "./test/changeRecordVariants"

// A change's record is read by two parsers: the admission Slice's relay runs
// before it sends a replayable operation (and the history reader runs on a
// device's or a recovery's key), and the history reader's own on the root's
// key, which recognizes a change's callData and then, once it ran, reads
// everything it ran strictly. Both take exactly one record: the change's
// last call, to the account change log, with the operation's own nonce to
// the byte and no value. Each variant in `changeRecordVariants` goes through
// both here, on the root's key and on a device's; rotation.test.ts runs the
// same variants through a chain's whole history.

type Call = { data: Hex; to: Address; value: bigint }

const chainId = 8453
const sender = "0x7100000000000000000000000000000000000001" as Address
const other = "0x9999999999999999999999999999999999999999" as Address
const changeLog = sliceWalletKernelAddresses.accountChangeLog
const keys = [
  ["the root's key", (getKernelReplayableRootNonceKey() << 64n) | 3n],
  [
    "a device's key",
    (getKernelPermissionNonceKey({
      permissionId: "0x0a0b0c0d",
      replayable: true
    }) <<
      64n) |
      5n
  ]
] as const

const record = (nonce: bigint): Call => buildSliceWalletChangeRecordCall(nonce)
/** What the change does: it burns a recovery key's next sequence. */
const burn: Call = buildSliceWalletRotationNonceBurnCall({
  kind: "permission",
  permissionId: "0xabcdef01"
})
const admitted = (callData: Hex, nonce: bigint) =>
  isAcceptedSliceRotationUserOperation({
    chainId,
    userOperation: { callData, nonce: numberToHex(nonce), sender }
  })

/** Whether the history reader's strict parser reads what a change ran. */
const readable = (callData: Hex, nonce: bigint) => {
  try {
    getSliceWalletChangeInstallKeys({ callData, nonce, sender })
    return true
  } catch (error) {
    if (error instanceof SliceWalletUnreadableInstallError) return false
    throw error
  }
}

describe("the account change log", () => {
  test("sits at its manifest address on every chain, with `record` as its one function", () => {
    expect(changeLog).toBe("0xca68d7c07ec87Eab4857EeD1A31ba7FAB345a7A5")
    for (const chain of [1, 10, 8453, 42_161, 31_337])
      expect(
        getSliceWalletChainPolicy(chain).contracts.accountChangeLog.address
      ).toBe(changeLog)
    expect(toFunctionSelector(sliceWalletAccountChangeLogAbi[0])).toBe(
      "0x2c16cd8a"
    )
  })

  test("a record is the selector and the nonce, to the change log, without value", () => {
    const [, nonce] = keys[0]
    expect(record(nonce)).toEqual({
      data: concat(["0x2c16cd8a", toHex(nonce, { size: 32 })]),
      to: changeLog,
      value: 0n
    })
  })
})

describe("a change's callData", () => {
  test("is a batch of its calls and, last, its record, even for one call", () => {
    for (const [, nonce] of keys) {
      const callData = encodeSliceWalletChangeCallData({ calls: [burn], nonce })
      expect(slice(callData, 4, 36)).toBe(kernelBatchExecutionMode)
      expect(decodeKernelCalls(callData)).toEqual([burn, record(nonce)])
      expect(admitted(callData, nonce)).toBe(true)
      expect(readable(callData, nonce)).toBe(true)
    }
  })

  test("is the same on every chain: nothing in it names one", () => {
    const [, nonce] = keys[0]
    const callData = encodeSliceWalletChangeCallData({ calls: [burn], nonce })
    for (const chain of [1, 10, 42_161])
      expect(
        isAcceptedSliceRotationUserOperation({
          chainId: chain,
          userOperation: { callData, nonce: numberToHex(nonce), sender }
        })
      ).toBe(true)
  })

  test("never takes a record from its caller, or no call at all", () => {
    const [, nonce] = keys[0]
    expect(() => encodeSliceWalletChangeCallData({ calls: [], nonce })).toThrow(
      "needs a call"
    )
    expect(() =>
      encodeSliceWalletChangeCallData({ calls: [burn, record(nonce)], nonce })
    ).toThrow("added for it")
  })

  test("holds up to the batch cap of calls before its record", () => {
    const [, nonce] = keys[0]
    const change = (count: number) =>
      encodeSliceWalletChangeCallData({
        calls: Array.from({ length: count }, () => burn),
        nonce
      })
    expect(admitted(change(maxAcceptedSliceCallsPerBatch), nonce)).toBe(true)
    expect(admitted(change(maxAcceptedSliceCallsPerBatch + 1), nonce)).toBe(
      false
    )
  })

  test("decodes to the same calls for the relay and for the reader", () => {
    for (const [, nonce] of keys) {
      const callData = encodeSliceWalletChangeCallData({
        calls: [burn, burn],
        nonce
      })
      expect(getSliceSmartAccountCalls(callData)).toEqual(
        decodeKernelCalls(callData).map(({ data, to, value }) => ({
          data: data ?? "0x",
          target: to,
          value: value ?? 0n
        }))
      )
    }
  })
})

describe("a change's record, through the relay's admission and the history reader", () => {
  for (const [key, nonce] of keys)
    for (const variant of changeRecordVariants)
      test(`${variant.name}, on ${key}`, () => {
        const callData = encodeKernelCalls(
          variant.calls({ account: sender, nonce })
        )
        expect(admitted(callData, nonce)).toBe(variant.admitted)
        // The root's key: any calls, as long as they end with its record and
        // nothing else it ran reaches the change log.
        expect(
          isSliceWalletChangeCallData({ callData, nonce }) &&
            readable(callData, nonce)
        ).toBe(variant.rootHistory)
        // Nothing the relay sends is a change the reader can't read back.
        if (variant.admitted) expect(variant.rootHistory).toBe(true)
      })

  test("a record signed for one nonce is none for another: it can't be replayed under a later operation", () => {
    const [, nonce] = keys[0]
    const callData = encodeSliceWalletChangeCallData({ calls: [burn], nonce })
    expect(admitted(callData, nonce + 1n)).toBe(false)
    expect(isSliceWalletChangeCallData({ callData, nonce: nonce + 1n })).toBe(
      false
    )
    expect(readable(callData, nonce + 1n)).toBe(false)
  })
})

describe("the strict parser on its own", () => {
  // It also reads what a device's checkpoint holds, with nothing before it:
  // whatever reaches the change log must be the last call's exact record.
  const [, nonce] = keys[0]
  const nested: Call = {
    data: encodeKernelCalls([burn, record(nonce)]),
    to: sender,
    value: 0n
  }

  test("reads a change with its record, and leaves a missing one to the caller", () => {
    expect(readable(encodeKernelCalls([burn, record(nonce)]), nonce)).toBe(true)
    expect(readable(encodeKernelCalls([burn]), nonce)).toBe(true)
  })

  test("refuses a record that is early, repeated, nested or not the operation's", () => {
    for (const calls of [
      [record(nonce), burn],
      [burn, record(nonce), record(nonce)],
      [record(nonce), burn, record(nonce)],
      [burn, record(nonce + 1n)],
      [burn, { ...record(nonce), value: 1n }],
      [nested],
      [nested, record(nonce)]
    ])
      expect(readable(encodeKernelCalls(calls), nonce)).toBe(false)
  })
})

describe("recognizing a change's callData", () => {
  const [, nonce] = keys[0]
  const change = encodeSliceWalletChangeCallData({ calls: [burn], nonce })

  test("takes what the encoder gives, whatever the calls before the record", () => {
    for (const calls of [
      [burn],
      [burn, burn],
      [{ data: "0x1234" as Hex, to: other, value: 1n }]
    ])
      expect(
        isSliceWalletChangeCallData({
          callData: encodeSliceWalletChangeCallData({ calls, nonce }),
          nonce
        })
      ).toBe(true)
  })

  test("refuses anything that isn't Kernel's execution of calls ending with the record", () => {
    for (const callData of [
      // Nothing, bytes that are no call, another function of the account.
      "0x",
      "0x01",
      "0xdeadbeef",
      // The record alone, or sent as the operation's own callData.
      encodeKernelCalls([record(nonce)]),
      record(nonce).data,
      // A second record, wherever it sits, or another call to the log.
      encodeKernelCalls([burn, record(nonce), record(nonce)]),
      encodeKernelCalls([record(nonce), burn, record(nonce)]),
      encodeKernelCalls([
        burn,
        { ...record(nonce), data: "0xdeadbeef" },
        record(nonce)
      ]),
      // A change's own bytes under another execution mode: a delegatecall.
      concat([
        slice(change, 0, 4),
        pad("0xff", { dir: "right", size: 32 }),
        slice(change, 36)
      ])
    ] as Hex[])
      expect(isSliceWalletChangeCallData({ callData, nonce }), callData).toBe(
        false
      )
  })
})
