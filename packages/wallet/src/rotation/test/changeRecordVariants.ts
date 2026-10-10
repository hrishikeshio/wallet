import { type Address, concat, type Hex, pad, slice, toHex } from "viem"
import { encodeKernelCalls } from "../../kernel/execution"
import { buildSliceWalletChangeRecordCall } from "../../protocol/accountChangeLog"
import { buildSliceWalletRotationNonceBurnCall } from "../operation"

type Call = { data: Hex; to: Address; value: bigint }

const other = "0x9999999999999999999999999999999999999999" as Address
const record = (nonce: bigint): Call => buildSliceWalletChangeRecordCall(nonce)
/**
 * What each variant's change does: it burns a recovery key's next sequence,
 * which the root and a device may both sign.
 */
const burn: Call = buildSliceWalletRotationNonceBurnCall({
  kind: "permission",
  permissionId: "0xabcdef01"
})

/**
 * Every way an operation's calls carry, miss or bend its record, for
 * `account`'s operation at `nonce`:
 * - `admitted`: Slice's relay sends it, and the history reader takes it on a
 *   device's key.
 * - `rootHistory`: the history reader takes it, once it ran, on the root's
 *   key, whose calls before the record are its holder's business.
 */
export const changeRecordVariants: readonly {
  admitted: boolean
  calls: (operation: { account: Address; nonce: bigint }) => readonly Call[]
  name: string
  rootHistory: boolean
}[] = [
  {
    admitted: true,
    calls: ({ nonce }) => [burn, record(nonce)],
    name: "the change's calls, then its own record",
    rootHistory: true
  },
  {
    admitted: false,
    calls: () => [burn],
    name: "no record",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [record(nonce)],
    name: "a record of nothing: no call before it",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, record(nonce + 1n)],
    name: "the nonce after its own",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, record(nonce - 1n)],
    name: "the nonce before its own",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, record(nonce ^ (1n << 64n))],
    name: "its sequence on another key",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, record(nonce & ((1n << 64n) - 1n))],
    name: "its sequence without its key",
    rootHistory: false
  },
  {
    admitted: false,
    calls: () => [burn, record(0n)],
    name: "a zero nonce",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [
      burn,
      { ...record(nonce), data: `${record(nonce).data}00` }
    ],
    name: "one more byte of calldata",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [
      burn,
      { ...record(nonce), data: concat([record(nonce).data, pad("0x00")]) }
    ],
    name: "one more word of calldata",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [
      burn,
      { ...record(nonce), data: slice(record(nonce).data, 0, 35) }
    ],
    name: "calldata a byte short",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [
      burn,
      { ...record(nonce), data: slice(record(nonce).data, 0, 4) }
    ],
    name: "the selector alone",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, { ...record(nonce), data: "0x" }],
    name: "no calldata",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [
      burn,
      {
        ...record(nonce),
        data: concat(["0xdeadbeef", toHex(nonce, { size: 32 })])
      }
    ],
    name: "another selector at the change log",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, { ...record(nonce), value: 1n }],
    name: "a value",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, record(nonce), record(nonce)],
    name: "the record twice",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, record(nonce + 1n), record(nonce)],
    name: "another nonce's record before its own",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [record(nonce), burn],
    name: "the record before the change's calls",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [record(nonce), burn, record(nonce)],
    name: "the record before and after the change's calls",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ account, nonce }) => [
      {
        data: encodeKernelCalls([burn, record(nonce)]),
        to: account,
        value: 0n
      }
    ],
    name: "the record inside the account's own execution alone",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ account, nonce }) => [
      {
        data: encodeKernelCalls([burn, record(nonce)]),
        to: account,
        value: 0n
      },
      record(nonce)
    ],
    name: "the record inside the account's own execution, then again",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ account, nonce }) => [
      {
        data: encodeKernelCalls([record(nonce + 1n)]),
        to: account,
        value: 0n
      },
      burn,
      record(nonce)
    ],
    name: "another nonce's record inside the account's own execution, then its own",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ nonce }) => [burn, { ...record(nonce), to: other }],
    name: "the same selector at another address",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ account, nonce }) => [burn, { ...record(nonce), to: account }],
    name: "the same selector at the account itself",
    rootHistory: false
  },
  {
    admitted: false,
    calls: ({ account, nonce }) => [
      burn,
      { ...record(nonce), to: account },
      record(nonce)
    ],
    name: "the same selector at the account itself, then its own record",
    rootHistory: false
  },
  {
    // To the reader the other address is any contract the root may call.
    admitted: false,
    calls: ({ nonce }) => [
      burn,
      { ...record(nonce), to: other },
      record(nonce)
    ],
    name: "the same selector at another address, then its own record",
    rootHistory: true
  },
  {
    // The root's key carries whatever its holder signs before the record.
    admitted: false,
    calls: ({ nonce }) => [
      { data: "0x1234", to: other, value: 1n },
      record(nonce)
    ],
    name: "a call no rotation makes, then its own record",
    rootHistory: true
  }
]
