import { describe, expect, it, mock } from "bun:test"
import {
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  zeroAddress
} from "viem"
import { base } from "viem/chains"
import type { SliceWalletRecoverySession } from "../types/recoveryRuntime"
import { readSliceWalletSavedRecovery } from "./saved"
import { sliceWalletRecoverySessionStorageKey } from "./session"

const account = "0x1111111111111111111111111111111111111111" as const
const temporaryCredential = {
  credentialId: "replacement-passkey",
  credentialIdHash: `0x${"44".repeat(32)}`,
  credentialPublicKey: `0x04${"55".repeat(64)}`
} as const
const session = {
  accounts: [
    {
      account,
      accountIndex: 2,
      phase: "rotation_proposed",
      proposal: {
        callData: "0x1234",
        nonce: "2",
        permissionId: "0x12345678",
        submissionHash: `0x${"88".repeat(32)}`
      },
      temporaryCredential
    }
  ],
  chainId: base.id,
  credentialIdHash: `0x${"22".repeat(32)}`,
  credentialPublicKey: `0x04${"11".repeat(64)}`,
  idCredential: null,
  recoverySignerAddress: "0x3333333333333333333333333333333333333333"
} satisfies SliceWalletRecoverySession

const storageWith = (value: SliceWalletRecoverySession | null) => {
  const values = new Map<string, string>()
  if (value !== null)
    values.set(sliceWalletRecoverySessionStorageKey, JSON.stringify(value))
  return {
    clear: () => values.clear(),
    getItem: (key: string) => values.get(key) ?? null,
    get length() {
      return values.size
    },
    key: (index: number) => [...values.keys()][index] ?? null,
    removeItem: (key: string) => {
      values.delete(key)
    },
    setItem: (key: string, value: string) => {
      values.set(key, value)
    }
  } satisfies Storage
}

const timelockAbi = [
  {
    inputs: [
      { name: "account", type: "address" },
      { name: "callData", type: "bytes" },
      { name: "nonce", type: "uint256" },
      { name: "id", type: "bytes32" },
      { name: "wallet", type: "address" }
    ],
    name: "getProposal",
    outputs: [],
    stateMutability: "view",
    type: "function"
  },
  {
    inputs: [
      { name: "", type: "bytes32" },
      { name: "", type: "address" }
    ],
    name: "timelockConfig",
    outputs: [],
    stateMutability: "view",
    type: "function"
  }
] as const

/** A chain whose only state is one pending proposal and its timelock. */
const connect = () => ({
  batchFetch: async () => [],
  chain: base,
  transport: custom({
    request: async ({
      method,
      params
    }: {
      method: string
      params?: readonly unknown[]
    }) => {
      if (method === "eth_chainId") return `0x${base.id.toString(16)}`
      if (method === "eth_getBlockByNumber")
        return {
          hash: `0x${"11".repeat(32)}`,
          number: "0x10",
          timestamp: "0x96",
          transactions: []
        }
      if (method !== "eth_call") return null
      const [call] = params as [{ data: Hex }]
      const { functionName } = decodeFunctionData({
        abi: timelockAbi,
        data: call.data
      })
      return functionName === "getProposal"
        ? encodeAbiParameters(
            [{ type: "uint8" }, { type: "uint256" }, { type: "uint256" }],
            [1, 200n, 0n]
          )
        : encodeAbiParameters(
            [
              { type: "uint48" },
              { type: "uint48" },
              { type: "address" },
              { type: "bool" }
            ],
            [100, 0, zeroAddress, true]
          )
    }
  })
})

describe("saved recovery", () => {
  it("reads an unfinished recovery's waiting period without the key", async () => {
    const saved = await readSliceWalletSavedRecovery({
      allowedChainIds: [base.id],
      connect,
      storage: storageWith(session)
    })
    expect(saved).toEqual({
      account,
      accountIndex: 2,
      blockTimestamp: 150n,
      chainId: base.id,
      config: { delaySec: 100 },
      phase: "rotation_proposed",
      proposal: { status: "pending", validAfter: 200n, validUntil: 0n },
      recoverySignerAddress: session.recoverySignerAddress,
      signer: "key"
    })
  })

  it("has nothing to show for no, finished or foreign-chain recoveries", async () => {
    const reads = mock(connect)
    expect(
      await readSliceWalletSavedRecovery({
        allowedChainIds: [base.id],
        connect: reads,
        storage: storageWith(null)
      })
    ).toBeNull()
    expect(
      await readSliceWalletSavedRecovery({
        allowedChainIds: [base.id],
        connect: reads,
        storage: storageWith({
          ...session,
          accounts: [
            {
              account,
              accountIndex: 2,
              phase: "verified",
              proposal: null,
              temporaryCredential,
              verifiedRootPublicKey: temporaryCredential.credentialPublicKey
            }
          ]
        })
      })
    ).toBeNull()
    expect(
      await readSliceWalletSavedRecovery({
        allowedChainIds: [1],
        connect: reads,
        storage: storageWith(session)
      })
    ).toBeNull()
    expect(reads).not.toHaveBeenCalled()
  })
})
