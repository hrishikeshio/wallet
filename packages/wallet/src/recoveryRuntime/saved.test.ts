import { describe, expect, it, mock } from "bun:test"
import {
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  zeroAddress
} from "viem"
import { base, mainnet } from "viem/chains"
import {
  kernelEntryPoint,
  kernelEntryPointNonceAbi,
  sliceWalletKernelV4Ep09R1DeploymentProfileId
} from "../protocol/kernel"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import { getSliceWalletRecoveryRequestOperations } from "../recoveryRequest"
import { serializeSliceWalletReplayableUserOperation } from "../rotation/serialization"
import type {
  SliceWalletRecoverySession,
  SliceWalletRecoverySessionRequest
} from "../types/recoveryRuntime"
import { readSliceWalletSavedRecovery } from "./saved"
import { sliceWalletRecoverySessionStorageKey } from "./session"

const account = "0x1111111111111111111111111111111111111111" as const
const temporaryCredential = {
  credentialId: "replacement-passkey",
  credentialIdHash: `0x${"44".repeat(32)}`,
  credentialPublicKey: `0x04${"55".repeat(64)}`,
  rootSalt: `0x${"5a".repeat(32)}`
} as const
/** The request the runtime journaled: one proposal for both chains. */
const request = ((): SliceWalletRecoverySessionRequest => {
  // Built as the runtime builds them, from the request alone.
  const { creation, execution, proposal } =
    getSliceWalletRecoveryRequestOperations({
      account,
      accountIndex: 2,
      chainIds: [mainnet.id, base.id],
      configurationEpoch: 1n,
      factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
      finalizer: "0x3333333333333333333333333333333333333333",
      nonce:
        getSliceWalletRecoveryNonceKey({
          permissionId: "0x12345678",
          requestKey: 0x51c3n
        }) << 64n,
      permissionId: "0x12345678",
      replacement: {
        credentialIdHash: temporaryCredential.credentialIdHash,
        publicKey: temporaryCredential.credentialPublicKey,
        salt: temporaryCredential.rootSalt
      }
    })
  return {
    chainIds: creation.chainIds,
    configurationEpoch: "1",
    creation: serializeSliceWalletReplayableUserOperation(
      creation.userOperation
    ),
    execution: serializeSliceWalletReplayableUserOperation(
      execution.userOperation
    ),
    proposal: {
      callData: proposal.callData,
      nonce: proposal.nonce.toString(),
      permissionId: "0x12345678"
    }
  }
})()
const session = {
  accounts: [
    {
      account,
      accountIndex: 2,
      phase: "rotation_proposed",
      requests: [request],
      temporaryCredential
    }
  ],
  // Ethereum, where sign-ins are recorded, then Base.
  chainIds: [mainnet.id, base.id],
  credentialIdHash: `0x${"22".repeat(32)}`,
  credentialPublicKey: `0x04${"11".repeat(64)}`,
  idCredential: null,
  guardianAddress: "0x3333333333333333333333333333333333333333"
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

/** Where the request's own key stands on each chain: 1 once proposed. */
const sequences = new Map<number, bigint>()

/**
 * A chain whose only state is one pending proposal and its timelock: on
 * Ethereum at 150, valid after 200; on Base at 152, valid after 230.
 */
const connect = (chainId: number) => ({
  batchFetch: async () => [],
  chain: chainId === base.id ? base : mainnet,
  transport: custom({
    request: async ({
      method,
      params
    }: {
      method: string
      params?: readonly unknown[]
    }) => {
      if (method === "eth_chainId") return `0x${chainId.toString(16)}`
      if (method === "eth_getBlockByNumber")
        return {
          hash: `0x${"11".repeat(32)}`,
          number: "0x10",
          timestamp: chainId === base.id ? "0x98" : "0x96",
          transactions: []
        }
      if (method !== "eth_call") return null
      const [call] = params as [{ data: Hex; to: Hex }]
      if (call.to.toLowerCase() === kernelEntryPoint.address.toLowerCase()) {
        const { args } = decodeFunctionData({
          abi: kernelEntryPointNonceAbi,
          data: call.data
        })
        return encodeAbiParameters(
          [{ type: "uint256" }],
          [(args[1] << 64n) | (sequences.get(chainId) ?? 1n)]
        )
      }
      const { functionName } = decodeFunctionData({
        abi: timelockAbi,
        data: call.data
      })
      return functionName === "getProposal"
        ? encodeAbiParameters(
            [{ type: "uint8" }, { type: "uint256" }, { type: "uint256" }],
            [1, chainId === base.id ? 230n : 200n, 0n]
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
      chainIds: [mainnet.id, base.id],
      connect,
      storage: storageWith(session)
    })
    expect(saved).toEqual({
      account,
      accountIndex: 2,
      // One wait, on the latest clock, until the later chain's proposal.
      blockTimestamp: 152n,
      chains: [
        {
          blockTimestamp: 150n,
          chainId: mainnet.id,
          proposal: { status: "pending", validAfter: 200n, validUntil: 0n }
        },
        {
          blockTimestamp: 152n,
          chainId: base.id,
          proposal: { status: "pending", validAfter: 230n, validUntil: 0n }
        }
      ],
      config: { delaySec: 100 },
      phase: "rotation_proposed",
      proposal: { status: "pending", validAfter: 230n, validUntil: 0n },
      guardianAddress: session.guardianAddress,
      recoveryGuardians: null,
      signer: "key"
    })
  })

  it("shows a recovery stopped by its key's burn, where its proposal is still recorded", async () => {
    // One of the account's passkeys burned the request's key on Base. The
    // proposal there isn't cancelled yet, and can never be executed.
    sequences.set(base.id, 3n)
    try {
      const saved = await readSliceWalletSavedRecovery({
        chainIds: [mainnet.id, base.id],
        connect,
        storage: storageWith(session)
      })
      expect(saved?.chains.map(({ proposal }) => proposal.status)).toEqual([
        "pending",
        "cancelled"
      ])
      expect(saved?.proposal?.status).toBe("cancelled")
    } finally {
      sequences.clear()
    }
  })

  it("has nothing to show for no, finished or other chains' recoveries", async () => {
    const reads = mock(connect)
    expect(
      await readSliceWalletSavedRecovery({
        chainIds: [mainnet.id, base.id],
        connect: reads,
        storage: storageWith(null)
      })
    ).toBeNull()
    expect(
      await readSliceWalletSavedRecovery({
        chainIds: [mainnet.id, base.id],
        connect: reads,
        storage: storageWith({
          ...session,
          accounts: [
            {
              account,
              accountIndex: 2,
              phase: "verified",
              temporaryCredential,
              verifiedRootPublicKey: temporaryCredential.credentialPublicKey
            }
          ]
        })
      })
    ).toBeNull()
    expect(
      await readSliceWalletSavedRecovery({
        chainIds: [base.id],
        connect: reads,
        storage: storageWith(session)
      })
    ).toBeNull()
    expect(reads).not.toHaveBeenCalled()
  })
})
