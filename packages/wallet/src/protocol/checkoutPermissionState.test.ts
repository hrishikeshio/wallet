import { describe, expect, it } from "bun:test"
import {
  type Address,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  multicall3Abi,
  pad,
  parseAbi
} from "viem"
import { base } from "viem/chains"
import {
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor
} from "./execution/commerce/policies"
import { kernelAccountAbi } from "./kernel/abi"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import { getSliceWalletP256SignerId } from "./p256Server"
import {
  getSliceWalletExecutionKeyState,
  getSliceWalletExecutionKeyStates,
  isSliceWalletCheckoutPermissionInstalled
} from "./permission"
import { getWalletPermissionId } from "./policy"
import type { SliceWalletFrameSession } from "./types/frame"
import type { SliceKernelClient } from "./types/kernel"

const account = "0x0000000000000000000000000000000000000001"
const coSigner = "0x0000000000000000000000000000000000000003"
const publicKey = `0x04${"11".repeat(32)}${"22".repeat(32)}` as const
const x = BigInt(`0x${"11".repeat(32)}`)
const y = BigInt(`0x${"22".repeat(32)}`)
const policy = createSliceCheckoutPolicyDescriptor({
  account,
  chainId: 8453,
  expiresAt: 2_000_000_000,
  startsAt: 1_900_000_000
})
const signerId = getSliceWalletP256SignerId(publicKey)
const session: SliceWalletFrameSession = {
  account,
  chainId: 8453,
  checkout: {
    allowanceUsdMicros: "250000000",
    coSignerAddress: coSigner,
    limits: { monthlyUsdMicros: "250000000" },
    termsVersion: 1,
    termsSalt: `0x${"ab".repeat(32)}` as const
  },
  expiresAt: policy.validUntil,
  grantKind: "checkout",
  permissionId: getWalletPermissionId(policy, signerId),
  policy,
  publicKey,
  signerId
}
const bool = (value: boolean) =>
  encodeAbiParameters([{ type: "bool" }], [value])
const storageAbi = parseAbi([
  "function configuration(bytes32 id,address kernel) view returns (uint256 sessionX,uint256 sessionY,address coSigner,bool initialized)"
])
const signerStorage = (values: readonly [bigint, bigint, Address, boolean]) =>
  encodeAbiParameters(
    [
      { type: "uint256" },
      { type: "uint256" },
      { type: "address" },
      { type: "bool" }
    ],
    values
  )

const fixture = (results: readonly Hex[]) => {
  const requests: { data: Hex; block: string }[] = []
  const client = createPublicClient({
    chain: base,
    transport: custom({
      async request({ method, params }) {
        if (method !== "eth_call")
          throw new Error(`Unexpected RPC request: ${method}`)
        const [call, block] = params as [{ data: Hex }, string]
        requests.push({ data: call.data, block })
        return encodeAbiParameters(
          [
            {
              type: "tuple[]",
              components: [
                { name: "success", type: "bool" },
                { name: "returnData", type: "bytes" }
              ]
            }
          ],
          [results.map((returnData) => ({ returnData, success: true }))]
        )
      }
    })
  })
  return { client, requests }
}

describe("installed checkout permission", () => {
  it("checks all modules and full signer coordinates in one exact-block multicall", async () => {
    const { client, requests } = fixture([
      bool(true),
      bool(true),
      bool(true),
      signerStorage([x, y, coSigner, true])
    ])
    expect(
      await isSliceWalletCheckoutPermissionInstalled({
        client,
        session,
        blockNumber: 10_000n
      })
    ).toBe(true)
    expect(requests).toHaveLength(1)
    expect(requests[0].block).toBe("0x2710")
    const decoded = decodeFunctionData({
      abi: multicall3Abi,
      data: requests[0].data
    })
    if (decoded.functionName !== "aggregate3")
      throw new Error("Expected one aggregate batch.")
    expect(decoded.args[0]).toHaveLength(4)
    const { manifest } = resolveSliceWalletDeployment({
      chainId: session.chainId
    })
    const modules = [
      manifest.contracts.scopedCallPolicy.address,
      manifest.contracts.timestampPolicy.address,
      manifest.contracts.cosignedCheckoutSigner.address
    ]
    for (const [index, call] of decoded.args[0].slice(0, 3).entries()) {
      expect(call.target.toLowerCase()).toBe(account.toLowerCase())
      const read = decodeFunctionData({
        abi: kernelAccountAbi,
        data: call.callData
      })
      expect(read.functionName).toBe("isModuleInstalled")
      if (read.functionName !== "isModuleInstalled")
        throw new Error("Unexpected module check.")
      expect(read.args[0]).toBe(index === 2 ? 6n : 5n)
      expect(read.args[1].toLowerCase()).toBe(modules[index].toLowerCase())
      expect(read.args[2]).toBe(session.permissionId)
    }
    expect(decoded.args[0][3].target.toLowerCase()).toBe(
      manifest.contracts.cosignedCheckoutSigner.address.toLowerCase()
    )
    const signer = decodeFunctionData({
      abi: storageAbi,
      data: decoded.args[0][3].callData
    })
    expect(signer.args).toEqual([
      pad(session.permissionId, { dir: "right", size: 32 }),
      account
    ])
  })

  it("refuses missing modules, uninitialized signers and either coordinate mismatch", async () => {
    for (const results of [
      [
        bool(false),
        bool(true),
        bool(true),
        signerStorage([x, y, coSigner, true])
      ],
      [
        bool(true),
        bool(false),
        bool(true),
        signerStorage([x, y, coSigner, true])
      ],
      [
        bool(true),
        bool(true),
        bool(false),
        signerStorage([x, y, coSigner, true])
      ],
      [
        bool(true),
        bool(true),
        bool(true),
        signerStorage([x, y, coSigner, false])
      ],
      [
        bool(true),
        bool(true),
        bool(true),
        signerStorage([x + 1n, y, coSigner, true])
      ],
      [
        bool(true),
        bool(true),
        bool(true),
        signerStorage([x, y + 1n, coSigner, true])
      ],
      [bool(true), bool(true), bool(true), signerStorage([x, y, account, true])]
    ]) {
      const { client } = fixture(results)
      expect(
        await isSliceWalletCheckoutPermissionInstalled({ client, session })
      ).toBe(false)
    }
  })
})

describe("a checkout key's state", () => {
  /** The account's own reads at `installNonce`, with the key's modules installed or not. */
  const accountState = (installNonce: bigint, installed: boolean) => {
    const modules: unknown[] = []
    const client = {
      getCode: async () => "0x01",
      multicall: async ({ contracts }: { contracts: readonly unknown[] }) => {
        modules.push(...contracts.slice(1))
        return [installNonce, ...contracts.slice(1).map(() => installed)]
      }
    } as unknown as SliceKernelClient
    return { client, modules }
  }

  it("is installed while every module is, and removed once it is not: a payment installed it without an approval", async () => {
    const installed = accountState(0n, true)
    await expect(
      getSliceWalletExecutionKeyState({ client: installed.client, session })
    ).resolves.toEqual({ installNonce: 0n, status: "installed" })
    // Its call policy, timestamp policy and signer.
    expect(installed.modules).toHaveLength(3)
    await expect(
      getSliceWalletExecutionKeyState({
        client: accountState(1n, false).client,
        session
      })
    ).resolves.toEqual({ installNonce: 1n, status: "removed" })
  })

  it("reads several keys of one account in one code read and one multicall", async () => {
    const managementPublicKey = `0x04${"33".repeat(64)}` as const
    const managementSignerId = getSliceWalletP256SignerId(managementPublicKey)
    const managementPolicy = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: 2_000_000_000,
      startsAt: 1_900_000_000
    })
    const management = {
      account,
      chainId: 8453,
      expiresAt: managementPolicy.validUntil,
      grantKind: "management",
      permissionId: getWalletPermissionId(managementPolicy, managementSignerId),
      policy: managementPolicy,
      publicKey: managementPublicKey,
      signerId: managementSignerId
    } satisfies SliceWalletFrameSession
    const reads: string[] = []
    // Only the checkout key's modules are installed; the install nonce is 3.
    const client = {
      getCode: async () => {
        reads.push("code")
        return "0x01"
      },
      multicall: async ({
        contracts
      }: {
        contracts: readonly { args: readonly unknown[] }[]
      }) => {
        reads.push("multicall")
        return [
          3n,
          ...contracts
            .slice(1)
            .map(({ args }) => args[2] === session.permissionId)
        ]
      }
    } as unknown as SliceKernelClient

    await expect(
      getSliceWalletExecutionKeyStates({
        client,
        keys: [
          { session },
          // Approved at 3: still enableable. At 2: burned.
          { enableNonce: 3n, session: management },
          { enableNonce: 2n, session: management }
        ]
      })
    ).resolves.toEqual([
      { installNonce: 3n, status: "installed" },
      { installNonce: 3n, status: "enableable" },
      { installNonce: 3n, status: "removed" }
    ])
    expect(reads).toEqual(["code", "multicall"])
    await expect(
      getSliceWalletExecutionKeyStates({ client, keys: [] })
    ).resolves.toEqual([])
    await expect(
      getSliceWalletExecutionKeyStates({
        client,
        keys: [
          { session },
          {
            session: {
              ...management,
              account: coSigner,
              policy: { ...managementPolicy, account: coSigner }
            }
          }
        ]
      })
    ).rejects.toThrow("share one account")
  })
})
