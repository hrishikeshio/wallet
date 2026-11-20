import { describe, expect, test } from "bun:test"
import { createPublicClient, custom, encodeAbiParameters, type Hex } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import type { SliceKernelClient, SliceKernelPermission } from "../types/kernel"
import {
  getKernelPermissionInstallState,
  getKernelPermissionKeyState
} from "./permissionState"

const account = "0x1111111111111111111111111111111111111111" as const
const policy = "0x2222222222222222222222222222222222222222" as const
const signer = privateKeyToAccount(`0x${"33".repeat(32)}`)
const permission = {
  id: "0x12345678",
  policies: [{ address: policy, data: "0x", kind: "device" }],
  signer: {
    account: signer,
    address: signer.address,
    data: signer.address,
    stubSignature: "0x1234"
  }
} as const satisfies SliceKernelPermission

const encodeMulticallResults = (returnData: readonly Hex[]) =>
  encodeAbiParameters(
    [
      {
        components: [
          { name: "success", type: "bool" },
          { name: "returnData", type: "bytes" }
        ],
        type: "tuple[]"
      }
    ],
    [returnData.map((data) => ({ returnData: data, success: true }))]
  )

describe("Kernel permission install state", () => {
  test("treats an undeployed account as uninstalled at nonce zero", async () => {
    const client = createPublicClient({
      chain: base,
      transport: custom({
        async request({ method }) {
          if (method === "eth_getCode") return "0x"
          throw new Error(`Unexpected RPC request: ${method}`)
        }
      })
    })

    await expect(
      getKernelPermissionInstallState({ account, client, permission })
    ).resolves.toEqual({ installNonce: 0n, installed: false })
  })

  test("requires every policy and signer package to be installed", async () => {
    const client = createPublicClient({
      chain: base,
      transport: custom({
        async request({ method }) {
          if (method === "eth_getCode") return "0x01"
          if (method === "eth_call") {
            return encodeMulticallResults([
              encodeAbiParameters([{ type: "uint256" }], [7n]),
              encodeAbiParameters([{ type: "bool" }], [false]),
              encodeAbiParameters([{ type: "bool" }], [true])
            ])
          }
          throw new Error(`Unexpected RPC request: ${method}`)
        }
      })
    })

    await expect(
      getKernelPermissionInstallState({ account, client, permission })
    ).resolves.toEqual({ installNonce: 7n, installed: false })
  })
})

/**
 * An account's own reads, answered: undeployed, or deployed at `installNonce`
 * with the permission's packages installed or not; `blockNumber` records the
 * block each read asked for.
 */
const accountState = (
  state: { installNonce: bigint; installed: boolean } | "undeployed"
) => {
  const blocks: (bigint | undefined)[] = []
  const client = {
    getCode: async ({ blockNumber }: { blockNumber?: bigint }) => {
      blocks.push(blockNumber)
      return state === "undeployed" ? "0x" : "0x01"
    },
    multicall: async ({
      blockNumber,
      contracts
    }: {
      blockNumber?: bigint
      contracts: readonly unknown[]
    }) => {
      blocks.push(blockNumber)
      if (state === "undeployed")
        throw new Error("Undeployed accounts hold no state.")
      return [
        state.installNonce,
        ...contracts.slice(1).map(() => state.installed)
      ]
    }
  } as unknown as SliceKernelClient
  return { blocks, client }
}

describe("Kernel permission key state", () => {
  test.each([
    {
      expected: { installNonce: 4n, status: "installed" },
      key: "an installed key, its approval spent installing it",
      state: { enableNonce: 3n, installNonce: 4n, installed: true }
    },
    {
      expected: { installNonce: 0n, status: "installed" },
      key: "an installed key without an approval, as a payment installs a checkout key",
      state: { installNonce: 0n, installed: true }
    },
    {
      expected: { installNonce: 1n, status: "removed" },
      key: "an uninstalled key without an approval",
      state: { installNonce: 1n, installed: false }
    },
    {
      expected: { installNonce: 2n, status: "enableable" },
      key: "a key not installed yet, its approval unspent",
      state: { enableNonce: 2n, installNonce: 2n, installed: false }
    },
    {
      expected: { installNonce: 3n, status: "removed" },
      key: "a key whose approval a checkpoint, an uninstall or another install burned",
      state: { enableNonce: 2n, installNonce: 3n, installed: false }
    },
    {
      expected: { installNonce: 2n, status: "removed" },
      key: "a key whose approval is for an install nonce the account never reached",
      state: { enableNonce: 3n, installNonce: 2n, installed: false }
    }
  ] as const)("$key is $expected.status", async ({ expected, state }) => {
    const { client } = accountState(state)
    await expect(
      getKernelPermissionKeyState({
        account,
        client,
        ...("enableNonce" in state ? { enableNonce: state.enableNonce } : {}),
        permission
      })
    ).resolves.toEqual(expected)
  })

  test("a key with a scoped hook is installed when Kernel finds the hook by its target", async () => {
    const hooked = {
      ...permission,
      hook: {
        address: "0x4444444444444444444444444444444444444444",
        data: "0x"
      }
    } as const satisfies SliceKernelPermission
    const asked: (readonly unknown[])[] = []
    const client = {
      getCode: async () => "0x01",
      multicall: async ({
        contracts
      }: {
        contracts: readonly { args?: readonly unknown[] }[]
      }) =>
        contracts.map(({ args = [] }, index) => {
          if (index === 0) return 4n
          asked.push(args)
          // Kernel looks a validation's hook up by `[scope | ValidationId]`,
          // any other module of the permission by its id.
          const [moduleType, , context] = args
          return moduleType === 11n
            ? context === `0x0102${hooked.id.slice(2)}${"00".repeat(16)}`
            : context === hooked.id
        })
    } as unknown as SliceKernelClient
    await expect(
      getKernelPermissionKeyState({
        account,
        client,
        enableNonce: 3n,
        permission: hooked
      })
    ).resolves.toEqual({ installNonce: 4n, status: "installed" })
    expect(asked.map(([moduleType]) => moduleType)).toEqual([5n, 6n, 11n])
  })

  test("an undeployed account holds no key, so only an approval at nonce zero enables one", async () => {
    const { blocks, client } = accountState("undeployed")
    await expect(
      getKernelPermissionKeyState({
        account,
        blockNumber: 9n,
        client,
        enableNonce: 0n,
        permission
      })
    ).resolves.toEqual({ installNonce: 0n, status: "enableable" })
    await expect(
      getKernelPermissionKeyState({ account, client, permission })
    ).resolves.toEqual({ installNonce: 0n, status: "removed" })
    // The block asked for, then the latest one.
    expect(blocks).toEqual([9n, undefined])
  })
})
