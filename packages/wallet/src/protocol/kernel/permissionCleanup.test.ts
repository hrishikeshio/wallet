import { describe, expect, test } from "bun:test"
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  parseAbi,
  zeroAddress
} from "viem"
import { base } from "viem/chains"
import { sliceWalletKernelAddresses } from "../constants"
import { createRecoveryPermission } from "../recovery"
import { getKernelPermissionDetachedCleanupCalls } from "./permissionCleanup"

const account = "0x1111111111111111111111111111111111111111" as const
const permission = createRecoveryPermission({
  chainId: base.id,
  recoveryGuardians: {
    guardians: [
      { address: "0x2222222222222222222222222222222222222222", weight: 1 }
    ],
    threshold: 1
  }
})
const lifecycleAbi = parseAbi(["function onUninstall(bytes data)"])
const bool = (value: boolean) =>
  encodeAbiParameters([{ type: "bool" }], [value])
const timelock = (live: boolean) =>
  encodeAbiParameters(
    [
      { type: "uint48" },
      { type: "uint48" },
      { type: "address" },
      { type: "bool" }
    ],
    [live ? 3 : 0, live ? 30 : 0, zeroAddress, live]
  )
const guardianConfig = (live: boolean) =>
  encodeAbiParameters(
    [{ type: "uint24" }, { type: "uint24" }, { type: "address" }],
    [live ? 1 : 0, live ? 1 : 0, live ? account : zeroAddress]
  )
const clientWith = (values: readonly Hex[], deployed = true) => {
  const requests: string[] = []
  const client = createPublicClient({
    chain: base,
    transport: custom({
      async request({ method }) {
        requests.push(method)
        if (method === "eth_getCode") return deployed ? "0x01" : "0x"
        if (method === "eth_call")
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
            [values.map((returnData) => ({ returnData, success: true }))]
          )
        throw new Error(`Unexpected RPC request: ${method}`)
      }
    })
  })
  return { client, requests }
}

describe("detached permission cleanup", () => {
  test("batches membership and config reads, and clears only detached live config", async () => {
    const { client, requests } = clientWith([
      bool(false),
      bool(false),
      bool(false),
      timelock(true),
      guardianConfig(true)
    ])
    const calls = await getKernelPermissionDetachedCleanupCalls({
      account,
      client,
      permission
    })
    expect(calls.map(({ to }) => to)).toEqual([
      sliceWalletKernelAddresses.timelockPolicy,
      sliceWalletKernelAddresses.weightedEcdsaSigner
    ])
    expect(calls.every(({ value }) => value === 0n)).toBe(true)
    expect(
      calls.map(
        ({ data }) => decodeFunctionData({ abi: lifecycleAbi, data }).args[0]
      )
    ).toEqual([
      `${permission.id}${"00".repeat(28)}`,
      `${permission.id}${"00".repeat(28)}`
    ])
    expect(requests).toEqual(["eth_getCode", "eth_call"])
  })

  test("leaves clean absent and active configurations alone", async () => {
    for (const active of [false, true]) {
      const { client } = clientWith([
        bool(active),
        bool(active),
        bool(active),
        timelock(active),
        guardianConfig(active)
      ])
      expect(
        await getKernelPermissionDetachedCleanupCalls({
          account,
          client,
          permission
        })
      ).toEqual([])
    }
  })

  test("refuses partially installed authority instead of clearing active modules", async () => {
    const { client } = clientWith([
      bool(true),
      bool(false),
      bool(false),
      timelock(true),
      guardianConfig(true)
    ])
    await expect(
      getKernelPermissionDetachedCleanupCalls({ account, client, permission })
    ).rejects.toThrow("partially installed")
  })

  test("does not read undeployed module configuration", async () => {
    const { client, requests } = clientWith([], false)
    expect(
      await getKernelPermissionDetachedCleanupCalls({
        account,
        client,
        permission
      })
    ).toEqual([])
    expect(requests).toEqual(["eth_getCode"])
  })

  test("clears a detached WebAuthn signer without disturbing active device authority", async () => {
    const device = {
      id: "0x12345678",
      policies: [
        {
          address: sliceWalletKernelAddresses.sudoPolicy,
          data: "0x",
          kind: "sudo"
        }
      ],
      signer: { address: sliceWalletKernelAddresses.webAuthnSigner, data: "0x" }
    } as const
    const coordinates = encodeAbiParameters(
      [{ type: "uint256" }, { type: "uint256" }],
      [1n, 2n]
    )
    const { client } = clientWith([bool(false), bool(false), coordinates])
    const calls = await getKernelPermissionDetachedCleanupCalls({
      account,
      client,
      permission: device
    })
    expect(calls).toHaveLength(1)
    expect(calls[0]?.to).toBe(sliceWalletKernelAddresses.webAuthnSigner)
  })
})
