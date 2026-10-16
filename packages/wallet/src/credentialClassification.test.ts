import { describe, expect, test } from "bun:test"
import { createClient, custom } from "viem"
import { base } from "viem/chains"
import { classifySliceWalletCredentialRows } from "./credentialClassification"
import { sliceWalletCurrentDeploymentProfileId } from "./protocol/index"
import type { SliceWalletRegistryCredential } from "./types/registry"

const credential = (
  registrationKind: SliceWalletRegistryCredential["registrationKind"]
): SliceWalletRegistryCredential => ({
  accountAddress: "0x1111111111111111111111111111111111111111",
  accountIndex: 0,
  createdAt: "2026-10-16T00:00:00.000Z",
  credentialIdHash: `0x${"22".repeat(32)}`,
  factoryVersion: sliceWalletCurrentDeploymentProfileId,
  publicKey: `0x04${"00".repeat(31)}01${"00".repeat(31)}02`,
  recoveryGuardians: null,
  recoveryPermissionId: null,
  registrationKind
})

const fixture = ({
  device = false,
  root = [3n, 4n]
}: {
  device?: boolean | "unavailable"
  root?: readonly [bigint, bigint] | "unavailable"
} = {}) => {
  const batches: string[][] = []
  const client = createClient({
    chain: base,
    transport: custom({
      request: async () => {
        throw new Error("The classification uses the fixture's named actions.")
      }
    })
  }).extend(() => ({
    getChainId: async () => base.id,
    getCode: async () => "0x01" as const,
    multicall: async ({
      contracts
    }: {
      contracts: readonly { functionName: string }[]
    }) => {
      batches.push(contracts.map(({ functionName }) => functionName))
      return contracts.map(({ functionName }) => {
        const result =
          functionName === "webAuthnValidatorStorage" ? root : device
        return result === "unavailable"
          ? { error: new Error("RPC unavailable"), status: "failure" as const }
          : { result, status: "success" as const }
      })
    }
  }))
  return { batches, client }
}

describe("passkey classification follows the roles a chain holds", () => {
  test.each(["initial", "sub_account", "existing_account"] as const)(
    "classifies a former %s main passkey installed as a device as active",
    async (kind) => {
      const { batches, client } = fixture({ device: true })
      const row = credential(kind)
      expect(
        await classifySliceWalletCredentialRows({
          chainId: base.id,
          client,
          rows: [row]
        })
      ).toEqual([{ credential: row, status: "active" }])
      expect(batches).toEqual([
        ["webAuthnValidatorStorage", "isModuleInstalled"]
      ])
    }
  )

  test.each(["initial", "device", "sub_account", "existing_account"] as const)(
    "classifies the current root as active regardless of its %s registration",
    async (kind) => {
      const { client } = fixture({ root: [1n, 2n] })
      const row = credential(kind)
      expect(
        await classifySliceWalletCredentialRows({
          chainId: base.id,
          client,
          rows: [row]
        })
      ).toEqual([{ credential: row, status: "active" }])
    }
  )

  test.each(["initial", "device", "sub_account", "existing_account"] as const)(
    "classifies an unheld %s passkey as inactive without deriving authority from registration",
    async (kind) => {
      const { client } = fixture()
      const row = credential(kind)
      expect(
        await classifySliceWalletCredentialRows({
          chainId: base.id,
          client,
          rows: [row]
        })
      ).toEqual([{ credential: row, status: "inactive" }])
    }
  )

  test("reads both roles of every deployed passkey in one tolerant batch", async () => {
    const { batches, client } = fixture({ device: true })
    const rows = [credential("initial"), credential("existing_account")]
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows
      })
    ).toEqual(rows.map((credential) => ({ credential, status: "active" })))
    expect(batches).toEqual([
      [
        "webAuthnValidatorStorage",
        "isModuleInstalled",
        "webAuthnValidatorStorage",
        "isModuleInstalled"
      ]
    ])
  })

  test.each([
    [
      "a held device with an unreadable root",
      { root: "unavailable", device: true },
      "active"
    ],
    [
      "the current root with an unreadable device",
      { root: [1n, 2n], device: "unavailable" },
      "active"
    ],
    [
      "an unreadable root and absent device",
      { root: "unavailable", device: false },
      "unavailable"
    ],
    [
      "a replaced root and unreadable device",
      { root: [3n, 4n], device: "unavailable" },
      "unavailable"
    ]
  ] as const)(
    "does not confuse failed reads with absence: %s",
    async (_label, state, expected) => {
      const { client } = fixture(state)
      const row = credential("initial")
      expect(
        await classifySliceWalletCredentialRows({
          chainId: base.id,
          client,
          rows: [row]
        })
      ).toEqual([{ credential: row, status: expected }])
    }
  )
})
