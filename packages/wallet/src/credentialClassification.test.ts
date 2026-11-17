import { describe, expect, test } from "bun:test"
import { createClient, custom } from "viem"
import { base } from "viem/chains"
import {
  classifySliceWalletCredentialRow,
  classifySliceWalletCredentialRows
} from "./credentialClassification"
import {
  getSliceWalletP256SignerId,
  sliceWalletCurrentDeploymentProfileId
} from "./protocol/index"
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

/** WeightedValidator's storage of a root another passkey holds alone. */
const otherRoot = [
  1,
  1,
  getSliceWalletP256SignerId(`0x04${"00".repeat(31)}03${"00".repeat(31)}04`)
] as const
/** The same, held by the classified passkey. */
const ownRoot = [
  1,
  1,
  getSliceWalletP256SignerId(credential("initial").publicKey)
] as const

const fixture = ({
  device = false,
  root = otherRoot
}: {
  device?: boolean | "unavailable"
  root?: typeof otherRoot | typeof ownRoot | "unavailable"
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
        const result = functionName === "weightedStorage" ? root : device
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
      expect(batches).toEqual([["weightedStorage", "isModuleInstalled"]])
    }
  )

  test.each(["initial", "device", "sub_account", "existing_account"] as const)(
    "classifies the current root as active regardless of its %s registration",
    async (kind) => {
      const { client } = fixture({ root: ownRoot })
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
        "weightedStorage",
        "isModuleInstalled",
        "weightedStorage",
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
      { root: ownRoot, device: "unavailable" },
      "active"
    ],
    [
      "an unreadable root and absent device",
      { root: "unavailable", device: false },
      "unavailable"
    ],
    [
      "a replaced root and unreadable device",
      { root: otherRoot, device: "unavailable" },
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

describe("a credential row's status from what the chain holds of its account", () => {
  const classify = (
    registrationKind: SliceWalletRegistryCredential["registrationKind"],
    read: Parameters<typeof classifySliceWalletCredentialRow>[0]["read"]
  ) =>
    classifySliceWalletCredentialRow({
      chainId: base.id,
      credential: credential(registrationKind),
      read
    })

  test("is active where the passkey holds the root alone or is a device, whatever its registration", async () => {
    expect(
      await classify("device", {
        deployed: true,
        deviceInstalled: false,
        rootOwner: ownRoot[2]
      })
    ).toBe("active")
    expect(
      await classify("initial", {
        deployed: true,
        deviceInstalled: true,
        rootOwner: otherRoot[2]
      })
    ).toBe("active")
    expect(
      await classify("initial", {
        deployed: true,
        deviceInstalled: false,
        rootOwner: null
      })
    ).toBe("inactive")
  })

  test("takes an account without code from the row's creation, and leaves an unread one unavailable", async () => {
    expect(await classify("device", { deployed: false })).toBe("inactive")
    // The fixture's account isn't the one its creation derives.
    expect(await classify("initial", { deployed: false })).toBe("inactive")
    expect(await classify("initial", null)).toBe("unavailable")
  })
})
