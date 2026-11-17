import { describe, expect, test } from "bun:test"
import {
  type Address,
  ContractFunctionExecutionError,
  ContractFunctionZeroDataError,
  createClient,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  type Hex,
  multicall3Abi,
  zeroAddress
} from "viem"
import { base } from "viem/chains"
import {
  classifySliceWalletCredentialRow,
  classifySliceWalletCredentialRows
} from "./credentialClassification"
import { generateSliceWalletP256KeyPair } from "./p256"
import {
  getSliceWalletP256SignerId,
  predictSliceWalletKernelAccountAddress,
  sliceWalletCurrentDeploymentProfileId
} from "./protocol/index"
import {
  getKernelValidatorValidationId,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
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

const ownOwner = getSliceWalletP256SignerId(credential("initial").publicKey)
const otherOwner = getSliceWalletP256SignerId(
  `0x04${"00".repeat(31)}03${"00".repeat(31)}04`
)

/** A root's owners and weights, as WeightedValidator lists them. */
type Root = readonly { owner: Address; weight: number }[]

/** A root another passkey holds alone. */
const otherRoot: Root = [{ owner: otherOwner, weight: 1 }]
/** The same, held by the classified passkey. */
const ownRoot: Root = [{ owner: ownOwner, weight: 1 }]
/** The classified passkey alone, carrying more weight. */
const heavyOwnRoot: Root = [{ owner: ownOwner, weight: 2 }]
/** A root two owners hold, the passkey first. */
const sharedRoot: Root = [
  { owner: ownOwner, weight: 1 },
  { owner: otherOwner, weight: 1 }
]

/** WeightedValidator's `soleOwner`: the only owner listed, whatever its weight. */
const soleOwnerOf = (root: Root) =>
  root.length === 1 ? (root[0]?.owner ?? zeroAddress) : zeroAddress

/** Kernel's `root()` where WeightedValidator is the root. */
const weightedRootValidation = getKernelValidatorValidationId(
  resolveSliceWalletDeployment({
    chainId: base.id,
    factoryVersion: sliceWalletCurrentDeploymentProfileId
  }).rootValidator
)

const fixture = ({
  chainId = base.id,
  deployed = true,
  device = false,
  root = otherRoot,
  validation = weightedRootValidation
}: {
  chainId?: number
  deployed?: boolean | "unavailable"
  device?: boolean | "unavailable"
  root?: Root | "unavailable"
  validation?: Hex
} = {}) => {
  const batches: string[][] = []
  const failure = {
    error: new Error("RPC unavailable"),
    status: "failure" as const
  }
  const client = createClient({
    chain: base,
    transport: custom({
      request: async () => {
        throw new Error("The classification uses the fixture's named actions.")
      }
    })
  }).extend(() => ({
    getChainId: async () => chainId,
    multicall: async ({
      contracts
    }: {
      contracts: readonly { functionName: string }[]
    }) => {
      batches.push(contracts.map(({ functionName }) => functionName))
      return contracts.map(({ functionName }) => {
        // Kernel's root validation: an account without code answers
        // nothing, which viem fails to decode.
        if (functionName === "root")
          return deployed === "unavailable"
            ? failure
            : deployed
              ? { result: validation, status: "success" as const }
              : {
                  error: new ContractFunctionExecutionError(
                    new ContractFunctionZeroDataError({ functionName }),
                    { abi: [], functionName }
                  ),
                  status: "failure" as const
                }
        const result =
          functionName !== "soleOwner"
            ? device
            : root === "unavailable"
              ? root
              : soleOwnerOf(root)
        return result === "unavailable"
          ? failure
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
      expect(batches).toEqual([["root", "soleOwner", "isModuleInstalled"]])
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

  test("takes WeightedValidator's owners for the root only while it is Kernel's root", async () => {
    const row = credential("initial")
    for (const [root, device, status] of [
      [ownRoot, false, "inactive"],
      [ownRoot, "unavailable", "unavailable"],
      // Its storage is not needed to tell the passkey holds no root.
      ["unavailable", false, "inactive"]
    ] as const) {
      const { client } = fixture({
        device,
        root,
        validation: getKernelValidatorValidationId(`0x${"ab".repeat(20)}`)
      })
      expect(
        await classifySliceWalletCredentialRows({
          chainId: base.id,
          client,
          rows: [row]
        })
      ).toEqual([{ credential: row, status }])
    }
  })

  test("classifies the root's only owner as active whatever its weight", async () => {
    const { client } = fixture({ root: heavyOwnRoot })
    const row = credential("initial")
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows: [row]
      })
    ).toEqual([{ credential: row, status: "active" }])
  })

  test("classifies a passkey first among several root owners as inactive", async () => {
    const { client } = fixture({ root: sharedRoot })
    const row = credential("initial")
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows: [row]
      })
    ).toEqual([{ credential: row, status: "inactive" }])
  })

  test("takes an account without code from the row's creation", async () => {
    const { batches, client } = fixture({ deployed: false })
    const { publicKeyHex: publicKey } = await generateSliceWalletP256KeyPair()
    const created = {
      ...credential("initial"),
      accountAddress: await predictSliceWalletKernelAccountAddress({
        chainId: base.id,
        credential: {
          credentialIdHash: credential("initial").credentialIdHash,
          publicKey
        },
        factoryVersion: sliceWalletCurrentDeploymentProfileId,
        index: 0n,
        recoveryGuardians: null
      }),
      publicKey
    }
    const other = credential("initial")
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows: [created, other]
      })
    ).toEqual([
      { credential: created, status: "active" },
      { credential: other, status: "inactive" }
    ])
    // Whether it has code comes with the roles, in the same batch.
    expect(batches).toHaveLength(1)
  })

  test("tells an account without code from a failed request through viem's own multicall", async () => {
    const { publicKeyHex: publicKey } = await generateSliceWalletP256KeyPair()
    const created = {
      ...credential("initial"),
      accountAddress: await predictSliceWalletKernelAccountAddress({
        chainId: base.id,
        credential: {
          credentialIdHash: credential("initial").credentialIdHash,
          publicKey
        },
        factoryVersion: sliceWalletCurrentDeploymentProfileId,
        index: 0n,
        recoveryGuardians: null
      }),
      publicKey
    }
    const device = credential("device")
    const chain = (answer: "each view" | "the batch" | "none") =>
      createPublicClient({
        chain: base,
        transport: custom({
          request: async ({ method, params }) => {
            if (method === "eth_chainId") return `0x${base.id.toString(16)}`
            if (method !== "eth_call" || answer === "none")
              throw new Error("RPC unavailable")
            // The node answers the Multicall3 call itself with nothing,
            // which tells nothing of the accounts.
            if (answer === "the batch") return "0x"
            const [{ data }] = params as [{ data: Hex }]
            const { args } = decodeFunctionData({ abi: multicall3Abi, data })
            const [calls] = args as readonly [readonly { callData: Hex }[]]
            // Nothing holds code there: every view answers nothing.
            return encodeFunctionResult({
              abi: multicall3Abi,
              functionName: "aggregate3",
              result: calls.map(() => ({
                returnData: "0x" as const,
                success: true
              }))
            })
          }
        })
      })
    for (const [answer, statuses] of [
      ["each view", ["active", "inactive"]],
      ["the batch", ["unavailable", "unavailable"]],
      ["none", ["unavailable", "unavailable"]]
    ] as const)
      expect(
        await classifySliceWalletCredentialRows({
          chainId: base.id,
          client: chain(answer),
          rows: [created, device]
        })
      ).toEqual([
        { credential: created, status: statuses[0] },
        { credential: device, status: statuses[1] }
      ])
  })

  test("takes a failed read of the code for no answer, not for an account without code", async () => {
    const { client } = fixture({ deployed: "unavailable" })
    const { publicKeyHex: publicKey } = await generateSliceWalletP256KeyPair()
    const created = {
      ...credential("initial"),
      accountAddress: await predictSliceWalletKernelAccountAddress({
        chainId: base.id,
        credential: {
          credentialIdHash: credential("initial").credentialIdHash,
          publicKey
        },
        factoryVersion: sliceWalletCurrentDeploymentProfileId,
        index: 0n,
        recoveryGuardians: null
      }),
      publicKey
    }
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows: [created]
      })
    ).toEqual([{ credential: created, status: "unavailable" }])
  })

  test("reads nothing more from a client on another chain: every row is unavailable", async () => {
    const { batches, client } = fixture({ chainId: 1, root: ownRoot })
    const rows = [credential("initial"), credential("device")]
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows
      })
    ).toEqual(rows.map((credential) => ({ credential, status: "unavailable" })))
    expect(batches).toEqual([])
  })

  test("reads both roles of every passkey in one tolerant batch", async () => {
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
        "root",
        "soleOwner",
        "isModuleInstalled",
        "root",
        "soleOwner",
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
        rootOwner: ownOwner
      })
    ).toBe("active")
    expect(
      await classify("initial", {
        deployed: true,
        deviceInstalled: true,
        rootOwner: otherOwner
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
