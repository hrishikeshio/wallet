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
  getSliceWalletOwnerId,
  predictSliceWalletKernelAccountAddress,
  sliceWalletCurrentDeploymentProfileId
} from "./protocol/index"
import {
  getKernelValidatorValidationId,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { testOwnerKey } from "./protocol/test/testOwnerKey"
import type { SliceWalletRegistryCredential } from "./types/registry"

/** A fresh owner's key: a new passkey's, then a leanSPHINCS key. */
const newOwnerKey = async () =>
  testOwnerKey(
    (await generateSliceWalletP256KeyPair()).publicKeyHex,
    crypto.randomUUID()
  )

const credential = (
  registrationKind: SliceWalletRegistryCredential["registrationKind"]
): SliceWalletRegistryCredential => ({
  accountAddress: "0x1111111111111111111111111111111111111111",
  accountIndex: 0,
  createdAt: "2026-10-16T00:00:00.000Z",
  credentialIdHash: `0x${"22".repeat(32)}`,
  factoryVersion: sliceWalletCurrentDeploymentProfileId,
  // An owner's key: a passkey's, then a leanSPHINCS key.
  publicKey: `0x04${"00".repeat(31)}01${"00".repeat(31)}02${"44".repeat(32)}`,
  recoveryGuardians: null,
  recoveryPermissionId: null,
  registrationKind
})

const ownOwner = getSliceWalletOwnerId(credential("initial").publicKey)
const otherOwner = getSliceWalletOwnerId(
  `0x04${"00".repeat(31)}03${"00".repeat(31)}04${"55".repeat(32)}`
)

/** The owners a chain's root holds, by owner id. */
type Root = readonly Address[]

/** A root another passkey holds alone. */
const otherRoot: Root = [otherOwner]
/** The same, held by the classified passkey. */
const ownRoot: Root = [ownOwner]
/** A root two owners hold, the classified passkey among them. */
const sharedRoot: Root = [otherOwner, ownOwner]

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
  root = otherRoot,
  validation = weightedRootValidation
}: {
  chainId?: number
  deployed?: boolean | "unavailable"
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
      contracts: readonly {
        args?: readonly (Address | Hex)[]
        functionName: string
      }[]
    }) => {
      batches.push(contracts.map(({ functionName }) => functionName))
      return contracts.map(({ args, functionName }) => {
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
        if (root === "unavailable") return failure
        // WeightedValidator's `owners(owner, account)`: weight, next, removed.
        const [owner] = args ?? []
        const held = root.some((id) => id === owner)
        return {
          result: [held ? 1 : 0, zeroAddress, false] as const,
          status: "success" as const
        }
      })
    }
  }))
  return { batches, client }
}

describe("passkey classification follows the owners a chain holds", () => {
  test.each(["initial", "added", "sub_account", "existing_account"] as const)(
    "classifies an owner of the root as active whatever its %s registration",
    async (kind) => {
      for (const root of [ownRoot, sharedRoot]) {
        const { batches, client } = fixture({ root })
        const row = credential(kind)
        expect(
          await classifySliceWalletCredentialRows({
            chainId: base.id,
            client,
            rows: [row]
          })
        ).toEqual([{ credential: row, status: "active" }])
        expect(batches).toEqual([["root", "owners"]])
      }
    }
  )

  test.each(["initial", "added", "sub_account", "existing_account"] as const)(
    "classifies a %s passkey the root doesn't hold as inactive, deriving no authority from registration",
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
    // Its storage is not needed to tell the passkey holds no root.
    for (const root of [ownRoot, "unavailable"] as const) {
      const { client } = fixture({
        root,
        validation: getKernelValidatorValidationId(`0x${"ab".repeat(20)}`)
      })
      expect(
        await classifySliceWalletCredentialRows({
          chainId: base.id,
          client,
          rows: [row]
        })
      ).toEqual([{ credential: row, status: "inactive" }])
    }
  })

  test("does not confuse a failed read of the owners with absence", async () => {
    const { client } = fixture({ root: "unavailable" })
    const row = credential("initial")
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows: [row]
      })
    ).toEqual([{ credential: row, status: "unavailable" }])
  })

  test("takes an account without code from the row's creation", async () => {
    const { batches, client } = fixture({ deployed: false })
    const publicKey = await newOwnerKey()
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
    const publicKey = await newOwnerKey()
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
    const added = credential("added")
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
          rows: [created, added]
        })
      ).toEqual([
        { credential: created, status: statuses[0] },
        { credential: added, status: statuses[1] }
      ])
  })

  test("takes a failed read of the code for no answer, not for an account without code", async () => {
    const { client } = fixture({ deployed: "unavailable" })
    const publicKey = await newOwnerKey()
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
    const rows = [credential("initial"), credential("added")]
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows
      })
    ).toEqual(rows.map((credential) => ({ credential, status: "unavailable" })))
    expect(batches).toEqual([])
  })

  test("reads every passkey's owner slot in one tolerant batch", async () => {
    const { batches, client } = fixture({ root: ownRoot })
    const rows = [credential("initial"), credential("existing_account")]
    expect(
      await classifySliceWalletCredentialRows({
        chainId: base.id,
        client,
        rows
      })
    ).toEqual(rows.map((credential) => ({ credential, status: "active" })))
    expect(batches).toEqual([["root", "owners", "root", "owners"]])
  })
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

  test("is active where the passkey is an owner of the root, whatever its registration", async () => {
    expect(await classify("added", { deployed: true, owner: true })).toBe(
      "active"
    )
    expect(await classify("initial", { deployed: true, owner: false })).toBe(
      "inactive"
    )
  })

  test("takes an account without code from the row's creation, and leaves an unread one unavailable", async () => {
    expect(await classify("added", { deployed: false })).toBe("inactive")
    // The fixture's account isn't the one its creation derives.
    expect(await classify("initial", { deployed: false })).toBe("inactive")
    expect(await classify("initial", null)).toBe("unavailable")
  })
})
