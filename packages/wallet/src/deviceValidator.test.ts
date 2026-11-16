import { describe, expect, test } from "bun:test"
import { decodeAbiParameters, zeroHash } from "viem"
import { toAccount } from "viem/accounts"
import {
  buildDeviceInstallCalls,
  toSliceWalletDeviceSigner
} from "./deviceValidator"
import { getSliceWalletDevicePermissionId } from "./protocol/devicePermission"
import {
  getSliceWalletDevicePermissionData,
  sliceWalletKernelAddresses
} from "./protocol/index"

const credential = {
  credentialIdHash: `0x${"11".repeat(32)}` as const,
  publicKey: `0x04${"00".repeat(31)}01${"00".repeat(31)}02` as const
}

describe("root-equivalent device validator", () => {
  test("derives the reconstructable v1 permission id", () => {
    expect(getSliceWalletDevicePermissionId(credential.credentialIdHash)).toBe(
      "0xf2fd7058"
    )
    expect(() => getSliceWalletDevicePermissionId("0x1234")).toThrow("32 bytes")
  })

  test("binds WebAuthnSigner data to the credential hash and public key", () => {
    const account = toAccount({
      address: "0x0000000000000000000000000000000000000000",
      signMessage: async () => "0x1234",
      signTransaction: async () => {
        throw new Error("not used")
      },
      signTypedData: async () => "0x1234"
    })
    const signer = toSliceWalletDeviceSigner({ account, credential })
    const [publicKey, authenticatorIdHash] = decodeAbiParameters(
      [
        {
          components: [
            { name: "pubKeyX", type: "uint256" },
            { name: "pubKeyY", type: "uint256" }
          ],
          name: "WebAuthnSignerData",
          type: "tuple"
        },
        { name: "authenticatorIdHash", type: "bytes32" }
      ],
      signer.data
    )

    expect(signer.address).toBe(sliceWalletKernelAddresses.webAuthnSigner)
    expect(publicKey).toEqual({ pubKeyX: 1n, pubKeyY: 2n })
    expect(authenticatorIdHash).toBe(credential.credentialIdHash)
  })
  test("reuses a scoped account state without extra reads and refuses a held key mismatch", async () => {
    const account = toAccount({
      address: "0x0000000000000000000000000000000000000000",
      signMessage: async () => "0x1234",
      signTransaction: async () => {
        throw new Error("unused")
      },
      signTypedData: async () => "0x1234"
    })
    const permission = getSliceWalletDevicePermissionData(credential)
    const signer = toSliceWalletDeviceSigner({ account, credential })
    const state = {
      chainId: 8453,
      deployed: true,
      digest: zeroHash,
      installNonceFloor: 0n,
      installNonces: new Map(),
      nonces: new Map(),
      pendingProposals: [],
      permissions: new Map([
        [
          permission.id.toLowerCase(),
          {
            installed: true,
            publicKey: { x: 1n, y: 2n },
            signer: signer.address,
            policies: permission.policies.map(({ address }) => address)
          }
        ]
      ]),
      root: {
        configuration: zeroHash,
        owner: null,
        validationId: null
      }
    }
    const client = {
      request: async () => {
        throw new Error("No extra read.")
      }
    } as never
    const parameters = {
      account: account.address,
      chainId: 8453,
      client,
      credential,
      signer,
      state
    }
    expect((await buildDeviceInstallCalls(parameters)).calls).toEqual([])
    expect(
      (
        await buildDeviceInstallCalls({
          ...parameters,
          state: { ...state, deployed: false }
        })
      ).calls
    ).toHaveLength(1)
    const held = state.permissions.get(permission.id.toLowerCase())
    if (held === undefined) throw new Error("Missing fixture permission.")
    held.publicKey = { x: 9n, y: 2n }
    await expect(buildDeviceInstallCalls(parameters)).rejects.toThrow(
      "does not match the credential"
    )
    await expect(
      buildDeviceInstallCalls({
        ...parameters,
        state: { ...state, permissions: new Map() }
      })
    ).rejects.toThrow("does not cover")
    await expect(
      buildDeviceInstallCalls({
        ...parameters,
        state: { ...state, chainId: 10 }
      })
    ).rejects.toThrow("does not cover")
  })
})
