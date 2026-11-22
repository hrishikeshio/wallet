import { describe, expect, it } from "bun:test"
import { createPublicClient, custom, hashTypedData, keccak256 } from "viem"
import { base } from "viem/chains"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "./accountPrediction"
import { encodeKernelInstall } from "./kernel/factory"
import { parseSliceWalletUncompressedPublicKey } from "./p256Server"
import { buildSliceWalletPermissionEnableTypedData } from "./permission"
import { createNativeTransferCallRule, getWalletPermissionId } from "./policy"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians
} from "./recovery"
import type {
  SliceKernelInstall,
  SliceWalletFrameSession,
  SliceWalletRegisteredRootCredential,
  WalletGrantKind,
  WalletPolicyDescriptor
} from "./types"

const account = "0x2222222222222222222222222222222222222222"
const recipient = "0x1111111111111111111111111111111111111111"
const signerId = "0x4444444444444444444444444444444444444444"
const recoverySigner = "0x7777777777777777777777777777777777777777"
const sessionPublicKey = `0x04${"33".repeat(64)}` as const
const grantKinds = ["generic", "management", "checkout"] as const

// Kernel v4 install packages are pinned through the digest of each encoded
// install tuple so the fixture stays readable while still covering the full
// policy/signer byte layout.
// These include the source-derived policy/signer CREATE2 deployments.
// Digests and account salts were cross-checked with Kernel's pinned type hashes
// and factory formula, independently of the SDK encoders.
const expectedPermissionVectors = {
  checkout: {
    permissionId: "0xacf0ba22",
    installHashes: [
      "0x805c27a938c265d35fcc13095a3160bdd4ffb06bbd8c2a9ded5764c185cbd745",
      "0xcd6e4188c5ec35569f943924cadf7a2745388f2395213d8071e6162bcb309bcc",
      "0x77b0a59c1db5b3e51309552817380414cc56c0a7c6c54e56d64545104a55a690",
      // CosignedSessionSigner at 0x34549A…aEAFF4, with the key and co-signer.
      "0x78f4a85e274f3143d477b26dd4ce749bc5a70e95e00016cabaaa0a2b4192eee9"
    ],
    typedDataHash:
      "0xb1bf166d4ace685072d846550ddd30e50133063f130977c68601d45711725b18"
  },
  generic: {
    permissionId: "0xc10a5a5d",
    installHashes: [
      "0x84875dccd729f6bf3588e0dce6e17b1233531c074da83b3b73bcdbcd8a04fdc6",
      "0x51f40a1a78854770130d1dc6b29c507a492977659c169cfd8b8b027c6b3f53be",
      "0xc5eb4713cdc0b1864ed77bfff3db02202457b6bad389b6b983da3ff2a6d2ef0f",
      "0xf1cdc664bc685b8e79a050c0322839385864a07c87f31b59f1f2f24a8bf2f87c",
      "0x272df41318da369c2e7669c921f4cbced0783833e31b3ac23ffa2752fb9800e9"
    ],
    typedDataHash:
      "0x65b1864079960d57baff59a8518dcf2419fe05ab5d63b918417de975432089f3"
  },
  management: {
    permissionId: "0x42979a97",
    installHashes: [
      "0x4e289f082223d760be2c18f8f6f3ace898a70b62583871a67aef2771578a06de",
      "0x9281e5701224cf497a36cab49c967c40fb2cf542ef3dd7ba8041f3a7d455a390",
      "0x6115366d7102858c9979619c82f35e30109d96292051bea090a45f65cd7efe7e",
      // CosignedSessionSigner with the key and its co-signer, then
      // SlicerRegistryHook: no DenySignaturePolicy, as the signer refuses
      // account messages itself.
      "0x75c4170a5d168e5becd7b5a6dc174688123e7688ec797b4ca0b971273dcd9603",
      "0x5c9448438bee374ade83818fbe3670a2a8db0072d58d966133036aca15c67c55"
    ],
    typedDataHash:
      "0x19cec8b8f6b803df14c0981672df773ddfea7deac105974df205fb2228d9a202"
  }
} as const satisfies Record<
  WalletGrantKind,
  {
    installHashes: readonly `0x${string}`[]
    permissionId: `0x${string}`
    typedDataHash: `0x${string}`
  }
>

const hashInstalls = (installs: readonly SliceKernelInstall[]) =>
  installs.map((install) => keccak256(encodeKernelInstall(install)))

const createSession = (grantKind: WalletGrantKind) => {
  const policy = {
    account,
    calls: [createNativeTransferCallRule({ maximumValue: 1n, recipient })],
    chainId: base.id,
    grantKind,
    rateLimit: { count: 1, intervalSec: 60 },
    validAfter: 1_999_996_400,
    validUntil: 2_000_000_000,
    version: 1
  } satisfies WalletPolicyDescriptor
  return {
    account,
    chainId: base.id,
    ...(grantKind === "checkout"
      ? { checkout: { allowanceUsdMicros: "25000000" } }
      : {}),
    // Slice co-signs a checkout or store-management key's operations.
    ...(grantKind === "generic" ? {} : { coSignerAddress: recoverySigner }),
    expiresAt: 2_000_000_000,
    grantKind,
    permissionId: "0x00000000",
    policy,
    publicKey: sessionPublicKey,
    signerId
  } satisfies SliceWalletFrameSession
}

const offlineClient = createPublicClient({
  chain: base,
  transport: custom({
    request: async () => {
      throw new Error("Golden vectors must not use RPC.")
    }
  })
})

describe("Kernel v4 protocol primitive vectors", () => {
  it("pins permission ids, install packages, and enable typed-data hashes", async () => {
    for (const grantKind of grantKinds) {
      const session = createSession(grantKind)
      const expected = expectedPermissionVectors[grantKind]
      expect(getWalletPermissionId(session.policy, session.signerId)).toBe(
        expected.permissionId
      )
      // enableNonce pins the install nonce offline instead of reading it from
      // the account, so the vector never touches RPC.
      const typedData = await buildSliceWalletPermissionEnableTypedData({
        address: account,
        client: offlineClient,
        enableNonce: 0n,
        session
      })
      expect(typedData.message.nonce).toBe(0n)
      expect(hashInstalls(typedData.message.packages)).toEqual([
        ...expected.installHashes
      ])
      expect(hashTypedData(typedData)).toBe(expected.typedDataHash)
    }
  })

  it("pins recovery initialization packages and permission id", async () => {
    const recovery = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(recoverySigner)
    })
    expect(recovery.permissionId).toBe("0xb5666adb")
    expect(hashInstalls(recovery.initConfig)).toEqual([
      "0x8f6963696f87ec9bdd3b085ae841d93b7d75300abde61ef3c6ddab1a4da66087",
      "0x5bb26b06449b74cd9a9246b7e2b291dcbd055d1b1e3fe060aacd75cf1d1044e8",
      "0x7b9e8f8e68ad7a0a54ba7ded28dba3f4d726710bcf7456ac5599da05c4c1cc2d"
    ])
  })

  it("pins counterfactual addresses across indexes and init configs", async () => {
    const credential = {
      credentialIdHash: `0x${"66".repeat(32)}`,
      publicKey: `0x04${"55".repeat(64)}`
    } satisfies SliceWalletRegisteredRootCredential
    const recovery = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(recoverySigner)
    })

    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential
      })
    ).toBe("0xbbee6313404B2b7f9A9B5aF76835a91Dd29df23E")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n
      })
    ).toBe("0xbe0E103c0f518573a97eE1973efcF6C134191019")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        initConfig: recovery.initConfig
      })
    ).toBe("0x09B3B6C1CC595bC7B0E498C3e33c359bF883aE0b")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n,
        initConfig: recovery.initConfig
      })
    ).toBe("0x7E95270EdF73CdcC1b08D97DeA22F82A132F8289")
  })
})

describe("P-256 public keys", () => {
  it("parses an uncompressed key's coordinates, and nothing else", () => {
    expect(
      parseSliceWalletUncompressedPublicKey(
        `0x04${123n.toString(16).padStart(64, "0")}${456n
          .toString(16)
          .padStart(64, "0")}`
      )
    ).toEqual({ x: 123n, y: 456n })
    for (const publicKey of ["0x04", `0x02${"11".repeat(32)}`] as const)
      expect(() => parseSliceWalletUncompressedPublicKey(publicKey)).toThrow(
        "Expected an uncompressed P-256 public key."
      )
  })
})
