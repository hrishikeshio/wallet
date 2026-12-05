import { describe, expect, it } from "bun:test"
import {
  createPublicClient,
  custom,
  hashTypedData,
  keccak256,
  zeroAddress
} from "viem"
import { base } from "viem/chains"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "./accountPrediction"
import { encodeKernelInstall } from "./kernel/factory"
import { parseSliceWalletUncompressedPublicKey } from "./p256Server"
import { buildSliceWalletPermissionEnableTypedData } from "./permission"
import { createNativeTransferCallRule, getWalletPermissionId } from "./policy"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians
} from "./recovery"
import { deriveTestAccountAddress } from "./test/kernelAddress"
import { testOwnerKey } from "./test/testOwnerKey"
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
      // CosignedSessionSigner at 0xc1b090…496bA1, with the key and co-signer.
      "0xe7069d1c681fb4e931c25e99c08f3f10932ca7c9d6bc06dd89d3b1f9f17a122e"
    ],
    typedDataHash:
      "0x0db995b819c86725590e3e5c7cfde61dd17f3aa1650447384d5d22edcc939e97"
  },
  generic: {
    permissionId: "0x8ab806e2",
    // ScopedCallPolicy, TimestampPolicy, RateLimitPolicy, GasPolicy with the
    // account's weekly fee allowance, DenySignaturePolicy, the WebAuthn
    // signer, then SpendingLimitHook with the ETH limit.
    installHashes: [
      "0x5afa55c7b976c5030c78731507f0c1f7904634556f7cf31581cb004c907358b4",
      "0xe7ac8de0a55d1ea01dcad41078fb89f23bf9c514017dedfc5e9d334a688e3a87",
      "0xfed86e3dd4ffa57655f69dbf0b3d1fe753283112603e808cf8109d9d2931c7ec",
      "0xd7a7343d7ee4c49d7b163540777cb5553b872e30b883034c2e241086163741a1",
      "0x1e59a83cf9a2eb572c8a36d8e628a4068db4065c46a7f66b16ca22a8a0d583e4",
      "0x00f0270d4702300e3f4c3267ac23a107d3119e740307468595fa6f4faca692c7",
      "0xd6bca3a3ee1eea1e5c1a102438674a616d37a24cad558f4c978ae111b8c11afb"
    ],
    typedDataHash:
      "0x93d56a2deeeda9800b70b94a44ad2770f4372e781b6eb45afabf1eb5207def10"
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
      "0x4c37ea24a180a0344e1406f9bc4230aa38ddc3b980251500cd9b009630f68653",
      "0x5c9448438bee374ade83818fbe3670a2a8db0072d58d966133036aca15c67c55"
    ],
    typedDataHash:
      "0x7a3a23a9f41b8ad11e86588ce1e40c801547adeaf32659752078b36b6aa3eda2"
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
    // A co-signed key's vectors keep the rule and encoding they were pinned
    // with; an app's grant names its recipient, with its limits beside.
    calls:
      grantKind === "generic"
        ? [createNativeTransferCallRule({ recipient })]
        : [
            {
              parameterRules: [],
              selector: "0x00000000",
              target: recipient,
              valueLimit: 1n
            }
          ],
    chainId: base.id,
    grantKind,
    rateLimit: { count: 1, intervalSec: 60 },
    validAfter: 1_999_996_400,
    validUntil: 2_000_000_000,
    version: 1,
    ...(grantKind === "generic"
      ? {
          feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
          spendingLimits: [
            { allowance: 10n ** 16n, periodSec: 86_400, token: zeroAddress }
          ]
        }
      : {})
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
      recoveryGuardians: createSliceWalletRecoveryGuardians({
        keys: [{ address: recoverySigner, kind: "wallet" }],
        threshold: 1
      })
    })
    expect(recovery.permissionId).toBe("0xb38289cf")
    expect(hashInstalls(recovery.initConfig)).toEqual([
      "0x6d0dec5defda4e76b86f43d5c66af395d844020eb47600c58a7da59af10361be",
      "0xafa08166b7da902c600f37d03200437acb7960cbcbee1d393170f00ad96fc396",
      "0x3dc8a17540071ef733830bf206c85c10570618d6649e96015a838b314d60ed82"
    ])
  })

  it("pins counterfactual addresses across indexes and init configs", async () => {
    const credential = {
      credentialIdHash: `0x${"66".repeat(32)}`,
      // The owner's key: its passkey's, then its leanSPHINCS key.
      publicKey: testOwnerKey(`0x04${"55".repeat(64)}`)
    } satisfies SliceWalletRegisteredRootCredential
    const recovery = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: createSliceWalletRecoveryGuardians({
        keys: [{ address: recoverySigner, kind: "wallet" }],
        threshold: 1
      })
    })

    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential
      })
    ).toBe("0xCF95aBFf655799871A5292ef02d6e1aeEab2A8C2")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n
      })
    ).toBe("0x0f9f0f0343A0DBb5a4937C5AdCF254179c5E14C7")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        initConfig: recovery.initConfig
      })
    ).toBe("0x77bECDfE93B6f01fc4Ac28b5b7542c378816A8c9")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n,
        initConfig: recovery.initConfig
      })
    ).toBe("0x4f7D0c359eb609671bdC748d7D94D178b556b411")
    // Each one worked out from the contracts' rules too.
    for (const [index, packages, address] of [
      [0n, [], "0xCF95aBFf655799871A5292ef02d6e1aeEab2A8C2"],
      [3n, [], "0x0f9f0f0343A0DBb5a4937C5AdCF254179c5E14C7"],
      [0n, recovery.initConfig, "0x77bECDfE93B6f01fc4Ac28b5b7542c378816A8c9"],
      [3n, recovery.initConfig, "0x4f7D0c359eb609671bdC748d7D94D178b556b411"]
    ] as const)
      expect(
        deriveTestAccountAddress({
          index,
          packages,
          publicKey: credential.publicKey
        })
      ).toBe(address)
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
