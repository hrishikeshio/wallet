import { describe, expect, it } from "bun:test"
import { createPublicClient, custom, hashTypedData, keccak256 } from "viem"
import { base } from "viem/chains"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "./accountPrediction"
import { encodeKernelInstall } from "./kernel/factory"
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
      "0xf8f99afde920328fcf01077380227feb07a25c6d8d72f11ff397fe79fd94d52a",
      "0xcd6e4188c5ec35569f943924cadf7a2745388f2395213d8071e6162bcb309bcc",
      "0x77b0a59c1db5b3e51309552817380414cc56c0a7c6c54e56d64545104a55a690",
      "0xce425c85b016e8d23b3abafe3b9be56f27f9e97bb04d5af954b296746b709bed"
    ],
    typedDataHash:
      "0xfa50590955c95680a323eeb46de10be2bdcc58ebd594ed451d0d3095e2c48129"
  },
  generic: {
    permissionId: "0xc10a5a5d",
    installHashes: [
      "0x0b76ada7cc5a327467940d4d9dd89903d1649b6386f6e29e94a8ac267c966c67",
      "0x51f40a1a78854770130d1dc6b29c507a492977659c169cfd8b8b027c6b3f53be",
      "0xc5eb4713cdc0b1864ed77bfff3db02202457b6bad389b6b983da3ff2a6d2ef0f",
      "0xf1cdc664bc685b8e79a050c0322839385864a07c87f31b59f1f2f24a8bf2f87c",
      "0x272df41318da369c2e7669c921f4cbced0783833e31b3ac23ffa2752fb9800e9"
    ],
    typedDataHash:
      "0x097ed93fa933b7d33b17788f989c5a123bd5354dfb38eb45965e16ec167b6300"
  },
  management: {
    permissionId: "0x42979a97",
    installHashes: [
      "0xd79e5c18cb3159d56f6076dfab14dad6d8cf3078a62638f9f9e7c98e24fd2797",
      "0xed574e323532a1fd3575b8eb7ced781a0346bdb3bbba84c1bd2ddae75e51c62d",
      "0x9281e5701224cf497a36cab49c967c40fb2cf542ef3dd7ba8041f3a7d455a390",
      "0x6115366d7102858c9979619c82f35e30109d96292051bea090a45f65cd7efe7e",
      "0xa2cb81d084eede3a1b1b11f0570192fd07f50a23bf04a96742cadb8aec401f8e"
    ],
    typedDataHash:
      "0xe33f863993553df962dee4701bf2b7f7943bcb4ddce6ceabeb66a6f6986d05fe"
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
      ? {
          checkout: {
            allowanceUsdMicros: "25000000",
            coSignerAddress: recoverySigner
          }
        }
      : {}),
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
    expect(recovery.permissionId).toBe("0x3aab70f9")
    expect(hashInstalls(recovery.initConfig)).toEqual([
      "0x509d0a4a2ce1b71710e8a5e5560c2c27e7d8f31b9c171606d4a97d6f1161d9e5",
      "0xdcb9aa08ed2220d8e2c7e31a9eb52e1278ccbac4ac2d9c44311ce1c4e8b64680",
      "0x65c52b268a2b992d5e6dbefccf45e3e2b185089fc77ec256f7f1629a6c5adc6b"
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
    ).toBe("0x687C6800299483881d636c75B460B9F8c0e4908e")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n
      })
    ).toBe("0xE2E0E8EBB71Be5FD2C8aC0d896bA0B03C91Ea833")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        initConfig: recovery.initConfig
      })
    ).toBe("0x2E1b15f42DA174d19E949BF6cfEBC2e9902686A0")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n,
        initConfig: recovery.initConfig
      })
    ).toBe("0x491a76b7498F54081B334cA49c445C8CACB13961")
  })
})
