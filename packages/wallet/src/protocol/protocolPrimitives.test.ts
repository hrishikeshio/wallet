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
      "0xffdf92c3509ed8df51866f75c012e831d5282d1450a7cc4b44589eef91b02432",
      "0xc87ed8bde9a5ab3daf241c26a469038d31ce2e776df21dac96f5ed74e0849428",
      "0x68bc3e0b3e309496955fab80fb149a0ba7af01782ec53a521e9da54198bf378b",
      "0x8e8c6aff71e94ffb75253ad4733b72b87beb231e9f11da4043f27f69a7bdafe0"
    ],
    typedDataHash:
      "0x2a8039de024c5568e506e5b8c1468ed4fd773fe0a60cca19625d0f9eadcdfd6d"
  },
  generic: {
    permissionId: "0xc10a5a5d",
    installHashes: [
      "0x2b3589048453617ea9834d38f435d94222ff907324d63c998aa74fdd8d85d951",
      "0xd112f4a10cdeb8559f0343924f331aab8372ec47807cfdb1f6543da9140c6483",
      "0x0e6df277835b1c4654d4ec62dbf52d4911c3da88a99fd6fa634b60af884df97f",
      "0xf1cdc664bc685b8e79a050c0322839385864a07c87f31b59f1f2f24a8bf2f87c",
      "0xe4f36a967c783be192550fe572ae73ba8fc11eed41de1b6cd4622845ddfa6ae0"
    ],
    typedDataHash:
      "0x082ce7560555eb195c6d735f1fec9bb91c81226a366387e13ca8149411ee1b25"
  },
  management: {
    permissionId: "0x42979a97",
    installHashes: [
      "0x91458da43ce8e44f8a9d43928d9dfd484a82d30a5f242cfa5df8d798c7239e34",
      "0xed574e323532a1fd3575b8eb7ced781a0346bdb3bbba84c1bd2ddae75e51c62d",
      "0xf38cee9f9f1d688b67b0717b2ee3c2e97ba26ba309a6afb32dad03c0b930a79b",
      "0x783356f2cf9484131c51676e4c6c9fffb431c1e23e6a2b5e405a37d7f581eb54",
      "0xb7f9b62b3849edd2a3426b83591b7b984b8dfaffed083dccd407faf1761880ff"
    ],
    typedDataHash:
      "0xb001f0c918223b9efda55c5bf1a99daf5113111e9fb02df5fd08552094fe1051"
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
    expect(recovery.permissionId).toBe("0xc0031449")
    expect(hashInstalls(recovery.initConfig)).toEqual([
      "0x030310056abe4253cfee13905bf8f6aadb94a1d95cd8eb6e628af48fd7dbc068",
      "0x495e80221e9edc4d0ff15854d334bbce0d739a1a5fa873788116ef5ec56eab18",
      "0x003ad7ad748decbb20d88c552e11a65da2b32fbb1677733e4d5d56c9222dd744"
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
    ).toBe("0x68A3fC402043493c1A3c15B4da4a539Af02BF8B2")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n
      })
    ).toBe("0x86096588E32fB2e325B6A658fb32B649610fA809")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        initConfig: recovery.initConfig
      })
    ).toBe("0x4E1Bdb75aE837f1779032385633Ea15Df429dd9C")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n,
        initConfig: recovery.initConfig
      })
    ).toBe("0x7bdbb483449e8765c9e4b705f8B64ab076495483")
  })
})
