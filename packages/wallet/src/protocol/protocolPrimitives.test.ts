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
// These include the locally generated SliceCallPolicy deployment. Their EIP-712
// digests were cross-checked against Kernel's pinned install type hashes.
const expectedPermissionVectors = {
  checkout: {
    installHashes: [
      "0xe151a41ab4ee0ae0e75a37554d34256a663a4c8b9f885ba9679faba936c74589",
      "0xc87ed8bde9a5ab3daf241c26a469038d31ce2e776df21dac96f5ed74e0849428",
      "0x68bc3e0b3e309496955fab80fb149a0ba7af01782ec53a521e9da54198bf378b",
      "0x8e8c6aff71e94ffb75253ad4733b72b87beb231e9f11da4043f27f69a7bdafe0"
    ],
    permissionId: "0xacf0ba22",
    typedDataHash:
      "0xd5465f883c1ad662ffbbd503c2c214ef377cc804f09ac3e2f74237dde038899f"
  },
  generic: {
    installHashes: [
      "0x2f684fe41f017a392cde6e3b2b1b95afe0a6f7035da9a9cd09ecb8eec0e8e1e7",
      "0xd112f4a10cdeb8559f0343924f331aab8372ec47807cfdb1f6543da9140c6483",
      "0x0e6df277835b1c4654d4ec62dbf52d4911c3da88a99fd6fa634b60af884df97f",
      "0xe05d22413edc1a765967e51bf25a68f0e333ef99287ca98a9c40f36214df747b",
      "0xe4f36a967c783be192550fe572ae73ba8fc11eed41de1b6cd4622845ddfa6ae0"
    ],
    permissionId: "0xc10a5a5d",
    typedDataHash:
      "0x57851b96d635cd869afc1a6030e9383242ce8dd08d8006943a28c14fa800027e"
  },
  management: {
    installHashes: [
      "0x5d28ae910c177f3d7420c0f44b745df748c7a86c767fb938be512332edf22247",
      "0xed574e323532a1fd3575b8eb7ced781a0346bdb3bbba84c1bd2ddae75e51c62d",
      "0xf38cee9f9f1d688b67b0717b2ee3c2e97ba26ba309a6afb32dad03c0b930a79b",
      "0x783356f2cf9484131c51676e4c6c9fffb431c1e23e6a2b5e405a37d7f581eb54",
      "0xb7f9b62b3849edd2a3426b83591b7b984b8dfaffed083dccd407faf1761880ff"
    ],
    permissionId: "0x42979a97",
    typedDataHash:
      "0xd396cff42c8a2ad5ff377e94a7927e7bfb8bbe0c7063054ab964a783da38b138"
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
    expect(recovery.permissionId).toBe("0x13890425")
    expect(hashInstalls(recovery.initConfig)).toEqual([
      "0x6fc3f29be0f79c14422731efa4e68cb968a21831c4b92932c916fa1929618e1c",
      "0x8194e28f50abf34d9d7346cbbc4bf8386e3c12ca0fccc01f77ac346b7c151a6d",
      "0x1b28a0715e81d412a1df803e5e9a42484db4faa1d523f82ae44130d7a402dab6"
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
    ).toBe("0x7147902599DbF25Ef093AfE78AD500eB1c40e3c7")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n,
        initConfig: recovery.initConfig
      })
    ).toBe("0x8Adb4cD67cbd92699200b8c9FEF6DbB34289Ca79")
  })
})
