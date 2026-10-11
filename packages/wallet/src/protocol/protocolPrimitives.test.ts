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
// These include the source-derived Slice policy/signer CREATE2 deployments.
// Digests and account salts were cross-checked with Kernel's pinned type hashes
// and factory formula, independently of the SDK encoders.
const expectedPermissionVectors = {
  checkout: {
    permissionId: "0xacf0ba22",
    installHashes: [
      "0x0a293934d3a0e9a70471d9c2f3b9b8c74a145579b03576b572a483f9bf6c852f",
      "0x37dcd18298214e801e2011d6b2ea85ccf51963e8bb8abd4bf98b78ba3d941e93",
      "0x3f7fc684e4e6911236b539353523f5dcc341aa0fcc245ae2e7a358fd3ba1dba6",
      "0xe9f4d805de9576194db692858039e7475637c1b344f7496fda4695396db3e741"
    ],
    typedDataHash:
      "0xd8d25e40a9fe205ae69718a8255a791f508c07093c65af83c3f6a235900e32bd"
  },
  generic: {
    permissionId: "0xc10a5a5d",
    installHashes: [
      "0x9050ad1ab1224aa9e5de89c7fb008ef32988d764e0cf9a576c116e071127bf17",
      "0xe612802801063bbfce4d17dd9f4e7f689c65be7455e3aac7e2fc443787a2f50e",
      "0x9c2fa2dcc67ecc5f82bbc7970bf456bbbaea7603c2a7cf7f8e13d2ab56640492",
      "0x13060c34ad0630365b3110ffc462d9d73b23ce5e0a757504dead09b9ec60c685",
      "0xe4f36a967c783be192550fe572ae73ba8fc11eed41de1b6cd4622845ddfa6ae0"
    ],
    typedDataHash:
      "0xfb9ca133d102a64cbbdbc2f5e53391d4b285916dd35b923f3fc5755fb98c0261"
  },
  management: {
    permissionId: "0x42979a97",
    installHashes: [
      "0x606576113d22d5d7786437e5ae594cc59124181d2d1eb5b9f4f82a36d78a31e1",
      "0x6447800675caa553331ffaec49208760e5637037342cf63d26cf5b0b87561d9e",
      "0xee7455a9fa4f4285517f00a6584624a8b23607171a42b23aa06ba56aa0953522",
      "0xd3e754e295ab0dd26f113082dc76d66e1ff3051b29889f3e292b89a3b3dd3184",
      "0xb7f9b62b3849edd2a3426b83591b7b984b8dfaffed083dccd407faf1761880ff"
    ],
    typedDataHash:
      "0xa83217083557f7023ce1b98ba7e8a99d30cd9db699c76a394e6c7ffc9b516539"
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
    expect(recovery.permissionId).toBe("0xf99f94d9")
    expect(hashInstalls(recovery.initConfig)).toEqual([
      "0xe1ec94f1ad30605d5ae762d3a2122355db241cb6467564b59230975d87a2e5eb",
      "0xfbf58c2375f82dd884a032a588a700c64e0bb5df36d3c375f4f584b0665bbb6b",
      "0x8f4e7a5906182fc18a48fad685495bebc212c79ff6e1c5763a2b3675b50b4bbc"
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
    ).toBe("0xdB0c177A588374b225CA3d4f53871b4d8a49e1B8")
    expect(
      predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId: base.id,
        credential,
        index: 3n,
        initConfig: recovery.initConfig
      })
    ).toBe("0x33F042c9b59073B721c5c9e6E3570B712483E23f")
  })
})
