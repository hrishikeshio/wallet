import { describe, expect, it } from "bun:test"
import { type Hex, recoverMessageAddress } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "../protocol/accountPrediction"
import { sliceWalletKernelV4Ep09R1DeploymentProfileId } from "../protocol/kernel"
import { buildRecoveryPermissionInitConfig } from "../protocol/recovery"
import {
  formatSliceWalletRecoveryWalletLookup,
  lookupSliceWalletRecoveryWalletAccounts
} from "./walletLookup"

const wallet = privateKeyToAccount(`0x${"77".repeat(32)}`)
const credential = {
  credentialIdHash: `0x${"44".repeat(32)}` as const,
  publicKey: `0x04${"55".repeat(64)}` as const
}

describe("recovery wallet registry lookup", () => {
  it("signs a fresh challenge and keeps only accounts its recovery derives", async () => {
    const { initConfig } = await buildRecoveryPermissionInitConfig({
      chainId: base.id,
      recoverySignerAddress: wallet.address
    })
    // Never deployed: only its creation gives its address.
    const account = predictSliceWalletKernelAccountAddressFromInitConfig({
      chainId: base.id,
      credential,
      index: 1n,
      initConfig
    })
    const challenge = `0x${"0c".repeat(32)}` as const
    const requests: { body: Record<string, unknown>; path: string }[] = []
    const fetchImpl = (async (input: URL | RequestInfo, init?: RequestInit) => {
      const url = new URL(String(input))
      expect(url.origin).toBe("https://id.slice.so")
      const path = url.pathname
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>
      requests.push({ body, path })
      if (path.endsWith("/challenges")) return Response.json({ challenge })
      return Response.json({
        accounts: [
          {
            accountAddress: account,
            accountIndex: 1,
            credentialIdHash: credential.credentialIdHash,
            factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
            publicKey: credential.publicKey
          },
          // Not derived from this wallet's recovery: dropped.
          {
            accountAddress: "0x00000000000000000000000000000000000000aa",
            accountIndex: 0,
            credentialIdHash: credential.credentialIdHash,
            factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
            publicKey: credential.publicKey
          },
          { accountAddress: "malformed" }
        ]
      })
    }) as typeof fetch
    const accounts = await lookupSliceWalletRecoveryWalletAccounts({
      chainId: base.id,
      fetch: fetchImpl,
      signMessage: (message) => wallet.signMessage({ message }),
      signerAddress: wallet.address
    })
    expect(accounts).toEqual([
      {
        account,
        accountIndex: 1,
        chainId: base.id,
        credentialIdHash: credential.credentialIdHash,
        credentialPublicKey: credential.publicKey,
        factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
        initConfig
      }
    ])
    expect(requests.map(({ path }) => path)).toEqual([
      "/v1/registry/recovery-accounts/challenges",
      "/v1/registry/recovery-accounts"
    ])
    const lookup = requests[1]?.body
    expect(lookup?.challenge).toBe(challenge)
    expect(
      await recoverMessageAddress({
        message: formatSliceWalletRecoveryWalletLookup({
          chainId: base.id,
          challenge,
          recoverySignerAddress: wallet.address
        }),
        signature: lookup?.signature as Hex
      })
    ).toBe(wallet.address)
  })
})
