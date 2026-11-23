import { describe, expect, test } from "bun:test"
import { custom } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { sliceWalletCurrentDeploymentProfileId } from "../protocol/kernel/deploymentProfiles"
import { getSliceWalletP256SignerId } from "../protocol/p256Server"
import { createRootChain } from "../test/rootChain"
import { connectSliceWalletRecoveryChain } from "./chain"

const account = "0x1000000000000000000000000000000000000001" as const
const publicKey = `0x04${"00".repeat(31)}03${"00".repeat(31)}04` as const
const payer = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)

/** A recovery's chain over `createRootChain`'s answers, recording each request. */
const chainOf = (deployed: boolean) => {
  const held = createRootChain({
    account,
    state: { deployed, owners: [publicKey] }
  })
  const chain = connectSliceWalletRecoveryChain({
    account,
    chainId: base.id,
    connect: () => ({
      batchFetch: async () => [],
      chain: base,
      transport: custom(held.client)
    }),
    factoryVersion: sliceWalletCurrentDeploymentProfileId,
    payer
  })
  return { chain, held }
}

describe("a recovery's read of a chain's root", () => {
  test("is one request, deployed or not", async () => {
    const owner = getSliceWalletP256SignerId(publicKey)
    const deployed = chainOf(true)
    expect(await deployed.chain.readRoot([owner])).toMatchObject({
      owners: [owner]
    })
    expect(deployed.held.requests).toEqual(["eth_call"])
    const fresh = chainOf(false)
    expect(await fresh.chain.readRoot([owner])).toBeNull()
    expect(fresh.held.requests).toEqual(["eth_call"])
  })
})
