import { describe, expect, test } from "bun:test"
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  defineChain,
  hexToBytes,
  parseErc6492Signature,
  serializeErc6492Signature
} from "viem"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians,
  getSliceWalletChainPolicy,
  predictSliceWalletKernelAccountAddress,
  resolveSliceWalletRecoveryAccount,
  sliceWalletKernelAddresses,
  sliceWalletKernelProxyInitCodeHash
} from "./protocol/index"
import { kernelFactoryAbi, kernelStakerAbi } from "./protocol/kernel"
import { createSliceWalletRegisteredKernelAccount } from "./rootValidator"

const parameters = {
  chainId: 8453,
  credential: {
    credentialIdHash:
      "0x0102030400000000000000000000000000000000000000000000000000000000",
    publicKey:
      "0x04000000000000000000000000000000000000000000000000000000000000007b00000000000000000000000000000000000000000000000000000000000001c8"
  } as const,
  recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
    "0x0000000000000000000000000000000000000001"
  )
}

const vectors = [
  [0n, "0x990DcF87C4Fe44e2A6d9EDF9561EFC46c177d206"],
  [1n, "0xBF479A52058bdC527FC054567Eb63927bF8336d5"],
  [7n, "0x7064EeA29eace806dF6DeC21099f9Dc5E5928Fc3"],
  [31n, "0x73e03E2Fb6647C170231Ec360Eb728E29850576F"]
] as const

const client = createPublicClient({
  chain: defineChain({
    id: parameters.chainId,
    name: "Offline Base",
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: ["http://127.0.0.1"] } }
  }),
  transport: custom({
    async request({ method }) {
      if (method === "eth_getCode") return "0x"
      throw new Error(`Unexpected RPC request: ${method}`)
    }
  })
})

const developmentClient = createPublicClient({
  chain: defineChain({
    id: 31337,
    name: "Offline Anvil",
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: ["http://127.0.0.1"] } }
  }),
  transport: custom({
    async request({ method }) {
      if (method === "eth_getCode") return "0x"
      throw new Error(`Unexpected RPC request: ${method}`)
    }
  })
})

describe("KernelUUPS v4 account prediction", () => {
  test("preserves passkey-only factory data when recovery is installed later", async () => {
    const account = await createSliceWalletRegisteredKernelAccount({
      chainId: parameters.chainId,
      client,
      credential: parameters.credential
    })
    const predicted = await predictSliceWalletKernelAccountAddress({
      chainId: parameters.chainId,
      credential: parameters.credential,
      recoveryGuardians: null
    })
    expect(predicted).toBe(account.address)
    expect(predicted).not.toBe(vectors[0][1])
    const resolved = await resolveSliceWalletRecoveryAccount({
      ...parameters,
      account: predicted,
      accountIndex: 0
    })
    expect(resolved).toEqual({ account: predicted, initConfig: [] })
    const sibling = await resolveSliceWalletRecoveryAccount({
      ...parameters,
      account: predicted,
      accountIndex: 0,
      index: 7n
    })
    const expectedSibling = await createSliceWalletRegisteredKernelAccount({
      chainId: parameters.chainId,
      client,
      credential: parameters.credential,
      index: 7n
    })
    expect(sibling.account).toBe(expectedSibling.address)
    const args = await account.getCounterfactualFactoryArgs()
    const decoded = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: args.factoryData ?? "0x"
    })
    expect(decoded.args[0]).toHaveLength(1)
    await expect(
      resolveSliceWalletRecoveryAccount({
        ...parameters,
        account: "0x0000000000000000000000000000000000000002",
        accountIndex: 0
      })
    ).rejects.toThrow("does not match")
  })
  test("retains recovery-at-creation lineage and permission installs", async () => {
    const resolved = await resolveSliceWalletRecoveryAccount({
      ...parameters,
      account: vectors[0][1],
      accountIndex: 0,
      index: 7n
    })
    expect(resolved.account).toBe(vectors[2][1])
    expect(resolved.initConfig).toHaveLength(3)
  })
  test("uses explicit genesis installs when the current recovery key changed", async () => {
    const original = await buildRecoveryPermissionInitConfig(parameters)
    const replacement = {
      ...parameters,
      account: vectors[0][1],
      accountIndex: 0,
      index: 7n,
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
        "0x0000000000000000000000000000000000000002"
      )
    }
    await expect(
      resolveSliceWalletRecoveryAccount(replacement)
    ).rejects.toThrow("does not match")
    const resolved = await resolveSliceWalletRecoveryAccount({
      ...replacement,
      initConfig: original.initConfig
    })
    expect(resolved.account).toBe(vectors[2][1])
    expect(resolved.initConfig).toEqual(original.initConfig)
    await expect(
      resolveSliceWalletRecoveryAccount({ ...replacement, initConfig: [] })
    ).rejects.toThrow("does not match")
  })
  test("matches pinned release factory vectors", async () => {
    expect(sliceWalletKernelProxyInitCodeHash).toBe(
      "0x167e60dd0cd6ae8988480f17105fd43b3d007f2867f5d901586b77a4bda87b8f"
    )
    for (const [index, address] of vectors) {
      expect(
        await predictSliceWalletKernelAccountAddress({ ...parameters, index })
      ).toBe(address)
    }
  })

  test("returns official KernelFactory deploy calldata", async () => {
    const recovery = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: parameters.recoveryGuardians
    })
    const account = await createSliceWalletRegisteredKernelAccount({
      chainId: parameters.chainId,
      client,
      credential: parameters.credential,
      index: 7n,
      initConfig: recovery.initConfig
    })
    const factoryArgs = await account.getCounterfactualFactoryArgs()
    expect(factoryArgs.factory).toBe(sliceWalletKernelAddresses.factory)
    const decoded = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: factoryArgs.factoryData ?? "0x"
    })
    expect(decoded.functionName).toBe("deploy")
    expect(decoded.args[1]).toBe(7n)
    expect(decoded.args[0]).toHaveLength(4)
    expect(account.address).toBe(vectors[2][1])
  })

  test("deploys through the chain's Slice Staker in UserOperations", async () => {
    const account = await createSliceWalletRegisteredKernelAccount({
      chainId: 31337,
      client: developmentClient,
      credential: parameters.credential,
      index: 7n
    })
    const deployment = await account.getCounterfactualFactoryArgs()
    const factoryArgs = await account.getFactoryArgs()
    const staker = getSliceWalletChainPolicy(31337).contracts.sliceStaker
    if (
      deployment.factory === undefined ||
      deployment.factoryData === undefined ||
      factoryArgs.factory === undefined ||
      factoryArgs.factoryData === undefined ||
      staker.address === null
    ) {
      throw new Error("Expected both deployments.")
    }

    expect(factoryArgs.factory).toBe(staker.address)
    expect(
      decodeFunctionData({
        abi: kernelStakerAbi,
        data: factoryArgs.factoryData
      })
    ).toEqual({
      args: [deployment.factory, deployment.factoryData],
      functionName: "deployWithFactory"
    })
    // Same account on Base, which has no Slice Staker yet: it can sign, but
    // no UserOperation can deploy it.
    const baseAccount = await createSliceWalletRegisteredKernelAccount({
      chainId: parameters.chainId,
      client,
      credential: parameters.credential,
      index: 7n
    })
    expect(baseAccount.address).toBe(account.address)
    await expect(baseAccount.getFactoryArgs()).rejects.toThrow(
      "No Slice Staker is provisioned on chain 8453"
    )
  })

  test("derives identical identity and factory calldata for the default and exact r1 selector", async () => {
    const results = await Promise.all(
      [undefined, "slice-kernel-v4-ep09-r1"].map(async (factoryVersion) => {
        const recovery = await buildRecoveryPermissionInitConfig({
          chainId: parameters.chainId,
          ...(factoryVersion === undefined ? {} : { factoryVersion }),
          recoveryGuardians: parameters.recoveryGuardians
        })
        const account = await createSliceWalletRegisteredKernelAccount({
          chainId: parameters.chainId,
          client,
          credential: parameters.credential,
          ...(factoryVersion === undefined ? {} : { factoryVersion }),
          index: 7n,
          initConfig: recovery.initConfig
        })
        return {
          address: account.address,
          factoryArgs: await account.getCounterfactualFactoryArgs()
        }
      })
    )
    expect(results).toEqual(results.map(() => results[0]))
  })

  test("rejects an unknown persisted selector before account construction", async () => {
    await expect(
      createSliceWalletRegisteredKernelAccount({
        chainId: parameters.chainId,
        client,
        credential: parameters.credential,
        factoryVersion: "4.0"
      })
    ).rejects.toThrow("Unknown Slice Wallet deployment profile")
  })

  test("wraps an undeployed account's signatures in the KernelFactory call", async () => {
    const recovery = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: parameters.recoveryGuardians
    })
    const account = await createSliceWalletRegisteredKernelAccount({
      chainId: parameters.chainId,
      client,
      credential: parameters.credential,
      initConfig: recovery.initConfig,
      rootSigner: async () => `0x${"22".repeat(64)}`
    })
    const parsed = parseErc6492Signature(
      await account.signMessage({ message: "Kernel v4" })
    )
    expect(parsed.address?.toLowerCase()).toBe(
      sliceWalletKernelAddresses.factory.toLowerCase()
    )
    if (parsed.data === undefined) {
      throw new Error("Expected an ERC-6492 deployment payload.")
    }
    expect(
      decodeFunctionData({ abi: kernelFactoryAbi, data: parsed.data })
        .functionName
    ).toBe("deploy")
  })

  test("reduces a real Kernel v4 counterfactual signature on development chains", async () => {
    const recovery = await buildRecoveryPermissionInitConfig({
      chainId: 31337,
      recoveryGuardians: parameters.recoveryGuardians
    })
    const account = await createSliceWalletRegisteredKernelAccount({
      chainId: 31337,
      client: developmentClient,
      credential: parameters.credential,
      initConfig: recovery.initConfig,
      rootSigner: async () => `0x${"22".repeat(64)}`
    })
    const compactSignature = await account.signMessage({
      message: "Kernel v4 compact ERC-6492"
    })
    const factoryArgs = await account.getCounterfactualFactoryArgs()
    const compactProof = parseErc6492Signature(compactSignature)
    if (compactProof.address === undefined || compactProof.data === undefined) {
      throw new Error("Expected a compact ERC-6492 deployment payload.")
    }
    if (
      factoryArgs.factory === undefined ||
      factoryArgs.factoryData === undefined
    ) {
      throw new Error("Expected Kernel v4 factory arguments.")
    }
    const standardSignature = serializeErc6492Signature({
      address: factoryArgs.factory,
      data: factoryArgs.factoryData,
      signature: compactProof.signature
    })

    expect(compactProof.address).toBe(
      sliceWalletKernelAddresses.erc6492BootstrapFactory
    )
    expect(factoryArgs.factory).toBe(sliceWalletKernelAddresses.factory)
    expect(hexToBytes(standardSignature).length).toBe(2_656)
    expect(hexToBytes(compactSignature).length).toBe(640)
  })
})
