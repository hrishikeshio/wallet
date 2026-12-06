import { describe, expect, test } from "bun:test"
import { stakerAbi } from "@slicekit/abi/wallet"
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  defineChain,
  hexToBytes,
  parseErc6492Signature,
  serializeErc6492Signature
} from "viem"
import { createKernelV4Account } from "./kernel/account"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians,
  predictSliceWalletKernelAccountAddress,
  resolveSliceWalletRecoveryAccount,
  sliceWalletKernelAddresses,
  sliceWalletKernelProxyInitCodeHash
} from "./protocol/index"
import {
  kernelFactoryAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { decompressKernelErc6492BootstrapCalldata } from "./protocol/kernel/calldataCompression"
import { deriveTestAccountAddress } from "./protocol/test/kernelAddress"
import { testOwnerKey } from "./protocol/test/testOwnerKey"
import {
  createSliceWalletRegisteredKernelAccount,
  createSliceWalletRootValidator
} from "./rootValidator"

const parameters = {
  chainId: 8453,
  credential: {
    credentialIdHash:
      "0x0102030400000000000000000000000000000000000000000000000000000000",
    // The owner's key: its passkey's, then its leanSPHINCS key.
    publicKey: testOwnerKey(
      "0x04000000000000000000000000000000000000000000000000000000000000007b00000000000000000000000000000000000000000000000000000000000001c8"
    )
  } as const,
  recoveryGuardians: createSliceWalletRecoveryGuardians({
    keys: [
      { address: "0x0000000000000000000000000000000000000001", kind: "wallet" }
    ],
    threshold: 1
  })
}

const vectors = [
  [0n, "0xb232108c3bE6BBEBC6CE89CE92F7a58BCdfa7C91"],
  [1n, "0xE22365423a1922F92983C409Bc6294ba87143823"],
  [7n, "0x59bCE4d9FE23cD4243e1B69Dbd887525e459C556"],
  [31n, "0x0EFA6f678Cc3653266bE6558b12BB879045a506f"]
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
      recoveryGuardians: createSliceWalletRecoveryGuardians({
        keys: [
          {
            address: "0x0000000000000000000000000000000000000002",
            kind: "wallet"
          }
        ],
        threshold: 1
      })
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
      "0x4652b4c4531388100248b62c6e69c85de8ecb61a495191b54344d1fe4117bad0"
    )
    const { initConfig } = await buildRecoveryPermissionInitConfig(parameters)
    for (const [index, address] of vectors) {
      expect(
        await predictSliceWalletKernelAccountAddress({ ...parameters, index })
      ).toBe(address)
      // Worked out from the contracts' rules too.
      expect(
        deriveTestAccountAddress({
          index,
          packages: initConfig,
          publicKey: parameters.credential.publicKey
        })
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
    const addresses = new Set<string>()
    for (const [chainId, chainClient, staker] of [
      [31337, developmentClient, "0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929"],
      // Base's, deployed by Slice on 2026-11-12.
      [parameters.chainId, client, "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff"]
    ] as const) {
      const account = await createSliceWalletRegisteredKernelAccount({
        chainId,
        client: chainClient,
        credential: parameters.credential,
        index: 7n
      })
      addresses.add(account.address)
      const deployment = await account.getCounterfactualFactoryArgs()
      const factoryArgs = await account.getFactoryArgs()
      if (
        deployment.factoryData === undefined ||
        factoryArgs.factoryData === undefined
      ) {
        throw new Error("Expected both deployments.")
      }

      expect(deployment.factory).toBe(sliceWalletKernelAddresses.factory)
      expect(factoryArgs.factory).toBe(staker)
      expect(
        decodeFunctionData({
          abi: stakerAbi,
          data: factoryArgs.factoryData
        })
      ).toEqual({
        args: [sliceWalletKernelAddresses.factory, deployment.factoryData],
        functionName: "deployWithFactory"
      })
    }
    // The same account on both chains.
    expect(addresses.size).toBe(1)
  })

  test("signs but cannot deploy through a UserOperation where the chain has no Slice Staker", async () => {
    const deployment = resolveSliceWalletDeployment({
      chainId: parameters.chainId
    })
    const registered = await createSliceWalletRegisteredKernelAccount({
      chainId: parameters.chainId,
      client,
      credential: parameters.credential,
      index: 7n
    })
    const account = await createKernelV4Account({
      client,
      entryPoint: deployment.entryPoint,
      factory: deployment.factory,
      implementation: deployment.implementation,
      nonce: 7n,
      rootValidator: createSliceWalletRootValidator({
        chainId: parameters.chainId,
        credential: parameters.credential,
        rootSigner: async () => `0x${"22".repeat(64)}`
      }),
      staker: null
    })

    expect(account.address).toBe(registered.address)
    // Its counterfactual deployment, which signatures carry, is unchanged.
    expect(await account.getCounterfactualFactoryArgs()).toEqual(
      await registered.getCounterfactualFactoryArgs()
    )
    expect(
      parseErc6492Signature(await account.signMessage({ message: "Kernel v4" }))
        .address
    ).toBe(sliceWalletKernelAddresses.factory)
    await expect(account.getFactoryArgs()).rejects.toThrow(
      "No Slice Staker is provisioned on chain 8453, so a UserOperation cannot deploy this account."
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

  test("wraps an undeployed account's signatures in its KernelFactory call, through the chain's bootstrap factory", async () => {
    const recovery = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: parameters.recoveryGuardians
    })
    // The local chain counts the contracts its manifest records as deployed:
    // seeding deploys them.
    const account = await createSliceWalletRegisteredKernelAccount({
      chainId: 31337,
      client: developmentClient,
      credential: parameters.credential,
      initConfig: recovery.initConfig,
      rootSigner: async () => `0x${"22".repeat(64)}`
    })
    const parsed = parseErc6492Signature(
      await account.signMessage({ message: "Kernel v4" })
    )
    const { factoryData } = await account.getCounterfactualFactoryArgs()
    if (parsed.data === undefined || factoryData === undefined) {
      throw new Error("Expected an ERC-6492 deployment payload.")
    }
    // The bootstrap factory, at its address on every chain.
    expect(parsed.address).toBe("0x44c4910510C26E84670478d3538eCc1a810C3B7b")
    const deployment = decompressKernelErc6492BootstrapCalldata(parsed.data)
    expect(deployment).toBe(factoryData)
    expect(
      decodeFunctionData({ abi: kernelFactoryAbi, data: deployment })
        .functionName
    ).toBe("deploy")
  })

  test("carries the KernelFactory call itself where the chain has no bootstrap factory", async () => {
    const recovery = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: parameters.recoveryGuardians
    })
    const deployment = resolveSliceWalletDeployment({
      chainId: parameters.chainId
    })
    const account = await createKernelV4Account({
      client,
      entryPoint: deployment.entryPoint,
      factory: deployment.factory,
      implementation: deployment.implementation,
      initialPackages: recovery.initConfig,
      rootValidator: createSliceWalletRootValidator({
        chainId: parameters.chainId,
        credential: parameters.credential,
        rootSigner: async () => `0x${"22".repeat(64)}`
      }),
      staker: deployment.staker
    })
    const parsed = parseErc6492Signature(
      await account.signMessage({ message: "Kernel v4" })
    )
    const { factoryData } = await account.getCounterfactualFactoryArgs()
    if (parsed.data === undefined || factoryData === undefined) {
      throw new Error("Expected an ERC-6492 deployment payload.")
    }
    expect(parsed.address).toBe(sliceWalletKernelAddresses.factory)
    expect(parsed.data).toBe(factoryData)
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
    // The creation's root install names the owner, weight, threshold and
    // salt, and its recovery's the guardians, weights, threshold and the
    // generation's salt.
    expect(hexToBytes(standardSignature).length).toBe(2_848)
    expect(hexToBytes(compactSignature).length).toBe(672)
  })
})
