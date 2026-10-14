import { describe, expect, test } from "bun:test"
import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  multicall3Abi,
  parseAbi
} from "viem"
import { anvil } from "viem/chains"
import {
  assertSliceWalletAuthorityDeployment,
  getSliceWalletChainManifest,
  getSliceWalletChainPolicy,
  sliceWalletChainManifests,
  sliceWalletDevelopmentChainIds,
  sliceWalletSupportedChainIds
} from "./chains"
import {
  sliceKernelSlicerRegistryPolicyAddress,
  sliceKernelWeightedP256SignerAddress
} from "./execution/utils/sliceKernelAddresses"

describe("Slice Wallet chain manifest", () => {
  test("default public wallet transports use the production registry origin", () => {
    for (const manifest of Object.values(sliceWalletChainManifests)) {
      if (sliceWalletDevelopmentChainIds.includes(manifest.chain.id)) continue
      for (const url of [
        manifest.defaultTransports.bundlerUrl,
        manifest.defaultTransports.paymasterUrl
      ]) {
        expect(new URL(url).origin).toBe(getSliceServiceOrigin("registry"))
      }
    }
  })

  test("executes batched reads through Multicall3 without Runtime initialization", async () => {
    for (const chainId of [31337, 1, 10, 8453, 42161]) {
      let requests = 0
      const client = createPublicClient({
        chain: getSliceWalletChainPolicy(chainId).chain,
        transport: custom({
          request: async ({ method, params }) => {
            expect(method).toBe("eth_call")
            const [call] = params as [
              { to: `0x${string}`; data: `0x${string}` }
            ]
            expect(call.to.toLowerCase()).toBe(
              "0xca11bde05977b3631167028862be2a173976ca11"
            )
            const decoded = decodeFunctionData({
              abi: multicall3Abi,
              data: call.data
            })
            expect(decoded.functionName).toBe("aggregate3")
            requests++
            return encodeFunctionResult({
              abi: multicall3Abi,
              functionName: "aggregate3",
              result: [
                {
                  success: true,
                  returnData: encodeAbiParameters([{ type: "uint256" }], [42n])
                },
                { success: false, returnData: "0x" }
              ]
            })
          }
        })
      })
      const contract = {
        address: "0x0000000000000000000000000000000000000001",
        abi: parseAbi(["function value() view returns (uint256)"]),
        functionName: "value"
      } as const
      const results = await client.multicall({
        contracts: [contract, contract]
      })
      expect(results[0]).toEqual({ status: "success", result: 42n })
      expect(results[1]?.status).toBe("failure")
      expect(requests).toBe(1)
    }
  })

  test("deep-freezes generated security and operational metadata", () => {
    const base = getSliceWalletChainPolicy(8453)

    expect(Object.isFrozen(sliceWalletChainManifests)).toBe(true)
    expect(Object.isFrozen(base)).toBe(true)
    expect(Object.isFrozen(base.chain)).toBe(true)
    expect(Object.isFrozen(base.chain.nativeCurrency)).toBe(true)
    expect(Object.isFrozen(base.contracts)).toBe(true)
    expect(Object.isFrozen(base.contracts.weightedP256Signer)).toBe(true)
    expect(Object.isFrozen(base.authorityAdmission)).toBe(true)
    expect(Object.isFrozen(base.executionSafety)).toBe(true)
    expect(Object.isFrozen(base.defaultTransports)).toBe(true)
    expect(Object.isFrozen(base.funding.sponsoredSecurityOperations)).toBe(true)
    expect(() =>
      Object.defineProperty(base.contracts, "entryPoint", { value: null })
    ).toThrow()
  })

  test("de-admits authorities while Kernel runtime evidence is missing", () => {
    const base = getSliceWalletChainPolicy(8453)

    expect(base.authorityAdmission).toEqual({
      checkout: false,
      generic: false,
      management: false
    })
    // The ZeroDev modules Slice builds from source have no runtime until
    // Slice deploys them.
    expect(base.contracts.timestampPolicy.runtimeCodeHash).toBeNull()
    expect(base.contracts.rateLimitPolicy.runtimeCodeHash).toBeNull()
    expect(base.contracts.callPolicy.runtimeCodeHash).toBeNull()
    expect(base.contracts.webAuthnRootValidator.runtimeCodeHash).toBeNull()
    expect(base.contracts.weightedEcdsaSigner.runtimeCodeHash).toBeNull()
    expect(base.contracts.weightedP256Signer.runtimeCodeHash).toBeNull()
    expect(base.contracts.timelockPolicy.runtimeCodeHash).toBeNull()
    expect(base.contracts.slicerRegistryPolicy.runtimeCodeHash).toBeNull()
    expect(base.contracts.kernelFactory.initCodeHash).not.toBeNull()
    expect(base.contracts.kernelFactory.runtimeCodeHash).toBeNull()
    expect(base.contracts.kernelImplementation.runtimeCodeHash).toBeNull()
    // No Slice Staker until Slice's multisig, its owner, exists.
    expect(base.contracts.sliceStaker).toEqual({
      address: null,
      initCodeHash: null,
      owner: null,
      runtimeCodeHash: null
    })
    expect(base.contracts.weightedP256Signer.address).toBe(
      sliceKernelWeightedP256SignerAddress
    )
    expect(base.contracts.slicerRegistryPolicy.address).toBe(
      sliceKernelSlicerRegistryPolicyAddress
    )
    expect(() =>
      assertSliceWalletAuthorityDeployment({
        authority: "generic",
        chainId: 8453
      })
    ).toThrow("Slice Wallet chain 8453 is not provisioned.")
    expect(() =>
      assertSliceWalletAuthorityDeployment({
        authority: "checkout",
        chainId: 8453
      })
    ).toThrow("Slice Wallet chain 8453 is not provisioned.")
    expect(() =>
      assertSliceWalletAuthorityDeployment({
        authority: "management",
        chainId: 8453
      })
    ).toThrow("Slice Wallet chain 8453 is not provisioned.")
  })

  test("exposes only chains with complete admission evidence", () => {
    expect(sliceWalletSupportedChainIds).toEqual([])
    for (const chainId of [1, 10, 8453, 42161]) {
      expect(getSliceWalletChainPolicy(chainId).admitted).toBe(false)
      expect(() => getSliceWalletChainManifest(chainId)).toThrow(
        `Slice Wallet chain ${chainId} is not provisioned.`
      )
    }
  })

  test("admits the deterministically seeded local development chain", () => {
    expect(sliceWalletDevelopmentChainIds).toEqual([anvil.id])
    const local = getSliceWalletChainManifest(anvil.id)

    expect(local.authorityAdmission).toEqual({
      checkout: true,
      generic: true,
      management: true
    })
    expect(local.contracts.weightedP256Signer.runtimeCodeHash).toBeNull()
    expect(local.contracts.kernelFactory.initCodeHash).not.toBeNull()
    // Seeding deploys Slice's Staker with Anvil's first account as its owner.
    expect(local.contracts.sliceStaker).toEqual({
      address: "0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929",
      initCodeHash:
        "0x7b9879e21027005e86f379d1bf207de161e6ca7a01286a920e1eb4ae55b56cc5",
      owner: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
      runtimeCodeHash: null
    })
    expect(local.defaultTransports).toEqual({
      bundlerUrl: "http://127.0.0.1:4337",
      paymasterUrl: "http://127.0.0.1:4338",
      rpcUrl: "http://127.0.0.1:8545"
    })
    expect(() =>
      assertSliceWalletAuthorityDeployment({
        authority: "checkout",
        chainId: anvil.id
      })
    ).not.toThrow()
    expect(() =>
      assertSliceWalletAuthorityDeployment({
        authority: "management",
        chainId: anvil.id
      })
    ).not.toThrow()
    expect(getSliceWalletChainPolicy(anvil.id)).toBe(local)
  })

  test("rejects chains missing from the generated inputs", () => {
    expect(() => getSliceWalletChainPolicy(137)).toThrow(
      "Slice Wallet chain 137 is unsupported."
    )
  })
})
