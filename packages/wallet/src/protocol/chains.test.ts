import { describe, expect, test } from "bun:test"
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

  test("de-admits authorities while Slice's module and Staker runtime evidence is missing", () => {
    const base = getSliceWalletChainPolicy(8453)

    expect(base.authorityAdmission).toEqual({
      checkout: false,
      generic: false,
      management: false
    })
    // The wallets use ZeroDev's own deployments of its modules, recorded on
    // every chain.
    const zeroDevModules = {
      callPolicy: "0x9a52283276A0ec8740DF50bF01B28A80D880eaf2",
      rateLimitPolicy: "0xf63d4139B25c836334edD76641356c6b74C86873",
      sudoPolicy: "0xE9A3ebC4EDc81228129CD9c0c8DE62581AB197EE",
      timestampPolicy: "0xB9f8f524bE6EcD8C945b1b87f9ae5C192FdCE20F",
      webAuthnRootValidator: "0x0E46Cd44F512E9B8be4D7fA72a2657Fbf8EE7Ca0",
      webAuthnSigner: "0xfAaC6eB30Dc3f6A12AE24486F99EA4fEa82A886e",
      weightedEcdsaSigner: "0x83453930B2e93e624341ba3AAA53c8275b9f01c7"
    } as const
    for (const [name, address] of Object.entries(zeroDevModules)) {
      const contract = base.contracts[name as keyof typeof zeroDevModules]
      expect(contract.address).toBe(address)
      expect(contract.runtimeCodeHash).not.toBeNull()
    }
    // Slice's own modules have no runtime until Slice deploys them.
    expect(base.contracts.weightedP256Signer.runtimeCodeHash).toBeNull()
    expect(base.contracts.timelockPolicy.runtimeCodeHash).toBeNull()
    expect(base.contracts.slicerRegistryPolicy.runtimeCodeHash).toBeNull()
    expect(base.contracts.denySignaturePolicy.runtimeCodeHash).toBeNull()
    expect(base.contracts.erc6492BootstrapFactory.runtimeCodeHash).toBeNull()
    // ZeroDev deployed the Kernel release at its CREATE2 addresses on every
    // chain (2026-11-11).
    expect(base.contracts.kernelFactory.initCodeHash).not.toBeNull()
    expect(base.contracts.kernelFactory.runtimeCodeHash).not.toBeNull()
    expect(base.contracts.kernelImplementation.runtimeCodeHash).not.toBeNull()
    expect(base.contracts.kernelImmutableEcdsa.runtimeCodeHash).not.toBeNull()
    // The Slice Staker's owner fixes its address; it has no runtime until
    // Slice deploys it.
    expect(base.contracts.sliceStaker.owner).not.toBeNull()
    expect(base.contracts.sliceStaker.address).not.toBeNull()
    expect(base.contracts.sliceStaker.runtimeCodeHash).toBeNull()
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

  test("records where wallet recovery is indexed from: TimelockPolicy's deployment block", () => {
    // Not deployed on any production chain yet: nothing to index there.
    for (const chainId of [1, 10, 8453, 42161]) {
      const { timelockPolicy } = getSliceWalletChainPolicy(chainId).contracts
      expect(timelockPolicy.runtimeCodeHash).toBeNull()
      expect(timelockPolicy.deploymentBlock).toBeNull()
    }
    expect(
      getSliceWalletChainManifest(anvil.id).contracts.timelockPolicy
    ).toEqual({
      address: "0xF1294269053831D58c7e6384B8f598Fa35900D4f",
      deploymentBlock: 0,
      runtimeCodeHash: null
    })
  })

  test("rejects chains missing from the generated inputs", () => {
    expect(() => getSliceWalletChainPolicy(137)).toThrow(
      "Slice Wallet chain 137 is unsupported."
    )
  })
})
