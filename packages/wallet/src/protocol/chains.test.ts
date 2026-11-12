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
import { withDeAdmittedChain } from "./test/deAdmittedChain"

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

  test("admits every production chain: generic authority everywhere, checkout on Base only, management nowhere", () => {
    const base = getSliceWalletChainPolicy(8453)

    // Checkout needs WeightedP256Signer, deployed on Base only; management
    // needs validation storage reads, allowed on no chain yet.
    expect(
      Object.fromEntries(
        [1, 10, 8453, 42161].map((chainId) => [
          chainId,
          getSliceWalletChainPolicy(chainId).authorityAdmission
        ])
      )
    ).toEqual({
      1: { checkout: false, generic: true, management: false },
      10: { checkout: false, generic: true, management: false },
      8453: { checkout: true, generic: true, management: false },
      42161: { checkout: false, generic: true, management: false }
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
    // Slice deployed its own contracts on 2026-11-12: the Staker, the
    // bootstrap factory, TimelockPolicy and DenySignaturePolicy on every
    // production chain, its WeightedP256Signer and SlicerRegistryPolicy on
    // Base only.
    const sliceContracts = {
      denySignaturePolicy: "0xEea907FdFC9e7155117993F8ff6494dC4eFb91e7",
      erc6492BootstrapFactory: "0x2A0937A0b159B78E0c28944d98a96685882E9c40",
      sliceStaker: "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff",
      timelockPolicy: "0xF1294269053831D58c7e6384B8f598Fa35900D4f"
    } as const
    const baseOnlyContracts = {
      slicerRegistryPolicy: sliceKernelSlicerRegistryPolicyAddress,
      weightedP256Signer: sliceKernelWeightedP256SignerAddress
    } as const
    expect(baseOnlyContracts).toEqual({
      slicerRegistryPolicy: "0x20Cc5bF73f9276Bc520395958E45a3D41B299420",
      weightedP256Signer: "0x963B1377e87701a94357b924c9C1cF2d9263FB06"
    })
    for (const chainId of [1, 10, 8453, 42161]) {
      const { contracts } = getSliceWalletChainPolicy(chainId)
      for (const [name, address] of Object.entries(sliceContracts)) {
        const contract = contracts[name as keyof typeof sliceContracts]
        expect(contract.address).toBe(address)
        expect(contract.runtimeCodeHash).not.toBeNull()
      }
      for (const [name, address] of Object.entries(baseOnlyContracts)) {
        const contract = contracts[name as keyof typeof baseOnlyContracts]
        expect(contract.address).toBe(address)
        if (chainId === 8453) expect(contract.runtimeCodeHash).not.toBeNull()
        else expect(contract.runtimeCodeHash).toBeNull()
      }
      // The Staker's owner, Slice's Safe, fixes its address on every chain.
      expect(contracts.sliceStaker.owner).toBe(
        "0x49c037287Ee60231Ca049651c147c9eC5BAEc47F"
      )
    }
    // ZeroDev deployed the Kernel release at its CREATE2 addresses on every
    // chain (2026-11-11).
    expect(base.contracts.kernelFactory.initCodeHash).not.toBeNull()
    expect(base.contracts.kernelFactory.runtimeCodeHash).not.toBeNull()
    expect(base.contracts.kernelImplementation.runtimeCodeHash).not.toBeNull()
    expect(base.contracts.kernelImmutableEcdsa.runtimeCodeHash).not.toBeNull()
    // Slice's Staker approved KernelFactory and staked in EntryPoint on every
    // chain (2026-11-12): each is admitted, for the authorities above.
    for (const chainId of [1, 10, 8453, 42161]) {
      const manifest = getSliceWalletChainPolicy(chainId)
      expect(manifest.admitted).toBe(true)
      expect(
        assertSliceWalletAuthorityDeployment({ authority: "generic", chainId })
      ).toBe(manifest)
      if (chainId === 8453)
        expect(
          assertSliceWalletAuthorityDeployment({
            authority: "checkout",
            chainId
          })
        ).toBe(manifest)
      else
        expect(() =>
          assertSliceWalletAuthorityDeployment({
            authority: "checkout",
            chainId
          })
        ).toThrow(
          `Slice Wallet checkout authority is not verified on chain ${chainId}.`
        )
      expect(() =>
        assertSliceWalletAuthorityDeployment({
          authority: "management",
          chainId
        })
      ).toThrow(
        `Slice Wallet management authority is not verified on chain ${chainId}.`
      )
    }
  })

  test("keeps every authority closed on a chain pending admission", async () => {
    // A chain added later records its deployment before its admission
    // evidence is complete, as Base did until 2026-11-12.
    await withDeAdmittedChain(8453, () => {
      expect(getSliceWalletChainPolicy(8453)).toMatchObject({
        admitted: false,
        authorityAdmission: {
          checkout: false,
          generic: false,
          management: false
        }
      })
      for (const authority of ["checkout", "generic", "management"] as const)
        expect(() =>
          assertSliceWalletAuthorityDeployment({ authority, chainId: 8453 })
        ).toThrow("Slice Wallet chain 8453 is not provisioned.")
    })
    expect(
      assertSliceWalletAuthorityDeployment({
        authority: "checkout",
        chainId: 8453
      })
    ).toBe(getSliceWalletChainPolicy(8453))
  })

  test("exposes only chains with complete admission evidence", () => {
    // Which evidence admits a chain is scripts/lib/chainAdmission.test.ts's
    // subject; every production chain has all of it.
    expect(sliceWalletSupportedChainIds).toEqual([1, 10, 8453, 42161])
    for (const chainId of sliceWalletSupportedChainIds) {
      const manifest = getSliceWalletChainPolicy(chainId)
      expect(manifest.admitted).toBe(true)
      expect(getSliceWalletChainManifest(chainId)).toBe(manifest)
    }
    expect(() => getSliceWalletChainManifest(137)).toThrow(
      "Slice Wallet chain 137 is not provisioned."
    )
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
    // Slice deployed TimelockPolicy on every production chain on 2026-11-12.
    const runtimeCodeHash =
      "0x481458b742354671687d68e92a97dbe9f09ae5646b7cba1d5e233165173ac4bf"
    for (const [chainId, deploymentBlock] of [
      [1, 26_399_180],
      [10, 159_446_214],
      [8453, 56_509_728],
      [42161, 523_584_792]
    ] as const) {
      expect(
        getSliceWalletChainPolicy(chainId).contracts.timelockPolicy
      ).toEqual({
        address: "0xF1294269053831D58c7e6384B8f598Fa35900D4f",
        deploymentBlock,
        runtimeCodeHash
      })
    }
    // Anvil's manifest copies Base's runtime and indexes from its genesis.
    expect(
      getSliceWalletChainManifest(anvil.id).contracts.timelockPolicy
    ).toEqual({
      address: "0xF1294269053831D58c7e6384B8f598Fa35900D4f",
      deploymentBlock: 0,
      runtimeCodeHash
    })
  })

  test("rejects chains missing from the generated inputs", () => {
    expect(() => getSliceWalletChainPolicy(137)).toThrow(
      "Slice Wallet chain 137 is unsupported."
    )
  })
})
