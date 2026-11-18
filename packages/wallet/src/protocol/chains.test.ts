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
  getSliceWalletPaymasterUrl,
  sliceWalletChainManifests,
  sliceWalletDevelopmentChainIds,
  sliceWalletSupportedChainIds
} from "./chains"
import { sliceKernelSlicerRegistryPolicyAddress } from "./execution/utils/sliceKernelAddresses"
import { withAdmittedChains } from "./test/admittedChains"
import type { SliceWalletChainManifest } from "./types"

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

  test("sponsors on every hosted chain, Ethereum included, and never on the local chain", () => {
    expect(
      [1, 10, 8453, 42161, 31337].map((chainId) => [
        chainId,
        getSliceWalletChainPolicy(chainId).funding.sponsoredSecurityOperations
          .length > 0,
        getSliceWalletPaymasterUrl(chainId)
      ])
    ).toEqual([
      [1, true, "https://id-registry.slice.so/v1/wallet-rpc/1/paymaster"],
      [10, true, "https://id-registry.slice.so/v1/wallet-rpc/10/paymaster"],
      [8453, true, "https://id-registry.slice.so/v1/wallet-rpc/8453/paymaster"],
      [
        42161,
        true,
        "https://id-registry.slice.so/v1/wallet-rpc/42161/paymaster"
      ],
      // Its manifest carries Base's, transports aside: no paymaster all the same.
      [31337, true, undefined]
    ])
  })

  test("records each chain's block time, which paces the relayer", () => {
    expect(
      Object.fromEntries(
        [1, 10, 8453, 42161].map((chainId) => [
          chainId,
          getSliceWalletChainPolicy(chainId).chain.blockTime
        ])
      )
    ).toEqual({ 1: 12_000, 10: 2_000, 8453: 200, 42161: 250 })
    // None for the local chain, which mines on demand.
    expect(getSliceWalletChainPolicy(31337).chain.blockTime).toBeUndefined()
  })

  test("deep-freezes generated security and operational metadata", () => {
    const base = getSliceWalletChainPolicy(8453)

    expect(Object.isFrozen(sliceWalletChainManifests)).toBe(true)
    expect(Object.isFrozen(base)).toBe(true)
    expect(Object.isFrozen(base.chain)).toBe(true)
    expect(Object.isFrozen(base.chain.nativeCurrency)).toBe(true)
    expect(Object.isFrozen(base.contracts)).toBe(true)
    expect(Object.isFrozen(base.contracts.cosignedCheckoutSigner)).toBe(true)
    expect(Object.isFrozen(base.authorityAdmission)).toBe(true)
    expect(Object.isFrozen(base.executionSafety)).toBe(true)
    expect(Object.isFrozen(base.defaultTransports)).toBe(true)
    expect(Object.isFrozen(base.funding.sponsoredSecurityOperations)).toBe(true)
    expect(() =>
      Object.defineProperty(base.contracts, "entryPoint", { value: null })
    ).toThrow()
  })

  test("admits no production chain until the modules the SDK installs are deployed there", () => {
    const productionChainIds = [1, 10, 8453, 42161] as const
    // The SDK's root, call rules, device policy, checkout signer, recovery
    // timelock and guardians' signer have addresses but no runtime on any
    // production chain: the go-live deployment records them.
    const pendingModules = {
      cosignedCheckoutSigner: "0x2021C303F70aEf8f24AfcA62E62649bc4fD4e3dd",
      devicePolicy: "0x7d4cC5f77a17cC3efD5BEefD798465820638295f",
      scopedCallPolicy: "0xddDcbF4e7F844a60fB29441d073dc7fD39DF8b58",
      timelockPolicy: "0xe0a3Da23878746eD230A9189674690baA75aBfd7",
      weightedSigner: "0x09dD919844A360F59D6e3d386261C72a7f40F94E",
      weightedValidator: "0x8f53fB085104a67311e2B70C42B193107fb7c34a"
    } as const
    // The wallets use ZeroDev's own deployments of its modules, recorded on
    // every chain.
    const zeroDevModules = {
      rateLimitPolicy: "0xf63d4139B25c836334edD76641356c6b74C86873",
      timestampPolicy: "0xB9f8f524bE6EcD8C945b1b87f9ae5C192FdCE20F",
      webAuthnSigner: "0xfAaC6eB30Dc3f6A12AE24486F99EA4fEa82A886e"
    } as const
    // Slice deployed its own contracts on 2026-11-12: the Staker, the
    // bootstrap factory and DenySignaturePolicy on every production chain,
    // SlicerRegistryPolicy on Base only.
    const sliceContracts = {
      denySignaturePolicy: "0xEea907FdFC9e7155117993F8ff6494dC4eFb91e7",
      erc6492BootstrapFactory: "0x2A0937A0b159B78E0c28944d98a96685882E9c40",
      sliceStaker: "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff"
    } as const
    expect(sliceKernelSlicerRegistryPolicyAddress).toBe(
      "0x20Cc5bF73f9276Bc520395958E45a3D41B299420"
    )
    for (const chainId of productionChainIds) {
      const manifest = getSliceWalletChainPolicy(chainId)
      const { contracts } = manifest
      expect(manifest.admitted).toBe(false)
      expect(manifest.authorityAdmission).toEqual({
        checkout: false,
        generic: false,
        management: false
      })
      for (const [name, address] of Object.entries(pendingModules)) {
        const contract = contracts[name as keyof typeof pendingModules]
        expect(contract.address).toBe(address)
        expect(contract.runtimeCodeHash).toBeNull()
      }
      for (const [name, address] of Object.entries({
        ...zeroDevModules,
        ...sliceContracts
      })) {
        const contract = contracts[name as keyof typeof zeroDevModules]
        expect(contract.address).toBe(address)
        expect(contract.runtimeCodeHash).not.toBeNull()
      }
      expect(contracts.slicerRegistryPolicy.address).toBe(
        sliceKernelSlicerRegistryPolicyAddress
      )
      if (chainId === 8453)
        expect(contracts.slicerRegistryPolicy.runtimeCodeHash).not.toBeNull()
      else expect(contracts.slicerRegistryPolicy.runtimeCodeHash).toBeNull()
      // The Staker's owner, Slice's Safe, fixes its address on every chain.
      expect(contracts.sliceStaker.owner).toBe(
        "0x49c037287Ee60231Ca049651c147c9eC5BAEc47F"
      )
      // ZeroDev deployed the Kernel release at its CREATE2 addresses on
      // every chain (2026-11-11).
      expect(contracts.kernelFactory.initCodeHash).not.toBeNull()
      expect(contracts.kernelFactory.runtimeCodeHash).not.toBeNull()
      expect(contracts.kernelImplementation.runtimeCodeHash).not.toBeNull()
      expect(contracts.kernelImmutableEcdsa.runtimeCodeHash).not.toBeNull()
      for (const authority of ["checkout", "generic", "management"] as const)
        expect(() =>
          assertSliceWalletAuthorityDeployment({ authority, chainId })
        ).toThrow(`Slice Wallet chain ${chainId} is not provisioned.`)
    }
  })

  test("opens only the authorities an admitted chain is verified for", async () => {
    await withAdmittedChains([1, 8453], () => {
      for (const chainId of [1, 8453]) {
        const manifest = getSliceWalletChainManifest(chainId)
        expect(
          assertSliceWalletAuthorityDeployment({
            authority: "generic",
            chainId
          })
        ).toBe(manifest)
        expect(() =>
          assertSliceWalletAuthorityDeployment({
            authority: "management",
            chainId
          })
        ).toThrow(
          `Slice Wallet management authority is not verified on chain ${chainId}.`
        )
      }
      expect(
        assertSliceWalletAuthorityDeployment({
          authority: "checkout",
          chainId: 8453
        })
      ).toBe(getSliceWalletChainManifest(8453))
      expect(() =>
        assertSliceWalletAuthorityDeployment({
          authority: "checkout",
          chainId: 1
        })
      ).toThrow("Slice Wallet checkout authority is not verified on chain 1.")
    })
    expect(() =>
      assertSliceWalletAuthorityDeployment({
        authority: "generic",
        chainId: 8453
      })
    ).toThrow("Slice Wallet chain 8453 is not provisioned.")
  })

  test("exposes only chains with complete admission evidence", () => {
    // Which evidence admits a chain is scripts/lib/chainAdmission.test.ts's
    // subject; no production chain has all of it yet.
    expect(sliceWalletSupportedChainIds).toEqual([])
    for (const chainId of [1, 10, 8453, 42161, 137])
      expect(() => getSliceWalletChainManifest(chainId)).toThrow(
        `Slice Wallet chain ${chainId} is not provisioned.`
      )
  })

  test("admits the deterministically seeded local development chain", () => {
    expect(sliceWalletDevelopmentChainIds).toEqual([anvil.id])
    const local = getSliceWalletChainManifest(anvil.id)

    expect(local.admitted).toBe(true)
    expect(local.authorityAdmission).toEqual({
      checkout: true,
      generic: true,
      management: true
    })
    // Its runtime holds the chain it was created on.
    expect(local.contracts.cosignedCheckoutSigner.runtimeCodeHash).toBeNull()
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

  test("records where the indexer reads each logging module from: its deployment block", () => {
    // Slice's modules that log for wallet accounts. None is deployed on a
    // production chain yet: the go-live deployment records each one's block.
    const loggingModules = [
      "devicePolicy",
      "domainSignaturePolicy",
      "gasPolicy",
      "grantSignaturePolicy",
      "parentExecutor",
      "scopedCallPolicy",
      "spendingLimitHook",
      "timelockPolicy",
      "weightedSigner",
      "weightedValidator"
    ] as const
    const withDeploymentBlock = (
      contracts: SliceWalletChainManifest["contracts"]
    ) =>
      Object.entries(contracts)
        .filter(([, contract]) => "deploymentBlock" in contract)
        .map(([name]) => name)
        .sort()
    for (const chainId of [1, 10, 8453, 42161] as const) {
      const { contracts } = getSliceWalletChainPolicy(chainId)
      expect(withDeploymentBlock(contracts)).toEqual([...loggingModules])
      for (const name of loggingModules)
        expect(contracts[name].deploymentBlock).toBeNull()
    }
    // Anvil's are read from its genesis.
    const { contracts } = getSliceWalletChainManifest(anvil.id)
    expect(withDeploymentBlock(contracts)).toEqual([...loggingModules])
    for (const name of loggingModules)
      expect(contracts[name].deploymentBlock).toBe(0)
    expect(contracts.timelockPolicy).toEqual({
      address: "0xe0a3Da23878746eD230A9189674690baA75aBfd7",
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
