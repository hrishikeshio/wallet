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
import { sliceKernelSlicerRegistryHookAddress } from "./execution/utils/sliceKernelAddresses"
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

  test("admits every production chain, where the modules the SDK installs are deployed", () => {
    const productionChainIds = [1, 10, 8453, 42161] as const
    // Slice's modules: the root, call rules, devices, recovery's timelock and
    // guardians' signer, deployed on every production chain on 2026-11-19.
    const sliceModules = {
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
    // bootstrap factory and DenySignaturePolicy on every production chain.
    const sliceContracts = {
      denySignaturePolicy: "0xEea907FdFC9e7155117993F8ff6494dC4eFb91e7",
      erc6492BootstrapFactory: "0x2A0937A0b159B78E0c28944d98a96685882E9c40",
      sliceStaker: "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff"
    } as const
    expect(sliceKernelSlicerRegistryHookAddress).toBe(
      "0xB4543072F0F3B46C5cD371A62C27d74bB5851be2"
    )
    for (const chainId of productionChainIds) {
      const manifest = getSliceWalletChainPolicy(chainId)
      const { contracts } = manifest
      expect(manifest.admitted).toBe(true)
      expect(manifest.authorityAdmission).toEqual({
        checkout: chainId === 8453,
        generic: true,
        management: false
      })
      for (const [name, address] of Object.entries({
        ...sliceModules,
        ...zeroDevModules,
        ...sliceContracts
      })) {
        const contract = contracts[name as keyof typeof sliceModules]
        expect(contract.address).toBe(address)
        expect(contract.runtimeCodeHash).not.toBeNull()
      }
      // Checkout's signer runs on Base alone; store management's hook will
      // too, once deployed there.
      expect(contracts.cosignedCheckoutSigner.address).toBe(
        "0x2021C303F70aEf8f24AfcA62E62649bc4fD4e3dd"
      )
      if (chainId === 8453)
        expect(contracts.cosignedCheckoutSigner.runtimeCodeHash).not.toBeNull()
      else expect(contracts.cosignedCheckoutSigner.runtimeCodeHash).toBeNull()
      expect(contracts.slicerRegistryHook.address).toBe(
        sliceKernelSlicerRegistryHookAddress
      )
      expect(contracts.slicerRegistryHook.runtimeCodeHash).toBeNull()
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
    }
  })

  test("opens only the authorities a chain is verified for", () => {
    for (const chainId of [1, 10, 8453, 42161]) {
      const manifest = getSliceWalletChainManifest(chainId)
      expect(
        assertSliceWalletAuthorityDeployment({ authority: "generic", chainId })
      ).toBe(manifest)
      expect(() =>
        assertSliceWalletAuthorityDeployment({
          authority: "management",
          chainId
        })
      ).toThrow(
        `Slice Wallet management authority is not verified on chain ${chainId}.`
      )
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
    }
    expect(() =>
      assertSliceWalletAuthorityDeployment({
        authority: "generic",
        chainId: 137
      })
    ).toThrow("Slice Wallet chain 137 is not provisioned.")
  })

  test("exposes only chains with complete admission evidence", () => {
    // Which evidence admits a chain is scripts/lib/chainAdmission.test.ts's
    // subject.
    expect(sliceWalletSupportedChainIds).toEqual([1, 10, 8453, 42161])
    for (const chainId of [1, 10, 8453, 42161])
      expect(getSliceWalletChainManifest(chainId)).toBe(
        getSliceWalletChainPolicy(chainId)
      )
    expect(() => getSliceWalletChainManifest(137)).toThrow(
      "Slice Wallet chain 137 is not provisioned."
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
    // Slice's modules that log for wallet accounts, each with the block the
    // deployment command recorded it at on each production chain.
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
    const deploymentBlocks = {
      1: [
        26445937, 26445927, 26445933, 26445936, 26445930, 26445932, 26445928,
        26445924, 26445926, 26445925
      ],
      10: [
        159727203, 159727197, 159727201, 159727202, 159727199, 159727200,
        159727198, 159727194, 159727196, 159727195
      ],
      8453: [
        59314263, 59314201, 59314236, 59314256, 59314221, 59314228, 59314209,
        59314172, 59314190, 59314178
      ],
      42161: [
        525487158, 525487146, 525487153, 525487156, 525487149, 525487151,
        525487147, 525487131, 525487143, 525487134
      ]
    } as const
    for (const [chainId, blocks] of Object.entries(deploymentBlocks)) {
      const { contracts } = getSliceWalletChainPolicy(Number(chainId))
      expect(withDeploymentBlock(contracts)).toEqual([...loggingModules])
      expect(
        loggingModules.map((name) => contracts[name].deploymentBlock)
      ).toEqual([...blocks])
    }
    // Anvil's are read from its genesis.
    const { contracts } = getSliceWalletChainManifest(anvil.id)
    expect(withDeploymentBlock(contracts)).toEqual([...loggingModules])
    for (const name of loggingModules)
      expect(contracts[name].deploymentBlock).toBe(0)
    // Its copies run the production runtime, except where the runtime holds
    // the chain it was created on (EIP-712 domains).
    expect(contracts.timelockPolicy).toEqual({
      address: "0xe0a3Da23878746eD230A9189674690baA75aBfd7",
      deploymentBlock: 0,
      runtimeCodeHash:
        "0x843ff5601ac0706a72d38a7ed9a3606e2c2ec98cf266ed93be45ac43a4ced16c"
    })
    expect(contracts.weightedValidator.runtimeCodeHash).toBeNull()
  })

  test("rejects chains missing from the generated inputs", () => {
    expect(() => getSliceWalletChainPolicy(137)).toThrow(
      "Slice Wallet chain 137 is unsupported."
    )
  })
})
