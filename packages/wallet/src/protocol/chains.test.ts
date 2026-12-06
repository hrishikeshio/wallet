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
import type { SliceWalletChainManifest } from "./types"

const productionChainIds = [1, 10, 8453, 42161] as const

// The co-signed session signer and store management's hook run on Base alone.
const baseOnlyContractNames: readonly string[] = [
  "cosignedSessionSigner",
  "slicerRegistryHook"
]

/**
 * Whether a production chain's record holds the runtime of every contract
 * Slice deploys there, which a chain needs to be admitted. The tests read it
 * from the record, so they hold before a deployment completes and after.
 */
const recordsEveryRuntime = (chainId: number) =>
  Object.entries(getSliceWalletChainPolicy(chainId).contracts).every(
    ([name, { runtimeCodeHash }]) =>
      runtimeCodeHash !== null ||
      (chainId !== 8453 && baseOnlyContractNames.includes(name))
  )

/** The message `run` throws with, or null where it doesn't throw. */
const refusalOf = (run: () => unknown) => {
  try {
    run()
    return null
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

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
    // The local chain mines a block a second.
    expect(getSliceWalletChainPolicy(31337).chain.blockTime).toBe(1_000)
  })

  test("deep-freezes generated security and operational metadata", () => {
    const base = getSliceWalletChainPolicy(8453)

    expect(Object.isFrozen(sliceWalletChainManifests)).toBe(true)
    expect(Object.isFrozen(base)).toBe(true)
    expect(Object.isFrozen(base.chain)).toBe(true)
    expect(Object.isFrozen(base.chain.nativeCurrency)).toBe(true)
    expect(Object.isFrozen(base.contracts)).toBe(true)
    expect(Object.isFrozen(base.contracts.cosignedSessionSigner)).toBe(true)
    expect(Object.isFrozen(base.authorityAdmission)).toBe(true)
    expect(Object.isFrozen(base.executionSafety)).toBe(true)
    expect(Object.isFrozen(base.defaultTransports)).toBe(true)
    expect(Object.isFrozen(base.funding.sponsoredSecurityOperations)).toBe(true)
    expect(() =>
      Object.defineProperty(base.contracts, "entryPoint", { value: null })
    ).toThrow()
  })

  test("admits each production chain once its record holds every runtime, with checkout and store management on Base alone", () => {
    // Slice's modules: call rules, recovery's timelock and guardians'
    // signer.
    const sliceModules = {
      scopedCallPolicy: "0xddDcbF4e7F844a60fB29441d073dc7fD39DF8b58",
      timelockPolicy: "0xe0a3Da23878746eD230A9189674690baA75aBfd7",
      weightedSigner: "0xD026c00C33c06a32b770d68e490cb295583e05Fb"
    } as const
    // The wallets use ZeroDev's own deployments of its modules, recorded on
    // every chain.
    const zeroDevModules = {
      rateLimitPolicy: "0xf63d4139B25c836334edD76641356c6b74C86873",
      timestampPolicy: "0xB9f8f524bE6EcD8C945b1b87f9ae5C192FdCE20F",
      webAuthnSigner: "0xfAaC6eB30Dc3f6A12AE24486F99EA4fEa82A886e"
    } as const
    // Slice's own contracts on every production chain: the Staker, the
    // bootstrap factory and DenySignaturePolicy.
    const sliceContracts = {
      denySignaturePolicy: "0xEea907FdFC9e7155117993F8ff6494dC4eFb91e7",
      erc6492BootstrapFactory: "0x44c4910510C26E84670478d3538eCc1a810C3B7b",
      sliceStaker: "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff"
    } as const
    // What the next deployment adds: the new guardians' signer and the
    // bootstrap factory of the Kernel release Slice pins.
    const awaitingDeployment = {
      erc6492BootstrapFactory: true,
      weightedSigner: true
    } as const
    for (const chainId of productionChainIds) {
      const manifest = getSliceWalletChainPolicy(chainId)
      const { contracts } = manifest
      const onBase = chainId === 8453
      // Every runtime recorded, the Kernel release's and the root
      // validator's among them, admits the chain.
      const deployed = recordsEveryRuntime(chainId)
      expect(manifest.admitted).toBe(deployed)
      expect(manifest.authorityAdmission).toEqual({
        checkout: onBase && deployed,
        generic: deployed,
        management: onBase && deployed
      })
      expect(contracts.weightedValidator.address).toBe(
        "0x83c81ad23A7dA2B73Cb81bd14A2D4CeEE3631866"
      )
      for (const [name, address] of Object.entries({
        ...sliceModules,
        ...zeroDevModules,
        ...sliceContracts
      })) {
        const contract = contracts[name as keyof typeof sliceModules]
        expect(contract.address).toBe(address)
        // Those already on every chain keep their recorded runtimes.
        if (!(name in awaitingDeployment))
          expect(contract.runtimeCodeHash).not.toBeNull()
      }
      // The co-signed session signer and store management's hook run on
      // Base alone.
      expect(contracts.cosignedSessionSigner).toEqual({
        address: "0xc1b090731D952F8a457A630d209011dF95496bA1",
        runtimeCodeHash: onBase
          ? "0xfd28a34ee0fcc1913c66ba27b4bbaf0fa9e1c825c2312f4037b516b32f62e7ed"
          : null
      })
      expect(contracts.slicerRegistryHook).toEqual({
        address: "0xaf2D796b4F8FC40d1c7B3F725904CF480E1D2e16",
        runtimeCodeHash: onBase
          ? "0x818d1d754e2505d283042c81a5b8dd7698ba12c9a957667ec53767b8163e4758"
          : null
      })
      // The Staker's owner, Slice's Safe, fixes its address on every chain.
      expect(contracts.sliceStaker.owner).toBe(
        "0x49c037287Ee60231Ca049651c147c9eC5BAEc47F"
      )
      // The Kernel release deploys at its CREATE2 addresses on every chain.
      expect(contracts.kernelFactory.initCodeHash).not.toBeNull()
    }
    // The root validator's runtime holds the chain it was created on (its
    // EIP-712 domain): no two chains record the same one.
    const validatorRuntimes = productionChainIds
      .map(
        (chainId) =>
          getSliceWalletChainPolicy(chainId).contracts.weightedValidator
            .runtimeCodeHash
      )
      .filter((runtime) => runtime !== null)
    expect(new Set(validatorRuntimes).size).toBe(validatorRuntimes.length)
  })

  test("opens generic authority on every admitted production chain, checkout and store management on Base alone", () => {
    for (const chainId of productionChainIds)
      for (const authority of ["generic", "checkout", "management"] as const)
        expect(
          refusalOf(() =>
            assertSliceWalletAuthorityDeployment({ authority, chainId })
          )
        ).toBe(
          !recordsEveryRuntime(chainId)
            ? `Slice Wallet chain ${chainId} is not provisioned.`
            : authority === "generic" || chainId === 8453
              ? null
              : `Slice Wallet ${authority} authority is not verified on chain ${chainId}.`
        )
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
    expect(sliceWalletSupportedChainIds).toEqual(
      productionChainIds.filter(recordsEveryRuntime)
    )
    for (const chainId of productionChainIds)
      if (recordsEveryRuntime(chainId))
        expect(getSliceWalletChainManifest(chainId)).toBe(
          getSliceWalletChainPolicy(chainId)
        )
      else
        expect(() => getSliceWalletChainManifest(chainId)).toThrow(
          `Slice Wallet chain ${chainId} is not provisioned.`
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
    expect(local.contracts.cosignedSessionSigner.runtimeCodeHash).toBeNull()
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
      1: [26445927, 26493775, 26445936, 26445930, 26445932, 26491738, 26445924],
      10: [
        159727197, 160014982, 159727202, 159727199, 159727200, 160002712,
        159727194
      ],
      8453: [
        59314201, 62191954, 59314256, 59314221, 59314228, 62069241, 59314172
      ],
      42161: [
        525487146, 527494509, 525487156, 525487149, 525487151, 527401081,
        525487131
      ]
    } as const
    for (const [chainId, blocks] of Object.entries(deploymentBlocks)) {
      const { contracts } = getSliceWalletChainPolicy(Number(chainId))
      expect(withDeploymentBlock(contracts)).toEqual([...loggingModules])
      expect(
        loggingModules.map((name) => contracts[name].deploymentBlock)
      ).toEqual([
        ...blocks,
        // The guardians' signer and the root validator, at their current
        // addresses: a chain records the block it deploys each at with its
        // runtime.
        ...(["weightedSigner", "weightedValidator"] as const).map((name) =>
          contracts[name].runtimeCodeHash === null ? null : expect.any(Number)
        )
      ])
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
