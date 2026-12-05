import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  encodeFunctionData,
  getAddress,
  type Hex,
  http,
  keccak256
} from "viem"
import { anvil } from "viem/chains"
import { encodeSliceWalletRootValidatorData } from "./accountPrediction"
import { sliceWalletKernelAddresses } from "./constants"
import {
  assertSliceWalletFactoryArgs,
  getSliceWalletUserOperationFactoryArgs
} from "./factoryValidation"
import { decodeKernelStakerFactoryArgs } from "./kernel/factory"
import { getSliceWalletOwnerId } from "./ownerKey"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians
} from "./recovery"
import { testOwnerKey } from "./test/testOwnerKey"
import { withUndeployedSliceFactories } from "./test/undeployedSliceFactories"
import type { SliceWalletRegisteredRootCredential } from "./types/account"
import { encodeSliceWalletRootInstallData } from "./weightedRoot"

const kernelFactoryAbi = [
  {
    inputs: [
      {
        components: [
          { name: "moduleType", type: "uint256" },
          { name: "module", type: "address" },
          { name: "moduleData", type: "bytes" },
          { name: "internalData", type: "bytes" }
        ],
        name: "packages",
        type: "tuple[]"
      },
      { name: "nonce", type: "uint256" }
    ],
    name: "deploy",
    outputs: [{ name: "account", type: "address" }],
    stateMutability: "payable",
    type: "function"
  }
] as const

const credential = {
  credentialIdHash: `0x${"22".repeat(32)}`,
  // The owner's key: its passkey's, then its leanSPHINCS key.
  publicKey: testOwnerKey(`0x04${"11".repeat(32)}${"33".repeat(32)}`)
} as const satisfies SliceWalletRegisteredRootCredential
const client = createPublicClient({
  chain: anvil,
  transport: http("http://127.0.0.1:8545")
})
const recoverySigner =
  "0x0000000000000000000000000000000000000001" satisfies Address
const recoveryGuardians = createSliceWalletRecoveryGuardians({
  keys: [{ address: recoverySigner, kind: "wallet" }],
  threshold: 1
})
const recovery = await buildRecoveryPermissionInitConfig({ recoveryGuardians })
const rootInstall = {
  internalData: "0x" as Hex,
  module: sliceWalletKernelAddresses.weightedValidator,
  moduleData: encodeSliceWalletRootValidatorData(credential),
  moduleType: 1n
}

const createFactoryData = ({
  accountIndex = 0,
  recoveryInstalls = recovery.initConfig.length,
  rootData = rootInstall.moduleData,
  rootModule = sliceWalletKernelAddresses.weightedValidator
}: {
  accountIndex?: number
  recoveryInstalls?: number
  rootData?: Hex
  rootModule?: Address
} = {}) =>
  encodeFunctionData({
    abi: kernelFactoryAbi,
    args: [
      [
        { ...rootInstall, module: rootModule, moduleData: rootData },
        ...recovery.initConfig.slice(0, recoveryInstalls)
      ],
      BigInt(accountIndex)
    ],
    functionName: "deploy"
  })

describe("Slice Wallet counterfactual factory validation", () => {
  test("accepts only pinned canonical KernelUUPS root deployments", async () => {
    for (const accountIndex of [0, 7, 31]) {
      const result = await assertSliceWalletFactoryArgs({
        client,
        factory: sliceWalletKernelAddresses.factory,
        factoryData: createFactoryData({ accountIndex })
      })
      // The creation names its owner by its id only, and its install hash
      // is the keccak of the root's install data.
      expect(result).toMatchObject({
        accountIndex,
        recoveryGuardians,
        recoveryPermissionId: recovery.permissionId,
        rootInstallHash: keccak256(rootInstall.moduleData),
        rootOwners: [getAddress(getSliceWalletOwnerId(credential.publicKey))]
      })
      expect(result.initConfig).toEqual([...recovery.initConfig])
    }
  })

  test("accepts a root-only account created without recovery", async () => {
    const result = await assertSliceWalletFactoryArgs({
      client,
      factory: sliceWalletKernelAddresses.factory,
      factoryData: createFactoryData({ accountIndex: 3, recoveryInstalls: 0 })
    })
    expect(result).toMatchObject({
      accountIndex: 3,
      initConfig: [],
      recoveryGuardians: null,
      recoveryPermissionId: null,
      rootOwners: [getAddress(getSliceWalletOwnerId(credential.publicKey))]
    })
  })

  test("rejects foreign factories, roots, partial recovery, and high indexes", async () => {
    const foreign =
      "0x0000000000000000000000000000000000000002" satisfies Address
    await expect(
      assertSliceWalletFactoryArgs({
        chainId: 8453,
        client,
        factory: foreign,
        factoryData: createFactoryData()
      })
    ).rejects.toThrow("pinned KernelUUPS factory")
    await expect(
      assertSliceWalletFactoryArgs({
        client,
        factory: sliceWalletKernelAddresses.factory,
        factoryData: createFactoryData({ rootModule: foreign })
      })
    ).rejects.toThrow("canonical Slice root")
    // A root under any salt but the creation's is no account's creation.
    await expect(
      assertSliceWalletFactoryArgs({
        client,
        factory: sliceWalletKernelAddresses.factory,
        factoryData: createFactoryData({
          rootData: encodeSliceWalletRootInstallData({
            owners: [credential],
            salt: `0x${"01".repeat(32)}`
          })
        })
      })
    ).rejects.toThrow("canonical Slice root")
    for (const recoveryInstalls of [1, 2]) {
      await expect(
        assertSliceWalletFactoryArgs({
          client,
          factory: sliceWalletKernelAddresses.factory,
          factoryData: createFactoryData({ recoveryInstalls })
        })
      ).rejects.toThrow("recovery init config")
    }
    await expect(
      assertSliceWalletFactoryArgs({
        client,
        factory: sliceWalletKernelAddresses.factory,
        factoryData: createFactoryData({ accountIndex: 32 })
      })
    ).rejects.toThrow("account index")
  })

  test("reads a proof's KernelFactory call, never the Staker's", async () => {
    const staker = getSliceWalletUserOperationFactoryArgs({
      chainId: anvil.id,
      factory: sliceWalletKernelAddresses.factory,
      factoryData: createFactoryData()
    })
    if (staker === null) throw new Error("Anvil has a Slice Staker.")
    await expect(
      assertSliceWalletFactoryArgs({ client, ...staker })
    ).rejects.toThrow("pinned KernelUUPS factory")
  })

  test("routes a proof's deployment through the chain's Slice Staker", () => {
    const factoryData = createFactoryData()
    for (const [chainId, staker] of [
      [anvil.id, "0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929"],
      // Base's, deployed by Slice on 2026-11-12.
      [8453, "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff"]
    ] as const) {
      const operation = getSliceWalletUserOperationFactoryArgs({
        chainId,
        factory: sliceWalletKernelAddresses.factory,
        factoryData
      })
      if (operation === null) throw new Error("Expected a Slice Staker.")
      expect(operation.factory).toBe(staker)
      expect(decodeKernelStakerFactoryArgs({ ...operation, staker })).toEqual({
        factory: sliceWalletKernelAddresses.factory,
        factoryData
      })
      expect(
        decodeKernelStakerFactoryArgs({
          factory: sliceWalletKernelAddresses.factory,
          factoryData,
          staker
        })
      ).toBeNull()
    }
  })

  test("names no UserOperation deployment where the chain has no Slice Staker", async () => {
    await withUndeployedSliceFactories(8453, () =>
      expect(
        getSliceWalletUserOperationFactoryArgs({
          chainId: 8453,
          factory: sliceWalletKernelAddresses.factory,
          factoryData: createFactoryData()
        })
      ).toBeNull()
    )
  })
})
