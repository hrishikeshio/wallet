import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  encodeFunctionData,
  type Hex,
  http
} from "viem"
import { anvil } from "viem/chains"
import { encodeSliceWalletRootValidatorData } from "./accountPrediction"
import { sliceWalletKernelAddresses } from "./constants"
import {
  assertSliceWalletFactoryArgs,
  getSliceWalletUserOperationFactoryArgs
} from "./factoryValidation"
import { decodeKernelStakerFactoryArgs } from "./kernel/factory"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians
} from "./recovery"
import { withUndeployedSliceFactories } from "./test/undeployedSliceFactories"
import type { SliceWalletRegisteredRootCredential } from "./types/account"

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
  publicKey: `0x04${"11".repeat(32)}${"33".repeat(32)}`
} as const satisfies SliceWalletRegisteredRootCredential
const client = createPublicClient({
  chain: anvil,
  transport: http("http://127.0.0.1:8545")
})
const recoverySigner =
  "0x0000000000000000000000000000000000000001" satisfies Address
const recoveryGuardians = createSliceWalletRecoveryKeyGuardians(recoverySigner)
const recovery = await buildRecoveryPermissionInitConfig({ recoveryGuardians })
const rootInstall = {
  internalData: "0x" as Hex,
  module: sliceWalletKernelAddresses.webAuthnRootValidator,
  moduleData: encodeSliceWalletRootValidatorData(credential),
  moduleType: 1n
}

const createFactoryData = ({
  accountIndex = 0,
  recoveryInstalls = recovery.initConfig.length,
  rootModule = sliceWalletKernelAddresses.webAuthnRootValidator
}: {
  accountIndex?: number
  recoveryInstalls?: number
  rootModule?: Address
} = {}) =>
  encodeFunctionData({
    abi: kernelFactoryAbi,
    args: [
      [
        { ...rootInstall, module: rootModule },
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
      expect(result).toMatchObject({
        accountIndex,
        credentialIdHash: credential.credentialIdHash,
        publicKey: credential.publicKey,
        recoveryGuardians,
        recoveryPermissionId: recovery.permissionId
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
      credentialIdHash: credential.credentialIdHash,
      initConfig: [],
      publicKey: credential.publicKey,
      recoveryGuardians: null,
      recoveryPermissionId: null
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
