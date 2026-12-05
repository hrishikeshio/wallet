import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  createWalletClient,
  custom,
  encodeFunctionData,
  erc20Abi,
  type Hex,
  pad
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { encodeKernelCalls } from "../kernel/execution"
import {
  getKernelChainAgnosticUserOperationHash,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  kernelEntryPoint
} from "../protocol/kernel"
import type {
  SliceWalletReplayableUserOperation,
  SliceWalletRotationGas
} from "../types/rotation"
import { getSliceWalletAccountCreation } from "./creation"
import {
  getSliceWalletReplayableOperationHash,
  prepareSliceWalletReplayableOperation,
  toSliceWalletReplayableViemUserOperation
} from "./operation"
import {
  createSliceWalletEoaRotationPayer,
  SliceWalletRotationPayerRefusalError
} from "./payers"

const recoveryPermissionId = "0xabcdef01"
const creation = getSliceWalletAccountCreation({
  chainId: 8453,
  credential: {
    credentialIdHash: pad("0x01", { size: 32 }),
    publicKey: `0x04${"11".repeat(96)}`
  },
  index: 0n
})
const account: Address = creation.account
const gas = (scale: bigint): SliceWalletRotationGas => ({
  callGasLimit: 700_000n + scale,
  maxFeePerGas: 1_000_000n * scale,
  maxPriorityFeePerGas: 1_000n * scale,
  preVerificationGas: 150_000n + scale,
  verificationGasLimit: 3_000_000n
})

describe("a replayable operation", () => {
  test("is one operation and one hash for every chain it names", () => {
    const callData = encodeKernelCalls([
      { data: "0x01", to: account, value: 0n }
    ])
    const nonce = getKernelReplayableRootNonceKey() << 64n
    const prepared = prepareSliceWalletReplayableOperation({
      account,
      callData,
      chainIds: [1, 10, 8453],
      gas: gas(1n),
      nonce
    })
    expect(prepared.chainIds).toEqual([1, 10, 8453])
    expect(prepared.userOperation).toEqual({
      ...gas(1n),
      callData,
      nonce,
      sender: account,
      signature: "0x"
    })
    expect(prepared.hash).toBe(
      getKernelChainAgnosticUserOperationHash({
        entryPointAddress: kernelEntryPoint.address,
        userOperation: toSliceWalletReplayableViemUserOperation(
          prepared.userOperation
        )
      })
    )
    // Other gas is another operation, with another hash.
    expect(
      prepareSliceWalletReplayableOperation({
        account,
        callData,
        chainIds: [1],
        gas: gas(2n),
        nonce
      }).hash
    ).not.toBe(prepared.hash)
    // Gas a chain's envelope refuses is refused for it.
    expect(() =>
      prepareSliceWalletReplayableOperation({
        account,
        callData,
        chainIds: [8453],
        gas: { ...gas(1n), maxFeePerGas: 10n ** 18n },
        nonce
      })
    ).toThrow()
  })

  test("refuses chain-bound, enable-mode, deploying or sponsored operations", () => {
    const base = {
      ...gas(1n),
      callData: "0x" as Hex,
      nonce: getKernelReplayableRootNonceKey() << 64n,
      sender: account,
      signature: "0x" as Hex
    }
    expect(() => getSliceWalletReplayableOperationHash(base)).not.toThrow()
    expect(() =>
      getSliceWalletReplayableOperationHash({ ...base, nonce: 0n })
    ).toThrow()
    expect(() =>
      getSliceWalletReplayableOperationHash({
        ...base,
        nonce:
          getKernelPermissionNonceKey({
            enable: true,
            permissionId: recoveryPermissionId,
            replayable: true
          }) << 64n
      })
    ).toThrow()
    expect(() =>
      getSliceWalletReplayableOperationHash({
        ...base,
        factory: creation.factory
      } as SliceWalletReplayableUserOperation)
    ).toThrow()
    expect(() =>
      getSliceWalletReplayableOperationHash({
        ...base,
        paymaster: creation.factory
      } as SliceWalletReplayableUserOperation)
    ).toThrow()
  })
})

describe("a payer's key", () => {
  const signerKey =
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
  const recorded: string[] = []
  const walletClient = createWalletClient({
    account: privateKeyToAccount(signerKey),
    chain: base,
    transport: custom({
      async request({ method }) {
        recorded.push(method)
        throw new Error(`The payer reached the network: ${method}.`)
      }
    })
  })
  const payer = createSliceWalletEoaRotationPayer({
    account,
    chainId: 8453,
    client: createPublicClient({
      chain: base,
      transport: custom({
        async request({ method }) {
          recorded.push(method)
          throw new Error(`The payer reached the network: ${method}.`)
        }
      })
    }),
    walletClient
  })
  const refuses = async <Result>(run: () => Promise<Result>) => {
    recorded.length = 0
    await expect(run()).rejects.toThrow(SliceWalletRotationPayerRefusalError)
    expect(recorded).toEqual([])
  }

  test("deploys only Slice's KernelFactory deploy of its own account", async () => {
    const other = getSliceWalletAccountCreation({
      chainId: 8453,
      credential: {
        credentialIdHash: pad("0x02", { size: 32 }),
        publicKey: `0x04${"22".repeat(96)}`
      },
      index: 0n
    })
    const approve = encodeFunctionData({
      abi: erc20Abi,
      args: [account, 1n],
      functionName: "approve"
    })
    const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as Address
    // A forged factory.
    await refuses(
      () => payer.deploy?.({ ...creation, factory: usdc }) as Promise<void>
    )
    // Another selector at the factory.
    await refuses(
      () =>
        payer.deploy?.({ ...creation, factoryData: approve }) as Promise<void>
    )
    // Another account's deployment, or this account named with it.
    await refuses(() => payer.deploy?.(other) as Promise<void>)
    await refuses(() => payer.deploy?.({ ...other, account }) as Promise<void>)
    // Trailing bytes after the deploy call.
    await refuses(
      () =>
        payer.deploy?.({
          ...creation,
          factoryData: `${creation.factoryData}00`
        }) as Promise<void>
    )
  })

  test("submits only its own account's replayable operation within the envelope", async () => {
    const { userOperation } = prepareSliceWalletReplayableOperation({
      account,
      callData: encodeKernelCalls([
        {
          data: "0x01",
          to: "0x3333333333333333333333333333333333333333",
          value: 0n
        }
      ]),
      chainIds: [8453],
      gas: gas(1n),
      nonce: getKernelReplayableRootNonceKey() << 64n
    })
    const operation = { ...userOperation, signature: "0x01" as const }
    await refuses(() =>
      payer.submit({
        ...operation,
        sender: "0x2222222222222222222222222222222222222222"
      })
    )
    await refuses(() => payer.submit({ ...operation, nonce: 0n }))
    await refuses(() =>
      payer.submit({ ...operation, maxFeePerGas: 10n ** 18n })
    )
  })
})
