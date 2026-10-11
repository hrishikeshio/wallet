import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  createWalletClient,
  custom,
  decodeAbiParameters,
  encodeAbiParameters,
  encodeFunctionData,
  erc20Abi,
  type Hex,
  pad
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { encodeKernelCalls } from "../kernel/execution"
import { encodeSliceWalletWebAuthnAssertion } from "../p256"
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
  adaptSliceWalletReplayableSignature,
  combineSliceWalletRotationGas,
  getSliceWalletReplayableOperationHash,
  getSliceWalletRotationGroup,
  groupSliceWalletRotationChains,
  prepareSliceWalletReplayableOperationGroups,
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
    publicKey: `0x04${"11".repeat(64)}`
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

describe("rotation groups", () => {
  test("Ethereum signs apart; every rollup shares one operation", () => {
    expect(
      groupSliceWalletRotationChains([1, 10, 8453, 42_161, 7_777_777])
    ).toEqual([
      { chainIds: [1], group: "l1" },
      { chainIds: [10, 8453, 42_161, 7_777_777], group: "rollup" }
    ])
    expect(getSliceWalletRotationGroup(31_337)).toBe("development")
  })

  test("never prepares one change for development and production chains", () => {
    expect(() =>
      prepareSliceWalletReplayableOperationGroups({
        account,
        callData: "0xe9ae5c53",
        chainGas: [
          { chainId: 31_337, gas: gas(1n) },
          { chainId: 8453, gas: gas(1n) }
        ],
        nonce: getKernelReplayableRootNonceKey() << 64n
      })
    ).toThrow(/development and production/)
  })

  test("a group's gas is the highest each chain needs", () => {
    expect(
      combineSliceWalletRotationGas([
        gas(1n),
        { ...gas(2n), verificationGasLimit: 1n }
      ])
    ).toEqual({ ...gas(2n), verificationGasLimit: 3_000_000n })
  })

  test("one hash per group, the same for every chain of it", () => {
    const nonce = getKernelReplayableRootNonceKey() << 64n
    const groups = prepareSliceWalletReplayableOperationGroups({
      account,
      callData: "0xe9ae5c53",
      chainGas: [
        { chainId: 1, gas: gas(100n) },
        { chainId: 10, gas: gas(1n) },
        { chainId: 8453, gas: gas(3n) },
        { chainId: 42_161, gas: gas(2n) }
      ],
      nonce
    })
    expect(groups.map(({ chainIds }) => chainIds)).toEqual([
      [1],
      [10, 8453, 42_161]
    ])
    const rollup = groups[1]
    expect(rollup?.userOperation).toMatchObject(gas(3n))
    expect(rollup?.hash).toBe(
      getKernelChainAgnosticUserOperationHash({
        entryPointAddress: kernelEntryPoint.address,
        userOperation: toSliceWalletReplayableViemUserOperation(
          rollup?.userOperation as SliceWalletReplayableUserOperation
        )
      })
    )
    expect(groups[0]?.hash).not.toBe(rollup?.hash)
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

describe("passkey signatures across chains", () => {
  const assertion = encodeSliceWalletWebAuthnAssertion({
    authenticatorData: "0x0102",
    clientDataJSON: '{"type":"webauthn.get"}',
    r: 1n,
    responseTypeLocation: 1n,
    s: 2n,
    usePrecompiled: true
  })
  const precompile = (signature: Hex) =>
    decodeAbiParameters(
      [
        { type: "bytes" },
        { type: "string" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "bool" }
      ],
      signature
    )[5]

  test("re-encodes a root assertion for each chain's verifier", () => {
    expect(
      precompile(
        adaptSliceWalletReplayableSignature({
          chainId: 31_337,
          signature: assertion
        })
      )
    ).toBe(false)
    expect(
      precompile(
        adaptSliceWalletReplayableSignature({
          chainId: 8453,
          signature: assertion
        })
      )
    ).toBe(true)
  })

  test("re-encodes a permission's WebAuthn signer part only", () => {
    const envelope = encodeAbiParameters(
      [{ type: "bytes[]" }],
      [["0x", assertion]]
    )
    const [parts] = decodeAbiParameters(
      [{ type: "bytes[]" }],
      adaptSliceWalletReplayableSignature({
        chainId: 31_337,
        signature: envelope
      })
    )
    expect(parts[0]).toBe("0x")
    expect(precompile(parts[1] as Hex)).toBe(false)
    const ecdsa = encodeAbiParameters(
      [{ type: "bytes[]" }],
      [["0x", "0x", pad("0x1b", { size: 65 })]]
    )
    expect(
      adaptSliceWalletReplayableSignature({ chainId: 31_337, signature: ecdsa })
    ).toBe(ecdsa)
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
        publicKey: `0x04${"22".repeat(64)}`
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
    const [group] = prepareSliceWalletReplayableOperationGroups({
      account,
      callData: encodeKernelCalls([
        {
          data: "0x01",
          to: "0x3333333333333333333333333333333333333333",
          value: 0n
        }
      ]),
      chainGas: [{ chainId: 8453, gas: gas(1n) }],
      nonce: getKernelReplayableRootNonceKey() << 64n
    })
    if (group === undefined) throw new Error("Missing operation group.")
    const operation = { ...group.userOperation, signature: "0x01" as const }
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
