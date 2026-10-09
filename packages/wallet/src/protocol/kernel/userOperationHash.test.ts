import { describe, expect, test } from "bun:test"
import {
  concat,
  encodeAbiParameters,
  type Hex,
  hexToNumber,
  keccak256,
  numberToHex,
  pad,
  size,
  slice,
  stringToHex
} from "viem"
import {
  entryPoint09Address,
  getUserOperationHash,
  toPackedUserOperation,
  type UserOperation
} from "viem/account-abstraction"
import {
  decodeKernelNonce,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey,
  getKernelValidatorNonceKey,
  isKernelReplayableValidationMode,
  splitKernelNonce
} from "./nonce"
import {
  getKernelChainAgnosticUserOperationHash,
  getKernelUserOperationSigningHash
} from "./userOperationHash"

const sender = "0x1111111111111111111111111111111111111111"

const operation = (nonce: bigint): UserOperation<"0.9"> => ({
  callData: "0xe9ae5c53",
  callGasLimit: 700_000n,
  maxFeePerGas: 2_000_000_000n,
  maxPriorityFeePerGas: 1_000_000n,
  nonce,
  preVerificationGas: 150_000n,
  sender,
  signature: "0x",
  verificationGasLimit: 3_000_000n
})

/**
 * EntryPoint v0.9's `paymasterDataKeccak`: a trailing paymaster signature
 * (`sig ‖ uint16 length ‖ PAYMASTER_SIG_MAGIC`) is cut before hashing and
 * only the magic kept.
 */
const paymasterSignatureMagic = "0x22e325a297439656"
const paymasterDataKeccak = (data: Hex) => {
  const length = size(data)
  if (
    length < 52 + 10 ||
    slice(data, length - 8).toLowerCase() !== paymasterSignatureMagic
  )
    return keccak256(data)
  const signatureLength = hexToNumber(slice(data, length - 10, length - 8))
  return keccak256(
    concat([
      slice(data, 0, length - signatureLength - 10),
      paymasterSignatureMagic
    ])
  )
}

/**
 * Kernel c960b42's `Lib4337.chainAgnosticUserOpHash`, transcribed:
 * `_hashTypedDataSansChainId(ep, UserOperationLib.hash(userOp, 0))`.
 */
const kernelChainAgnosticHash = (userOperation: UserOperation<"0.9">) => {
  // keccak256("EIP712Domain(string name,string version,address verifyingContract)")
  const domainTypeHashSansChainId =
    "0x91ab3d17e3a50a9d89e63fd30b92be7f5336b03b287bb946787a83a9d62a2766"
  expect(
    keccak256(
      stringToHex(
        "EIP712Domain(string name,string version,address verifyingContract)"
      )
    )
  ).toBe(domainTypeHashSansChainId)
  const domainSeparator = keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "address" }
      ],
      [
        domainTypeHashSansChainId,
        keccak256(stringToHex("ERC4337")),
        keccak256(stringToHex("1")),
        entryPoint09Address
      ]
    )
  )
  // The full packed operation, as EntryPoint receives it.
  const packed = toPackedUserOperation(userOperation)
  const structHash = keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "address" },
        { type: "uint256" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "uint256" },
        { type: "bytes32" },
        { type: "bytes32" }
      ],
      [
        keccak256(
          stringToHex(
            "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
          )
        ),
        packed.sender,
        packed.nonce,
        keccak256(packed.initCode),
        keccak256(packed.callData),
        packed.accountGasLimits,
        packed.preVerificationGas,
        packed.gasFees,
        paymasterDataKeccak(packed.paymasterAndData)
      ]
    )
  )
  return keccak256(concat(["0x1901", domainSeparator, structHash]))
}

describe("Kernel replayable nonce keys", () => {
  test("the root's replayable key sets mode 0x40 on root validation", () => {
    const key = getKernelReplayableRootNonceKey()
    expect(numberToHex(key, { size: 24 })).toBe(
      `0x40${"00".repeat(23)}` as const
    )
    expect(key).not.toBe(getKernelRootNonceKey())
    const nonce = (key << 64n) | 3n
    expect(decodeKernelNonce(nonce)).toMatchObject({
      sequence: 3n,
      validationMode: 0x40,
      validationType: 0
    })
    expect(splitKernelNonce(nonce)).toEqual({ key, sequence: 3n })
  })

  test("a permission's replayable key keeps its id and adds the mode bit", () => {
    const permissionId = "0x12345678"
    const normal = getKernelPermissionNonceKey({ permissionId })
    const replayable = getKernelPermissionNonceKey({
      permissionId,
      replayable: true
    })
    expect(replayable - normal).toBe(0x40n << 184n)
    expect(decodeKernelNonce(replayable << 64n)).toMatchObject({
      permissionId,
      validationMode: 0x40,
      validationType: 2
    })
    // Enable and replayable combine as Kernel's 0x48.
    expect(
      decodeKernelNonce(
        getKernelPermissionNonceKey({
          enable: true,
          permissionId,
          replayable: true
        }) << 64n
      ).validationMode
    ).toBe(0x48)
    expect(
      decodeKernelNonce(
        getKernelValidatorNonceKey({
          replayable: true,
          validator: sender
        }) << 64n
      ).validationMode
    ).toBe(0x40)
  })

  test("only the 0x40 bit marks a mode replayable", () => {
    expect(isKernelReplayableValidationMode(0x40)).toBe(true)
    expect(isKernelReplayableValidationMode(0x48)).toBe(true)
    expect(isKernelReplayableValidationMode(0x00)).toBe(false)
    expect(isKernelReplayableValidationMode(0x08)).toBe(false)
    // 0x04 replays only an enable signature, never the operation's.
    expect(isKernelReplayableValidationMode(0x0c)).toBe(false)
  })
})

describe("Kernel chain-agnostic UserOperation hash", () => {
  const userOperation = operation(getKernelReplayableRootNonceKey() << 64n)

  test("matches Kernel's transcription and leaves the chain out", () => {
    const hash = getKernelChainAgnosticUserOperationHash({
      entryPointAddress: entryPoint09Address,
      userOperation
    })
    expect(hash).toBe(kernelChainAgnosticHash(userOperation))
    for (const chainId of [1, 10, 8453, 42_161]) {
      expect(
        getUserOperationHash({
          chainId,
          entryPointAddress: entryPoint09Address,
          entryPointVersion: "0.9",
          userOperation
        })
      ).not.toBe(hash)
    }
  })

  test("covers every field but the signature and a paymaster's own signature", () => {
    const hash = getKernelChainAgnosticUserOperationHash({
      entryPointAddress: entryPoint09Address,
      userOperation
    })
    expect(
      getKernelChainAgnosticUserOperationHash({
        entryPointAddress: entryPoint09Address,
        userOperation: { ...userOperation, signature: "0x1234" }
      })
    ).toBe(hash)
    expect(
      getKernelChainAgnosticUserOperationHash({
        entryPointAddress: entryPoint09Address,
        userOperation: { ...userOperation, maxFeePerGas: 2_000_000_001n }
      })
    ).not.toBe(hash)
    const paymaster = {
      ...userOperation,
      paymaster: "0x2222222222222222222222222222222222222222",
      paymasterData: "0xabcd",
      paymasterPostOpGasLimit: 50_000n,
      paymasterVerificationGasLimit: 100_000n
    } as const
    const sponsored = getKernelChainAgnosticUserOperationHash({
      entryPointAddress: entryPoint09Address,
      userOperation: paymaster
    })
    expect(sponsored).not.toBe(hash)
    // EntryPoint v0.9's paymaster signature suffix is outside the hash: a
    // per-chain paymaster signature leaves the user's hash as it is.
    const signedBy = (byte: `0x${string}`) =>
      getKernelChainAgnosticUserOperationHash({
        entryPointAddress: entryPoint09Address,
        userOperation: {
          ...paymaster,
          paymasterSignature: pad(byte, { size: 65 })
        }
      })
    expect(signedBy("0x99")).toBe(signedBy("0x42"))
    expect(signedBy("0x99")).toBe(
      kernelChainAgnosticHash({
        ...paymaster,
        paymasterSignature: pad("0x01", { size: 65 })
      })
    )
    expect(size(sponsored)).toBe(32)
  })

  test("signing hashes follow the nonce's mode", () => {
    expect(
      getKernelUserOperationSigningHash({
        chainId: 8453,
        entryPointAddress: entryPoint09Address,
        userOperation
      })
    ).toBe(kernelChainAgnosticHash(userOperation))
    const chainBound = operation(0n)
    expect(
      getKernelUserOperationSigningHash({
        chainId: 8453,
        entryPointAddress: entryPoint09Address,
        userOperation: chainBound
      })
    ).toBe(
      getUserOperationHash({
        chainId: 8453,
        entryPointAddress: entryPoint09Address,
        entryPointVersion: "0.9",
        userOperation: chainBound
      })
    )
  })
})
