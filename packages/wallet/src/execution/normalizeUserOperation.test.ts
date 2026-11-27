import { expect, test } from "bun:test"
import {
  formatUserOperationRequest,
  getUserOperationHash,
  type UserOperation
} from "viem/account-abstraction"
import { parseSliceWalletUnsignedUserOperation } from "../frame/protocol"
import {
  normalizeSliceWalletUserOperation,
  sliceWalletEntryPoint
} from "../protocol/index"
import { toSliceWalletUnsignedUserOperation } from "../rootValidator"
import { checkoutCeremonyFixture } from "./test/checkoutCeremonyFixture"

test.each([false, true])(
  "normalizes empty paymaster estimates without changing signed fields (factory: %s)",
  (undeployed) => {
    const { userOperation } = checkoutCeremonyFixture()
    const operation: UserOperation<"0.9"> = {
      ...userOperation,
      nonce: undeployed ? 0n : 1n,
      signature: "0x1234",
      ...(undeployed
        ? { factory: userOperation.sender, factoryData: "0xabcd" as const }
        : {}),
      paymasterData: "0x",
      paymasterPostOpGasLimit: 0n,
      paymasterVerificationGasLimit: 0n
    }
    const normalized = normalizeSliceWalletUserOperation(operation)
    expect(normalized).not.toHaveProperty("paymasterData")
    expect(normalized).not.toHaveProperty("paymasterPostOpGasLimit")
    expect(normalized).not.toHaveProperty("paymasterVerificationGasLimit")
    expect(normalized.callData).toBe(operation.callData)
    expect(normalized.signature).toBe(operation.signature)
    expect(normalized.nonce).toBe(operation.nonce)
    expect(normalized.factory).toBe(operation.factory)
    expect(normalized.factoryData).toBe(operation.factoryData)
    const hash = (op: UserOperation<"0.9">) =>
      getUserOperationHash({
        chainId: 31337,
        entryPointAddress: sliceWalletEntryPoint.address,
        entryPointVersion: sliceWalletEntryPoint.version,
        userOperation: op
      })
    expect(hash(normalized)).toBe(hash(operation))
    const { signature: _signature, ...unsigned } = normalized
    expect(toSliceWalletUnsignedUserOperation(operation)).toEqual(unsigned)
    expect(operation.paymasterPostOpGasLimit).toBe(0n)
  }
)

test("preserves sponsored operations", () => {
  const { userOperation } = checkoutCeremonyFixture()
  const sponsored: UserOperation<"0.9"> = {
    ...userOperation,
    signature: "0x1234",
    paymaster: userOperation.sender,
    paymasterData: "0xabcd",
    paymasterVerificationGasLimit: 10n,
    paymasterPostOpGasLimit: 20n
  }
  expect(normalizeSliceWalletUserOperation(sponsored)).toEqual(sponsored)
})

test("EntryPoint hashes the detached marker consistently across review, frame and submission", () => {
  const { userOperation } = checkoutCeremonyFixture()
  const sponsored = {
    ...userOperation,
    signature: "0x1234",
    paymaster: userOperation.sender,
    paymasterData: "0xabcd",
    paymasterSignature: "0xfafb",
    paymasterVerificationGasLimit: 10n,
    paymasterPostOpGasLimit: 20n
  } satisfies UserOperation<"0.9">
  const review = toSliceWalletUnsignedUserOperation(sponsored)
  const frame = parseSliceWalletUnsignedUserOperation(structuredClone(review))
  const accountSigned = { ...frame, signature: "0x0102" as const }
  const hash = (operation: UserOperation<"0.9">) =>
    getUserOperationHash({
      chainId: 8453,
      entryPointAddress: sliceWalletEntryPoint.address,
      entryPointVersion: "0.9",
      userOperation: operation
    })
  expect(hash(accountSigned)).toBe(hash(sponsored))
  expect(hash({ ...sponsored, paymasterSignature: "0x" })).toBe(hash(sponsored))
  expect(hash({ ...sponsored, paymasterSignature: undefined })).not.toBe(
    hash(sponsored)
  )
  expect(formatUserOperationRequest(accountSigned).paymasterSignature).toBe(
    "0xfafb"
  )
})

test.each([
  { paymasterData: "0x1234" as const },
  { paymasterPostOpGasLimit: 1n },
  { paymasterVerificationGasLimit: 1n }
])("rejects meaningful orphan paymaster fields", (patch) => {
  const { userOperation } = checkoutCeremonyFixture()
  expect(() =>
    normalizeSliceWalletUserOperation({
      ...userOperation,
      signature: "0x",
      ...patch
    })
  ).toThrow("paymaster address")
})
