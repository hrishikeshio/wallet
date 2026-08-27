import { describe, expect, it } from "bun:test"
import {
  parseSliceWalletCheckoutCeremonyApprovedMessage,
  parseSliceWalletCheckoutCeremonyRequest,
  parseSliceWalletCheckoutCeremonyStatusMessage
} from "./checkoutProtocol"

const account = "0x0000000000000000000000000000000000000001" as const
const nonce = `0x${"11".repeat(32)}` as const
const operationHash = `0x${"22".repeat(32)}` as const
const userOperation = {
  callData: "0x1234" as const,
  callGasLimit: 1n,
  maxFeePerGas: 2n,
  maxPriorityFeePerGas: 1n,
  nonce: 3n,
  preVerificationGas: 4n,
  sender: account,
  verificationGasLimit: 5n
}

describe("checkout ceremony protocol", () => {
  it("parses an exact prepared-operation request and permission facts", () => {
    expect(
      parseSliceWalletCheckoutCeremonyRequest({
        account,
        authorization: {
          allowanceUsdMicros: "10000000",
          budgetPeriodSec: 86_400,
          expiresAt: 2_000_000_000,
          remainingUsdMicros: "7500000"
        },
        contextProof: {
          challenge: `0x${"33".repeat(32)}`,
          delegationId: "delegation-1",
          expiresAt: 2_000_000_000,
          proofSignature: "0x1234"
        },
        chainId: 8453,
        nonce,
        simulationSignature: "0x1234",
        type: "slice-wallet:checkout-request",
        userOperation,
        userOperationHash: operationHash,
        version: 1
      })
    ).toMatchObject({
      account,
      chainId: 8453,
      contextProof: { delegationId: "delegation-1" },
      nonce,
      simulationSignature: "0x1234",
      userOperationHash: operationHash
    })
  })

  it("rejects caller metadata and mismatched protocol shapes", () => {
    expect(() =>
      parseSliceWalletCheckoutCeremonyRequest({
        account,
        authorization: {
          allowanceUsdMicros: "10000000",
          expiresAt: 2_000_000_000,
          remainingUsdMicros: "7500000"
        },
        chainId: 8453,
        merchantName: "Untrusted merchant",
        nonce,
        type: "slice-wallet:checkout-request",
        userOperation,
        userOperationHash: operationHash,
        version: 1
      })
    ).toThrow("protocol fields")
  })

  it("binds approvals and lifecycle states to nonce and user-operation hash", () => {
    expect(
      parseSliceWalletCheckoutCeremonyApprovedMessage({
        nonce,
        type: "slice-wallet:checkout-approved",
        userOperationHash: operationHash,
        version: 1
      })
    ).toEqual({
      nonce,
      type: "slice-wallet:checkout-approved",
      userOperationHash: operationHash,
      version: 1
    })
    expect(
      parseSliceWalletCheckoutCeremonyStatusMessage({
        nonce,
        status: "submitting",
        type: "slice-wallet:checkout-status",
        userOperationHash: operationHash,
        version: 1
      }).status
    ).toBe("submitting")
  })
})
