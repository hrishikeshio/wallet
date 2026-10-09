import { type Address, hashTypedData } from "viem"
import {
  getUserOperationHash,
  getUserOperationTypedData,
  type UserOperation
} from "viem/account-abstraction"
import { decodeKernelNonce, isKernelReplayableValidationMode } from "./nonce"

/**
 * Kernel v4's `Lib4337.chainAgnosticUserOpHash` (zerodevapp/kernel c960b42):
 * EntryPoint v0.9's EIP-712 UserOperation hash with the chain id left out of
 * the domain, `EIP712Domain(string name,string version,address
 * verifyingContract)` over the EntryPoint's own name and version. The struct
 * hash is EntryPoint's, so a v0.9 paymaster signature (the suffix after
 * `paymasterData`) stays outside it, as in the chain-bound hash.
 */
export const getKernelChainAgnosticUserOperationHash = ({
  entryPointAddress,
  userOperation
}: {
  entryPointAddress: Address
  userOperation: UserOperation<"0.9">
}) => {
  const { message, primaryType, types } = getUserOperationTypedData({
    // Only the domain carries the chain id, and it is rebuilt without it.
    chainId: 1,
    entryPointAddress,
    userOperation
  })
  return hashTypedData({
    domain: {
      name: "ERC4337",
      verifyingContract: entryPointAddress,
      version: "1"
    },
    message,
    primaryType,
    types
  })
}

/**
 * The hash a Kernel v4 validator checks for this operation: the
 * chain-agnostic hash when the nonce's validation mode is replayable, the
 * EntryPoint's chain-bound hash otherwise.
 */
export const getKernelUserOperationSigningHash = ({
  chainId,
  entryPointAddress,
  userOperation
}: {
  chainId: number
  entryPointAddress: Address
  userOperation: UserOperation<"0.9">
}) =>
  isKernelReplayableValidationMode(
    decodeKernelNonce(userOperation.nonce).validationMode
  )
    ? getKernelChainAgnosticUserOperationHash({
        entryPointAddress,
        userOperation
      })
    : getUserOperationHash({
        chainId,
        entryPointAddress,
        entryPointVersion: "0.9",
        userOperation
      })
