import { type Hex, hexToBytes, toHex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import { createSliceWalletRegisteredKernelAccount } from "../rootValidator"
import type {
  CreateSliceWalletCeremonyKernelAccountParameters,
  SliceWalletRootSignatureRequest
} from "../types"
import { createSliceWalletCeremonyRootSigner } from "./rootSignerClient"
import { isWholeByteHex, isWholeByteTypedData } from "./validation"

/**
 * The bytes of a message given as bytes, decoded once: the ceremony is shown
 * these bytes and the envelope wraps these bytes, never two readings of one
 * string. Hex with an odd number of digits has no bytes to read.
 */
const readMessageBytes = (raw: Hex | Uint8Array) => {
  if (typeof raw !== "string") return raw
  if (!isWholeByteHex(raw)) {
    throw new Error(
      "The message to sign must be hex with an even number of digits."
    )
  }
  return hexToBytes(raw)
}

export const createSliceWalletCeremonyKernelAccount = async ({
  address,
  afterBlock,
  ceremonyBroker,
  ceremonyMode = "popup",
  chainId,
  client,
  credential,
  document,
  factoryVersion,
  index,
  initConfig,
  prepareRootRequest,
  readManagementOffer,
  signGrantRevocationProofs,
  surfaceCache,
  window
}: CreateSliceWalletCeremonyKernelAccountParameters) => {
  if (address === undefined) {
    throw new Error("A registry-backed ceremony account requires an address.")
  }
  // What the pending signature wraps: the ceremony shows it, not the Kernel
  // envelope the passkey signs.
  let pendingSource: NonNullable<
    Extract<
      SliceWalletRootSignatureRequest,
      { purpose: "typed_data" }
    >["source"]
  > | null = null
  const ceremonySigner = createSliceWalletCeremonyRootSigner({
    account: address,
    ...(afterBlock === undefined ? {} : { afterBlock }),
    ceremonyBroker,
    ceremonyMode,
    chainId,
    document,
    prepareRequest: prepareRootRequest,
    ...(readManagementOffer === undefined ? {} : { readManagementOffer }),
    ...(signGrantRevocationProofs === undefined
      ? {}
      : { signGrantRevocationProofs }),
    ...(surfaceCache === undefined ? {} : { surfaceCache }),
    window
  })
  const account = await createSliceWalletRegisteredKernelAccount({
    address,
    chainId,
    client,
    credential,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    ...(index === undefined ? {} : { index }),
    ...(initConfig === undefined ? {} : { initConfig }),
    rootSigner: (hash, purpose, request) => {
      const requestWithSource =
        request?.purpose === "typed_data" && pendingSource !== null
          ? { ...request, source: pendingSource }
          : request
      return ceremonySigner(hash, purpose, requestWithSource)
    }
  })
  const signMessage: typeof account.signMessage = async (parameters) => {
    if (pendingSource !== null) {
      throw new Error("A Slice Wallet root ceremony is already pending.")
    }
    const message =
      typeof parameters.message === "string"
        ? parameters.message
        : { raw: readMessageBytes(parameters.message.raw) }
    pendingSource =
      typeof message === "string"
        ? { message, messageFormat: "text", purpose: "message" }
        : {
            message: toHex(message.raw),
            messageFormat: "hex",
            purpose: "message"
          }
    try {
      // The Kernel account has the ceremony sign its PersonalSign envelope of
      // the message, then adds the root prefix and, before deployment, the
      // ERC-6492 wrapper. The account accepts no signature over the message
      // hash itself.
      return await account.signMessage({ message })
    } finally {
      pendingSource = null
    }
  }

  const signTypedData: typeof account.signTypedData = async (parameters) => {
    if (pendingSource !== null) {
      throw new Error("A Slice Wallet root ceremony is already pending.")
    }
    const typedDataJson = JSON.stringify(parameters, (_key, value) =>
      typeof value === "bigint" ? value.toString() : value
    )
    if (
      !isWholeByteTypedData(
        JSON.parse(typedDataJson) as SliceWalletProtocolValue
      )
    ) {
      throw new Error(
        "Typed data bytes must have an even number of hex digits."
      )
    }
    pendingSource = { purpose: "application_typed_data", typedDataJson }
    try {
      return await account.signTypedData(parameters)
    } finally {
      pendingSource = null
    }
  }

  return { ...account, signMessage, signTypedData }
}
