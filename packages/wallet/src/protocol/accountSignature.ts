import { erc6492BootstrapFactoryAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  getAbiItem,
  type Hex,
  isAddressEqual,
  isHex,
  numberToHex,
  size,
  slice,
  toFunctionSelector
} from "viem"
import { sliceWalletKernelAddresses } from "./constants"
import { kernelFactoryAbi } from "./kernel/abi"
import {
  compressKernelErc6492BootstrapCalldata,
  decompressKernelErc6492BootstrapCalldata
} from "./kernel/calldataCompression"
import { kernelValidationType } from "./kernel/constants"
import { predictKernelAddress } from "./kernel/factory"
import { readKernelTypedDataSignTail } from "./kernel/typedDataSign"
import { readSliceWalletOwnerKey } from "./ownerKey"
import type { SliceKernelInstall } from "./types/kernel"
import { splitSliceWalletWeightedApprovals } from "./weightedApproval"
import {
  decodeSliceWalletPasskeyApproval,
  decodeSliceWalletRootApproval
} from "./weightedRoot"

/** ERC-6492: a signature that ends with these bytes carries a preparation. */
const erc6492Suffix =
  "0x6492649264926492649264926492649264926492649264926492649264926492" as const

const erc6492AbiParameters = [
  { name: "target", type: "address" },
  { name: "preparation", type: "bytes" },
  { name: "signature", type: "bytes" }
] as const

/** The first byte of a Kernel ERC-1271 signature the account's root checks. */
const rootSignatureType = numberToHex(kernelValidationType.root, { size: 1 })

const deployAndCallSelector = toFunctionSelector(
  getAbiItem({ abi: erc6492BootstrapFactoryAbi, name: "deployAndCall" })
)

type AccountCreation = {
  index: bigint
  packages: readonly SliceKernelInstall[]
}

const endsWithErc6492Suffix = (signature: Hex) =>
  size(signature) >= 32 && signature.endsWith(erc6492Suffix.slice(2))

/** Whether KernelFactory creates `account` from these packages at this index. */
const createsAccount = (
  account: Address,
  { index, packages }: AccountCreation
) =>
  isAddressEqual(
    predictKernelAddress({
      factory: sliceWalletKernelAddresses.factory,
      implementation: sliceWalletKernelAddresses.implementation,
      nonce: index,
      packages
    }),
    account
  )

/** KernelFactory's `deploy` of `account`, in its one encoding, or null. */
const readCreation = (account: Address, call: Hex) => {
  const { args, functionName } = decodeFunctionData({
    abi: kernelFactoryAbi,
    data: call
  })
  if (
    functionName !== "deploy" ||
    encodeFunctionData({ abi: kernelFactoryAbi, args, functionName }) !== call
  )
    return null
  const creation = { index: args[1], packages: args[0] }
  return createsAccount(account, creation) ? creation : null
}

/**
 * Whether a wrapper's preparation only creates `account`, as Slice writes
 * one: KernelFactory's `deploy`, or the same call compressed through
 * Slice's bootstrap factory.
 */
const onlyCreates = (account: Address, target: Address, preparation: Hex) => {
  if (isAddressEqual(target, sliceWalletKernelAddresses.factory))
    return readCreation(account, preparation) !== null
  if (
    !isAddressEqual(target, sliceWalletKernelAddresses.erc6492BootstrapFactory)
  )
    return false
  // Only the compressor's own output: one spelling for each call.
  const call = decompressKernelErc6492BootstrapCalldata(preparation)
  if (compressKernelErc6492BootstrapCalldata(call) !== preparation) return false
  return (
    slice(call, 0, 4) !== deployAndCallSelector &&
    readCreation(account, call) !== null
  )
}

/** Whether a Kernel ERC-1271 signature asks for the account's root. */
const isRootSignature = (signature: Hex) =>
  size(signature) > 0 && slice(signature, 0, 1) === rootSignatureType

/**
 * A Slice account's root signature, read from the signature alone, for a
 * verifier that must know which passkeys it names before it asks a chain
 * (one that refuses a removed passkey, say). It reads no chain, and answers
 * the account's own signature (`0x00 ‖ …`), bare or out of an ERC-6492
 * wrapper whose preparation only creates the account: KernelFactory's
 * `deploy`, or the same call compressed through Slice's bootstrap factory.
 * Null for anything else, which a verifier refuses: a permission's
 * signature, a wrapper that does anything but create the account, a
 * wrapper inside a wrapper (Kernel would open it too).
 *
 * Every part is taken in its one encoding only, so a signature has one
 * reading here, the one Kernel and an ERC-6492 validator give it. The
 * answer says what the bytes are, not that the signature is valid: a
 * verifier checks it on the chain as before
 * (`readSliceWalletRootSignaturePasskeys` names its passkeys).
 */
export const parseSliceWalletAccountSignature = ({
  account,
  signature
}: {
  /** The account the signature is checked for. */
  account: Address
  /** The signature as it arrived. */
  signature?: unknown
}): Hex | null => {
  if (
    typeof signature !== "string" ||
    !isHex(signature, { strict: true }) ||
    signature.length % 2 !== 0
  )
    return null
  try {
    const given = signature.toLowerCase() as Hex
    // 65 bytes is a key's own ECDSA signature, never Kernel's: a passkey's
    // approval alone is longer. Its first byte says nothing.
    if (size(given) === 65) return null
    if (!endsWithErc6492Suffix(given))
      return isRootSignature(given) ? given : null
    const wrapper = slice(given, 0, size(given) - 32)
    const [target, preparation, inner] = decodeAbiParameters(
      erc6492AbiParameters,
      wrapper
    )
    return encodeAbiParameters(erc6492AbiParameters, [
      target,
      preparation,
      inner
    ]) === wrapper &&
      !endsWithErc6492Suffix(inner) &&
      isRootSignature(inner) &&
      onlyCreates(account, target, preparation)
      ? inner
      : null
  } catch {
    // Bytes that decode as none of the above name no passkey.
    return null
  }
}

/**
 * The passkeys a root signature's approvals name, as uncompressed P-256
 * keys (`0x04 ‖ x ‖ y`): a device's, from its composite approval, or a plain
 * passkey's, in
 * either layout Kernel takes for a message: with a `TypedDataSign` tail, or
 * without one (`PersonalSign`). `signature` is the account's own, out of any
 * ERC-6492 wrapper (`parseSliceWalletAccountSignature`).
 *
 * It checks nothing: a key named here is only one the account's root would
 * check, so a verifier can refuse a passkey it knows was removed before the
 * chain answers. Empty for anything else.
 */
export const readSliceWalletRootSignaturePasskeys = (signature: Hex): Hex[] => {
  const keys = new Set<Hex>()
  const tail = readKernelTypedDataSignTail(signature)
  for (const candidate of tail === null
    ? [signature]
    : [signature, tail.signature]) {
    if (size(candidate) < 2 || slice(candidate, 0, 1) !== rootSignatureType)
      continue
    let approvals: Hex[]
    try {
      approvals = splitSliceWalletWeightedApprovals(slice(candidate, 1))
    } catch {
      continue
    }
    for (const approval of approvals) {
      const passkey = readApprovalPasskey(approval)
      if (passkey !== null) keys.add(passkey.toLowerCase() as Hex)
    }
  }
  return [...keys]
}

/** The passkey an approval names: a device's or a plain passkey's, or none. */
const readApprovalPasskey = (approval: Hex): Hex | null => {
  try {
    return readSliceWalletOwnerKey(
      decodeSliceWalletRootApproval(approval).publicKey
    ).passkey
  } catch {
    // Not a device's approval.
  }
  try {
    return decodeSliceWalletPasskeyApproval(approval).publicKey
  } catch {
    // Another kind of key: no passkey of the account.
    return null
  }
}
