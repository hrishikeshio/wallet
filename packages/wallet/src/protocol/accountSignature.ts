import { erc6492BootstrapFactoryAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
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
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData,
  readSliceWalletDeviceApprovalInstall
} from "./devicePermission"
import { kernelFactoryAbi, kernelInstallByApprovalAbi } from "./kernel/abi"
import {
  compressKernelErc6492BootstrapCalldata,
  decompressKernelErc6492BootstrapCalldata
} from "./kernel/calldataCompression"
import { kernelValidationType } from "./kernel/constants"
import { predictKernelAddress } from "./kernel/factory"
import { getKernelPermissionInstalls } from "./kernel/permission"
import { readKernelTypedDataSignTail } from "./kernel/typedDataSign"
import type { SliceWalletRegisteredRootCredential } from "./types/account"
import type {
  SliceWalletAccountSignature,
  SliceWalletDeviceSignInProof
} from "./types/device"
import type { SliceKernelInstall } from "./types/kernel"
import { splitSliceWalletWeightedApprovals } from "./weightedApproval"
import { decodeSliceWalletPasskeyApproval } from "./weightedRoot"

/** ERC-6492: a signature that ends with these bytes carries a preparation. */
const erc6492Suffix =
  "0x6492649264926492649264926492649264926492649264926492649264926492" as const

const erc6492AbiParameters = [
  { name: "target", type: "address" },
  { name: "preparation", type: "bytes" },
  { name: "signature", type: "bytes" }
] as const

/** The first byte of a Kernel ERC-1271 signature: the validation it asks for. */
const rootSignatureType = numberToHex(kernelValidationType.root, { size: 1 })
const permissionSignatureType = numberToHex(kernelValidationType.permission, {
  size: 1
})

const deployAndCallSelector = toFunctionSelector(
  getAbiItem({ abi: erc6492BootstrapFactoryAbi, name: "deployAndCall" })
)

type AccountCreation = {
  index: bigint
  packages: readonly SliceKernelInstall[]
}

/**
 * The call that hands an account its root's approval of one device passkey:
 * Kernel's `installModule` with a signature, checked without a chain id, at
 * the first nonce of the approval's own install-nonce key. Kernel takes it
 * from any caller: a device's sign-in proof carries it as its preparation,
 * and a relayer sends it to the account as a transaction of its own.
 */
export const encodeSliceWalletDeviceApprovalHandIn = ({
  approvalIndex,
  approvalSignature,
  credential
}: {
  approvalIndex: number
  /** The root's signature of the device's approval. */
  approvalSignature: Hex
  /** The device passkey. */
  credential: SliceWalletRegisteredRootCredential
}): Hex => {
  const permission = getSliceWalletDevicePermissionData(credential)
  return encodeFunctionData({
    abi: kernelInstallByApprovalAbi,
    args: [
      true,
      getSliceWalletDeviceInstallNonceKey({
        approvalIndex,
        permissionId: permission.id
      }) << 64n,
      getKernelPermissionInstalls(permission),
      approvalSignature
    ],
    functionName: "installModule"
  })
}

/**
 * A device passkey's sign-in proof: `signature`, the device's own ERC-1271
 * signature for the account, inside an ERC-6492 wrapper whose preparation
 * hands the account the root's approval of the device (Kernel's
 * `installModule` with a signature, which takes any caller). A verifier runs
 * the preparation in simulation, then asks the account.
 *
 * With `creation`, the helper layout: Slice's bootstrap factory's
 * `deployAndCall` of the account's creation and the hand-in, compressed.
 * Without it, the account layout: the hand-in alone, to the account.
 *
 * It only encodes. `buildSliceWalletDeviceSignInProof` checks what it is
 * given, for a chain.
 */
export const encodeSliceWalletDeviceSignInProof = ({
  account,
  approvalIndex,
  approvalSignature,
  creation,
  credential,
  signature
}: {
  account: Address
  approvalIndex: number
  /** The root's signature of the device's approval. */
  approvalSignature: Hex
  /** KernelFactory's packages and index that create the account. */
  creation?: AccountCreation
  /** The device passkey. */
  credential: SliceWalletRegisteredRootCredential
  /** The device's own signature for the account, out of any wrapper. */
  signature: Hex
}): Hex => {
  const handIn = encodeSliceWalletDeviceApprovalHandIn({
    approvalIndex,
    approvalSignature,
    credential
  })
  const [target, preparation] =
    creation === undefined
      ? [account, handIn]
      : [
          sliceWalletKernelAddresses.erc6492BootstrapFactory,
          compressKernelErc6492BootstrapCalldata(
            encodeFunctionData({
              abi: erc6492BootstrapFactoryAbi,
              args: [creation.packages, creation.index, handIn],
              functionName: "deployAndCall"
            })
          )
        ]
  return concat([
    encodeAbiParameters(erc6492AbiParameters, [target, preparation, signature]),
    erc6492Suffix
  ])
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
 * The root's approval of one device, handed to the account: Kernel's
 * `installModule` with a signature, in its one encoding, checked without a
 * chain id. Null for anything else.
 */
const readHandIn = (call: Hex) => {
  const { args } = decodeFunctionData({
    abi: kernelInstallByApprovalAbi,
    data: call
  })
  const [replayable, installNonce, packages, approvalSignature] = args
  if (
    !replayable ||
    encodeFunctionData({
      abi: kernelInstallByApprovalAbi,
      args,
      functionName: "installModule"
    }) !== call
  )
    return null
  const device = readSliceWalletDeviceApprovalInstall({
    installNonce,
    packages,
    signature: approvalSignature
  })
  return device === null ? null : { ...device, approvalSignature, installNonce }
}

/**
 * What a wrapper's preparation does, when it is one Slice writes:
 * - `creation`: it only creates the account, through KernelFactory or,
 *   compressed, through the bootstrap factory;
 * - `signIn`: it hands the account a device's approval, by itself or,
 *   compressed, through the bootstrap factory after the account's creation.
 */
const readPreparation = (
  account: Address,
  target: Address,
  preparation: Hex
):
  | { kind: "creation" }
  | {
      approval: NonNullable<ReturnType<typeof readHandIn>>
      creation: AccountCreation | null
      kind: "signIn"
    }
  | null => {
  if (isAddressEqual(target, account)) {
    const approval = readHandIn(preparation)
    return approval === null
      ? null
      : { approval, creation: null, kind: "signIn" }
  }
  if (isAddressEqual(target, sliceWalletKernelAddresses.factory))
    return readCreation(account, preparation) === null
      ? null
      : { kind: "creation" }
  if (
    !isAddressEqual(target, sliceWalletKernelAddresses.erc6492BootstrapFactory)
  )
    return null
  // Only the compressor's own output: one spelling for each call.
  const call = decompressKernelErc6492BootstrapCalldata(preparation)
  if (compressKernelErc6492BootstrapCalldata(call) !== preparation) return null
  if (slice(call, 0, 4) !== deployAndCallSelector)
    return readCreation(account, call) === null ? null : { kind: "creation" }
  const decoded = decodeFunctionData({
    abi: erc6492BootstrapFactoryAbi,
    data: call
  })
  if (decoded.functionName !== "deployAndCall") return null
  const { args } = decoded
  const creation = { index: args[1], packages: args[0] }
  if (
    encodeFunctionData({
      abi: erc6492BootstrapFactoryAbi,
      args,
      functionName: "deployAndCall"
    }) !== call ||
    !createsAccount(account, creation)
  )
    return null
  const approval = readHandIn(args[2])
  return approval === null ? null : { approval, creation, kind: "signIn" }
}

/** The validation a Kernel ERC-1271 signature asks for, from its first byte. */
const readValidation = (signature: Hex) => {
  if (size(signature) === 0) return null
  const type = slice(signature, 0, 1)
  if (type === rootSignatureType) return { kind: "root" as const }
  if (type === permissionSignatureType && size(signature) >= 5)
    return { kind: "device" as const, permissionId: slice(signature, 1, 5) }
  return null
}

type Validation = NonNullable<ReturnType<typeof readValidation>>

/** A signature the account checks as it stands: nothing is handed in first. */
const withoutProof = (
  validation: Validation,
  signature: Hex
): SliceWalletAccountSignature =>
  validation.kind === "root"
    ? { kind: "root", signature }
    : { ...validation, proof: null, signature }

/**
 * Which of a Slice account's passkeys a signature is checked against, read
 * from the signature alone, for a verifier that must know (one that refuses
 * a removed passkey, say). It reads no chain. It answers:
 *
 * - `root`, for a root signature (`0x00 ‖ …`), bare or in an ERC-6492
 *   wrapper whose preparation only creates the account: KernelFactory's
 *   `deploy`, or the same call compressed through Slice's bootstrap factory.
 * - `device` with `proof` null, for a permission's signature
 *   (`0x02 ‖ permission id ‖ …`), bare or in such a wrapper: a device the
 *   account must already hold, since only a device passkey's permission
 *   signs messages for a Slice account.
 * - `device` with a `proof`, for a device's sign-in proof
 *   (`encodeSliceWalletDeviceSignInProof`) in one of its two layouts: the
 *   preparation hands the account one device permission's approval, at the
 *   first nonce of one of that permission's own approval keys, and the
 *   signature inside is under that same permission's id.
 * - null for anything else, which a verifier refuses.
 *
 * Every part is taken in its one encoding only, so a signature has one
 * reading here, the one Kernel and an ERC-6492 validator give it. A wrapper
 * inside a wrapper is refused: Kernel would open it too.
 *
 * The answer says what the bytes name, not that the signature is valid. A
 * verifier checks it on the chain as before, and matches `permissionId`
 * against the passkeys it knows for the account: where the account already
 * holds the device, Kernel accepts the signature without running the
 * preparation, so the `proof` beside it was checked by no one.
 */
export const parseSliceWalletAccountSignature = ({
  account,
  signature
}: {
  /** The account the signature is checked for. */
  account: Address
  /** The signature as it arrived. */
  signature?: unknown
}): SliceWalletAccountSignature | null => {
  if (
    typeof signature !== "string" ||
    !isHex(signature, { strict: true }) ||
    signature.length % 2 !== 0
  )
    return null
  try {
    const given = signature.toLowerCase() as Hex
    // 65 bytes is a key's own ECDSA signature, never Kernel's: a passkey's
    // assertion alone is several times that. Its first byte says nothing.
    if (size(given) === 65) return null
    if (!endsWithErc6492Suffix(given)) {
      const validation = readValidation(given)
      return validation === null ? null : withoutProof(validation, given)
    }
    const wrapper = slice(given, 0, size(given) - 32)
    const [target, preparation, inner] = decodeAbiParameters(
      erc6492AbiParameters,
      wrapper
    )
    if (
      encodeAbiParameters(erc6492AbiParameters, [
        target,
        preparation,
        inner
      ]) !== wrapper ||
      endsWithErc6492Suffix(inner)
    )
      return null
    const validation = readValidation(inner)
    const prepared = readPreparation(account, target, preparation)
    if (validation === null || prepared === null) return null
    if (prepared.kind === "creation") return withoutProof(validation, inner)
    const { approval, creation } = prepared
    if (
      validation.kind !== "device" ||
      validation.permissionId !== approval.permissionId.toLowerCase()
    )
      return null
    const carried = {
      approvalIndex: approval.approvalIndex,
      approvalSignature: approval.approvalSignature,
      credential: approval.credential,
      installNonce: approval.installNonce
    }
    const proof: SliceWalletDeviceSignInProof =
      creation === null
        ? { ...carried, layout: "account" }
        : { ...carried, creation, layout: "helper" }
    return { ...validation, proof, signature: inner }
  } catch {
    // Bytes that decode as none of the above name no passkey.
    return null
  }
}

/**
 * The passkeys a root signature's approvals name, as compressed keys, in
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
      try {
        keys.add(
          decodeSliceWalletPasskeyApproval(
            approval
          ).publicKey.toLowerCase() as Hex
        )
      } catch {
        // Another kind of key: no passkey of the account.
      }
    }
  }
  return [...keys]
}
