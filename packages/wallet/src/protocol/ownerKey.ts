import {
  type Address,
  concat,
  getAddress,
  type Hex,
  hexToBytes,
  keccak256,
  size,
  slice,
  zeroHash
} from "viem"
import {
  encodeSliceWalletCompositeKey,
  getSliceWalletCompositeKeyId
} from "./compositeKey"
import {
  resolveSliceWalletDeploymentProfile,
  sliceWalletCurrentDeploymentProfileId
} from "./kernel/deploymentProfiles"
import { sliceWalletLeanSphincsKeyBytes } from "./leanSphincs"

/*
 * An owner of an account's root is one device: a passkey (its uncompressed
 * P-256 key, 65 bytes) and the leanSPHINCS key derived from it (32 bytes).
 * Its key is the two together, 97 bytes. On chain it is one owner of
 * WeightedValidator, a composite key (`compositeKey.ts`) whose two members
 * must both sign: the passkey under P256KeyVerifier (index 0), then the
 * leanSPHINCS key under the leanSPHINCS verifier (index 1), with no salt
 * (`getSliceWalletOwnerCompositeKey`). Every approval of the owner's then
 * needs both keys. Its id is the low 20 bytes of the keccak of its signer,
 * CompositeKeyVerifier then the composite key (`getSliceWalletOwnerId`).
 */
const passkeyBytes = 65
const ownerKeyBytes = passkeyBytes + sliceWalletLeanSphincsKeyBytes

/** Matches an owner's key: a passkey's, then its leanSPHINCS key. */
export const sliceWalletOwnerKeyPattern = /^0x04[0-9a-fA-F]{192}$/

/**
 * The verifiers an owner signs under in the current deployment profile: its
 * composite key's, and its passkey's and leanSPHINCS key's.
 */
export const sliceWalletOwnerVerifiers = (() => {
  const { addresses } = resolveSliceWalletDeploymentProfile(
    sliceWalletCurrentDeploymentProfileId
  )
  return Object.freeze({
    composite: addresses.compositeKeyVerifier,
    leanSphincs: addresses.leanSphincsVerifier,
    passkey: addresses.p256KeyVerifier
  })
})()

/** An owner's key split into its passkey's and its leanSPHINCS key. */
export const readSliceWalletOwnerKey = (publicKey: Hex) => {
  const bytes = hexToBytes(publicKey)
  if (bytes.length !== ownerKeyBytes || bytes[0] !== 4)
    throw new Error("An owner's key is a passkey's and a leanSPHINCS key.")
  return {
    leanSphincs: slice(publicKey, passkeyBytes),
    passkey: slice(publicKey, 0, passkeyBytes)
  }
}

/** An owner's key, from its passkey's and its leanSPHINCS key. */
export const encodeSliceWalletOwnerKey = ({
  leanSphincs,
  passkey
}: {
  leanSphincs: Hex
  passkey: Hex
}): Hex => {
  if (
    size(passkey) !== passkeyBytes ||
    hexToBytes(passkey)[0] !== 4 ||
    size(leanSphincs) !== sliceWalletLeanSphincsKeyBytes
  )
    throw new Error("An owner's key is a passkey's and a leanSPHINCS key.")
  return concat([passkey, leanSphincs])
}

/** An ERC-7913 signer's id in the weighted modules: the low 20 bytes of its keccak. */
export const getSliceWalletSignerId = (signer: Hex): Address =>
  getAddress(slice(keccak256(signer), 12))

/**
 * The members of an owner's composite key, each an ERC-7913 signer: its
 * passkey's (`x ‖ y` under the P-256 verifier) and its leanSPHINCS key's.
 * Lowercase hex, as a signature carries them: verifier addresses are
 * checksummed.
 */
export const getSliceWalletOwnerSigners = (publicKey: Hex) => {
  const { leanSphincs, passkey } = readSliceWalletOwnerKey(publicKey)
  const signer = (parts: Hex[]) => concat(parts).toLowerCase() as Hex
  return {
    leanSphincs: signer([sliceWalletOwnerVerifiers.leanSphincs, leanSphincs]),
    passkey: signer([sliceWalletOwnerVerifiers.passkey, slice(passkey, 1)])
  }
}

/**
 * An owner's composite key: its passkey's signer, then its leanSPHINCS
 * key's, both signing, with no salt.
 */
export const getSliceWalletOwnerCompositeKey = (publicKey: Hex): Hex => {
  const { leanSphincs, passkey } = getSliceWalletOwnerSigners(publicKey)
  // leanSPHINCS pending: a key whose leanSPHINCS half is zero is its passkey alone.
  if (readSliceWalletOwnerKey(publicKey).leanSphincs === zeroHash)
    return encodeSliceWalletCompositeKey({ members: [passkey], threshold: 1 })
  return encodeSliceWalletCompositeKey({
    members: [passkey, leanSphincs],
    threshold: 2
  })
}

/** An owner's id, as WeightedValidator holds it: its composite key's. */
export const getSliceWalletOwnerId = (publicKey: Hex): Address =>
  getSliceWalletCompositeKeyId(getSliceWalletOwnerCompositeKey(publicKey))
