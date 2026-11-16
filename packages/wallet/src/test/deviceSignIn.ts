import {
  concat,
  encodeAbiParameters,
  type Hex,
  numberToHex,
  stringToHex,
  toHex
} from "viem"
import { encodeSliceWalletWebAuthnAssertion } from "../p256"
import {
  compressSliceWalletP256PublicKey,
  getSliceWalletRootConfigurationHash,
  sliceWalletRootCreationSalt
} from "../protocol/weightedRoot"
import { getSliceWalletAccountCreation } from "../rotation/creation"
import type { SliceWalletDeviceApproval } from "../types/device"

/** Local development's chain, the one whose manifest names the bootstrap factory. */
export const signInChainId = 31_337

/**
 * The fixed inputs of the sign-in proof vector shared with the contract
 * tests (`DeviceSignInProof.t.sol`,
 * `testTheWalletSdksSignInProofEncodingIsTheOneTheVerifiersTake`): an account
 * created at index 0 from a root passkey with key coordinates 3 and 4, and a
 * device with coordinates 1 and 2 (permission id 0xf2fd7058). The root's
 * approvals are placeholders in the weighted modules' packed passkey form,
 * the device's in the WebAuthn signer's encoding, all signed by no one.
 */
export const signInRoot = {
  credentialIdHash: `0x${"aa".repeat(32)}`,
  publicKey: `0x04${"00".repeat(31)}03${"00".repeat(31)}04`
} as const
export const signInDevice = {
  credentialIdHash: `0x${"11".repeat(32)}`,
  publicKey: `0x04${"00".repeat(31)}01${"00".repeat(31)}02`
} as const
export const signInDevicePermissionId = "0xf2fd7058" as const

export const signInCreation = getSliceWalletAccountCreation({
  chainId: signInChainId,
  credential: signInRoot,
  index: 0n
})
export const signInAccount = signInCreation.account

export const placeholderAssertion = (
  fill: string,
  challenge: string,
  r: bigint,
  s: bigint
) =>
  encodeSliceWalletWebAuthnAssertion({
    authenticatorData: `0x${fill.repeat(37)}`,
    clientDataJSON: `{"type":"webauthn.get","challenge":"${challenge}","origin":"https://id.slice.so","crossOrigin":false}`,
    r,
    responseTypeLocation: 1n,
    s,
    usePrecompiled: false
  })

/**
 * A root's approval in the weighted modules' packed passkey form, signed by
 * no one: the root's compressed key, `r` and `s`, 37 bytes of authenticator
 * data and the client data after its challenge.
 */
export const placeholderApproval = (fill: string, r: bigint, s: bigint) => {
  const tail = stringToHex(
    ',"origin":"https://id.slice.so","crossOrigin":false}'
  )
  return concat([
    "0x01",
    compressSliceWalletP256PublicKey(signInRoot.publicKey),
    toHex(r, { size: 32 }),
    toHex(s, { size: 32 }),
    numberToHex(37, { size: 2 }),
    `0x${fill.repeat(37)}`,
    numberToHex((tail.length - 2) / 2, { size: 2 }),
    tail
  ])
}

export const signInApproval: SliceWalletDeviceApproval = {
  configuration: getSliceWalletRootConfigurationHash({
    publicKey: signInRoot.publicKey,
    salt: sliceWalletRootCreationSalt
  }),
  index: 0,
  root: signInRoot,
  signature: placeholderApproval("aa", 5n, 6n)
}

/** A permission's ERC-1271 signature: type 0x02, its id, an empty policy slot and the assertion. */
export const permissionSignature = (permissionId: Hex, assertion: Hex) =>
  concat([
    "0x02",
    permissionId,
    encodeAbiParameters([{ type: "bytes[]" }], [["0x", assertion]])
  ])

/** The device's own signature for the account, in no wrapper. */
export const signInDeviceSignature = permissionSignature(
  signInDevicePermissionId,
  placeholderAssertion("bb", "grant", 7n, 8n)
)

/** A root's ERC-1271 signature: type 0x00 and the packed approval. */
export const signInRootSignature = concat([
  "0x00",
  placeholderApproval("cc", 9n, 10n)
])
