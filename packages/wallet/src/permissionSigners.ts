import {
  type Address,
  bytesToBigInt,
  concat,
  encodeAbiParameters,
  type Hex,
  hexToBytes,
  keccak256,
  type LocalAccount,
  toHex
} from "viem"
import { toAccount } from "viem/accounts"
import { encodeSliceWalletWebAuthnSignerData } from "./protocol/devicePermission"
import {
  type SliceKernelModularSigner,
  sliceKernelCosignedCheckoutSignerAddress,
  sliceWalletKernelAddresses
} from "./protocol/index"
import { kernelDummyEcdsaSignature } from "./protocol/kernel"
import { sliceWalletWebAuthnDummySignature } from "./rootValidator"

const getP256Coordinates = (publicKey: Hex) => {
  const bytes = hexToBytes(publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) {
    throw new Error("Expected an uncompressed P-256 session public key.")
  }
  return {
    x: bytesToBigInt(bytes.slice(1, 33)),
    y: bytesToBigInt(bytes.slice(33, 65))
  }
}

const toEmptySignerAccount = (address: Address) =>
  toAccount({
    address,
    async signMessage() {
      throw new Error("The Slice signer frame must provide this signature.")
    },
    async signTransaction() {
      throw new Error("A modular signer does not sign transactions.")
    },
    async signTypedData() {
      throw new Error("The Slice signer frame must provide this signature.")
    }
  })

export const encodeCosignedCheckoutSignerData = ({
  coSignerAddress,
  publicKey
}: {
  coSignerAddress: Address
  publicKey: Hex
}) => {
  const { x, y } = getP256Coordinates(publicKey)
  return encodeAbiParameters(
    [
      { name: "x", type: "uint256" },
      { name: "y", type: "uint256" },
      { name: "coSigner", type: "address" }
    ],
    [x, y, coSignerAddress]
  )
}

export const cosignedCheckoutDummySignature = concat([
  toHex(1n, { size: 32 }),
  toHex(1n, { size: 32 }),
  kernelDummyEcdsaSignature,
  toHex(1n, { size: 6 })
])

export const toCosignedCheckoutSigner = ({
  coSignerAddress,
  publicKey,
  signerId
}: {
  coSignerAddress: Address
  publicKey: Hex
  signerId: Address
}): SliceKernelModularSigner => ({
  account: toEmptySignerAccount(signerId),
  address: sliceKernelCosignedCheckoutSignerAddress,
  data: encodeCosignedCheckoutSignerData({ coSignerAddress, publicKey }),
  stubSignature: cosignedCheckoutDummySignature
})

export const toSliceWalletWebAuthnSessionSigner = ({
  publicKey,
  signerId
}: {
  publicKey: Hex
  signerId: Address
}): SliceKernelModularSigner =>
  toSliceWalletWebAuthnSigner({
    account: toEmptySignerAccount(signerId),
    credentialIdHash: keccak256(publicKey),
    publicKey
  })

export const toSliceWalletWebAuthnSigner = ({
  account,
  credentialIdHash,
  publicKey
}: {
  account: LocalAccount
  credentialIdHash: Hex
  publicKey: Hex
}): SliceKernelModularSigner => ({
  account,
  address: sliceWalletKernelAddresses.webAuthnSigner,
  data: encodeSliceWalletWebAuthnSignerData({ credentialIdHash, publicKey }),
  stubSignature: sliceWalletWebAuthnDummySignature
})
