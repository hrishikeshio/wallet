import {
  type Address,
  concat,
  type Hex,
  keccak256,
  type LocalAccount,
  toHex
} from "viem"
import { toAccount } from "viem/accounts"
import { encodeSliceWalletWebAuthnSignerData } from "./protocol/devicePermission"
import {
  type SliceKernelModularSigner,
  sliceKernelCosignedSessionSignerAddress,
  sliceWalletKernelAddresses
} from "./protocol/index"
import { kernelDummyEcdsaSignature } from "./protocol/kernel"
import { encodeSliceWalletCosignedSessionSignerData } from "./protocol/permission"
import { sliceWalletWebAuthnDummySignature } from "./rootValidator"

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

export const cosignedSessionDummySignature = concat([
  toHex(1n, { size: 32 }),
  toHex(1n, { size: 32 }),
  kernelDummyEcdsaSignature,
  toHex(1n, { size: 6 })
])

export const toCosignedSessionSigner = ({
  coSignerAddress,
  publicKey,
  signerId
}: {
  coSignerAddress: Address
  publicKey: Hex
  signerId: Address
}): SliceKernelModularSigner => ({
  account: toEmptySignerAccount(signerId),
  address: sliceKernelCosignedSessionSignerAddress,
  data: encodeSliceWalletCosignedSessionSignerData({
    coSignerAddress,
    publicKey
  }),
  stubSignature: cosignedSessionDummySignature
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
