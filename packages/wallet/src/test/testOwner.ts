import { bytesToHex, type Hex, hexToBytes } from "viem"
import { generateSliceWalletP256KeyPair } from "../p256"
import { getSliceWalletCompositeKeyDigest } from "../protocol/compositeKey"
import { encodeSliceWalletOwnerKey } from "../protocol/ownerKey"
import {
  getTestLeanSphincsSeed,
  getTestLeanSphincsSigner
} from "../protocol/test/testOwnerKey"
import { encodeSliceWalletRootApproval } from "../protocol/weightedRoot"
import type { SliceWalletOwnerSigner } from "../types/account"
import { assertTestPasskey } from "./passkeyApproval"

/**
 * A test owner: a fresh passkey key and the leanSPHINCS key of `secret`,
 * standing in for what a passkey's secret gives. `publicKey` is the owner's
 * key, as the SDK and the registry hold it.
 */
export const createTestOwner = async (secret: string = crypto.randomUUID()) => {
  const passkey = await generateSliceWalletP256KeyPair()
  const seed = getTestLeanSphincsSeed(secret)
  const leanSphincsKey = getTestLeanSphincsSigner().publicKey(seed)
  return {
    key: passkey.privateKey,
    leanSphincsKey: bytesToHex(leanSphincsKey),
    publicKey: encodeSliceWalletOwnerKey({
      leanSphincs: bytesToHex(leanSphincsKey),
      passkey: passkey.publicKeyHex
    }),
    /** The leanSPHINCS signature of a 32-byte `message`. */
    signLeanSphincs: (message: Hex) =>
      bytesToHex(
        getTestLeanSphincsSigner().sign({
          message: hexToBytes(message),
          publicKey: leanSphincsKey,
          seed
        })
      )
  }
}

type TestOwner = Awaited<ReturnType<typeof createTestOwner>>

/**
 * The owner's signer: its passkey's assertion at `origin` and its
 * leanSPHINCS signature, both of the challenge.
 */
export const testOwnerSigner =
  (owner: TestOwner, origin?: string): SliceWalletOwnerSigner =>
  async (challenge) => ({
    assertion: await assertTestPasskey({
      challenge,
      key: owner.key,
      ...(origin === undefined ? {} : { origin })
    }),
    leanSphincsSignature: owner.signLeanSphincs(challenge)
  })

/**
 * The owner's approval (`encodeSliceWalletRootApproval`) of the root's
 * `hash`: both of its keys sign its composite digest
 * (`getSliceWalletCompositeKeyDigest`).
 */
export const signTestOwnerApproval = async ({
  hash,
  origin,
  owner
}: {
  hash: Hex
  origin?: string
  owner: TestOwner
}) => {
  const challenge = getSliceWalletCompositeKeyDigest({ hash })
  return encodeSliceWalletRootApproval({
    ...(await testOwnerSigner(owner, origin)(challenge)),
    challenge,
    publicKey: owner.publicKey
  })
}
