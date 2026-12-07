import {
  Base64,
  Hex as OxHex,
  P256,
  PublicKey,
  Signature,
  WebAuthnP256
} from "ox"
import type { BufferSource } from "ox/webauthn/Types"
import {
  createSliceWalletLeanSphincsSigner,
  deriveSliceWalletLeanSphincsSeed
} from "../../src/protocol/leanSphincsSigner"
import type { CreateSliceWalletKernelAccountParameters } from "../../src/types/account"

const canaryPrivateKey =
  "0x0101010101010101010101010101010101010101010101010101010101010101" as const
const canaryCredentialId =
  "0xa5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5" as const
const rpId = "id.slice.so"
const origin = "https://id.slice.so"

const toUint8Array = (source: BufferSource) => {
  if (ArrayBuffer.isView(source)) {
    const bytes = new Uint8Array(source.byteLength)
    bytes.set(
      new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
    )
    return bytes
  }
  return new Uint8Array(source)
}

const toArrayBuffer = (bytes: Uint8Array) => {
  const buffer = new ArrayBuffer(bytes.byteLength)
  new Uint8Array(buffer).set(bytes)
  return buffer
}

const publicKey = PublicKey.toHex(
  P256.getPublicKey({ privateKey: canaryPrivateKey }),
  { includePrefix: false }
)
const credentialId = Base64.fromBytes(OxHex.toBytes(canaryCredentialId), {
  pad: false,
  url: true
})

export const canaryCredential = { id: credentialId, publicKey }
export const canaryRpId = rpId

// The canary passkey's leanSPHINCS key: a fixed stand-in for the PRF output
// a passkey gives, so the canary's account stays the same across runs.
const leanSphincsSigner = await createSliceWalletLeanSphincsSigner(
  await Bun.file(
    new URL("../../lean-sphincs/signer.wasm", import.meta.url)
  ).arrayBuffer()
)
const leanSphincsSeed = await deriveSliceWalletLeanSphincsSeed(
  toArrayBuffer(OxHex.toBytes(`0x${"02".repeat(32)}`))
)
const leanSphincsKey = leanSphincsSigner.publicKey(leanSphincsSeed)

/** The canary owner's other key, its leanSPHINCS key. */
export const canaryLeanSphincs: CreateSliceWalletKernelAccountParameters["leanSphincs"] =
  {
    publicKey: OxHex.fromBytes(leanSphincsKey),
    sign: async (message) =>
      OxHex.fromBytes(
        leanSphincsSigner.sign({
          message: OxHex.toBytes(message),
          publicKey: leanSphincsKey,
          seed: leanSphincsSeed
        })
      )
  }

export const canaryGetFn: NonNullable<
  CreateSliceWalletKernelAccountParameters["getFn"]
> = async (options) => {
  const request = options?.publicKey
  if (request?.challenge === undefined) {
    throw new Error("The WebAuthn request is missing a challenge.")
  }

  const challenge = OxHex.fromBytes(toUint8Array(request.challenge))
  const { metadata, payload } = WebAuthnP256.getSignPayload({
    challenge,
    origin,
    rpId: request.rpId ?? rpId,
    userVerification: request.userVerification ?? "required"
  })
  const signature = P256.sign({
    hash: true,
    payload,
    privateKey: canaryPrivateKey
  })

  return {
    authenticatorAttachment: "platform",
    getClientExtensionResults: () => ({}),
    id: credentialId,
    rawId: toArrayBuffer(Base64.toBytes(credentialId)),
    response: {
      authenticatorData: toArrayBuffer(
        OxHex.toBytes(metadata.authenticatorData)
      ),
      clientDataJSON: toArrayBuffer(
        new TextEncoder().encode(metadata.clientDataJSON)
      ),
      signature: toArrayBuffer(Signature.toDerBytes(signature)),
      userHandle: null
    },
    type: "public-key"
  }
}
