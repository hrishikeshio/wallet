import { toWebAuthnAccount } from "viem/account-abstraction"
import { encodeSliceWalletOwnerKey } from "./protocol/ownerKey"
import { getSliceWalletCredentialIdHash } from "./registry"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRegisteredKernelAccount,
  toSliceWalletPasskeyAssertion
} from "./rootValidator"
import type {
  CreateSliceWalletKernelAccountParameters,
  SliceWalletKernelAccount
} from "./types/account"

/**
 * An account whose owner this code holds: a passkey, through WebAuthn, and
 * its leanSPHINCS key (the recovery runtime's and the scripts'). It signs
 * the root's approvals itself (`createSliceWalletLocalRootSigner`).
 */
export const createSliceWalletKernelAccount = async ({
  address,
  chainId,
  client,
  credential,
  factoryVersion,
  getFn,
  leanSphincs,
  rootInstallHash,
  rpId
}: CreateSliceWalletKernelAccountParameters): Promise<SliceWalletKernelAccount> => {
  const effectiveChainId = chainId ?? client.chain?.id ?? 8453
  const publicKey = encodeSliceWalletOwnerKey({
    leanSphincs: leanSphincs.publicKey,
    passkey: credential.publicKey
  })
  const owner = toWebAuthnAccount({
    credential,
    ...(getFn === undefined ? {} : { getFn }),
    ...(rpId === undefined ? {} : { rpId })
  })
  return createSliceWalletRegisteredKernelAccount({
    ...(address === undefined ? {} : { address }),
    chainId: effectiveChainId,
    client,
    credential: {
      credentialIdHash: getSliceWalletCredentialIdHash(credential.id),
      publicKey
    },
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    rootSigner: createSliceWalletLocalRootSigner({
      chainId: effectiveChainId,
      client,
      ...(factoryVersion === undefined ? {} : { factoryVersion }),
      publicKey,
      ...(rootInstallHash === undefined ? {} : { rootInstallHash }),
      sign: async (challenge) => {
        const [signed, leanSphincsSignature] = await Promise.all([
          owner.sign({ hash: challenge }),
          leanSphincs.sign(challenge)
        ])
        return {
          assertion: toSliceWalletPasskeyAssertion(signed),
          leanSphincsSignature
        }
      }
    })
  })
}

export const getSliceWalletKernelAccountAddress = async (
  parameters: CreateSliceWalletKernelAccountParameters
) => (await createSliceWalletKernelAccount(parameters)).address
