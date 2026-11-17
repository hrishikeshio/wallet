import { toWebAuthnAccount } from "viem/account-abstraction"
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
 * An account whose root is a passkey this code holds, through WebAuthn: the
 * recovery runtime's and the scripts'. It signs the root's approvals itself
 * (`createSliceWalletLocalRootSigner`).
 */
export const createSliceWalletKernelAccount = async ({
  address,
  chainId,
  client,
  credential,
  factoryVersion,
  getFn,
  rootConfiguration,
  rpId
}: CreateSliceWalletKernelAccountParameters): Promise<SliceWalletKernelAccount> => {
  const effectiveChainId = chainId ?? client.chain?.id ?? 8453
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
      publicKey: credential.publicKey
    },
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    rootSigner: createSliceWalletLocalRootSigner({
      chainId: effectiveChainId,
      client,
      ...(factoryVersion === undefined ? {} : { factoryVersion }),
      publicKey: credential.publicKey,
      ...(rootConfiguration === undefined ? {} : { rootConfiguration }),
      sign: async (challenge) =>
        toSliceWalletPasskeyAssertion(await owner.sign({ hash: challenge }))
    })
  })
}

export const getSliceWalletKernelAccountAddress = async (
  parameters: CreateSliceWalletKernelAccountParameters
) => (await createSliceWalletKernelAccount(parameters)).address
