import { isAddressEqual } from "viem"
import { readSliceWalletDeviceState } from "../deviceApproval"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "../protocol/index"
import { isSliceWalletRootOwner } from "../protocol/weightedRoot"
import { getSliceWalletRegistryRecoveryInitConfig } from "../recovery"
import type {
  SliceWalletDeviceState,
  SliceWalletPublicClient,
  SliceWalletRegistryCredential
} from "../types"

export const deriveSliceWalletRegistryAccountAddress = async ({
  chainId,
  client,
  credential
}: Parameters<typeof getSliceWalletRegistryRecoveryInitConfig>[0]) => {
  const effectiveChainId = chainId ?? client.chain?.id ?? 8453
  const initConfig = await getSliceWalletRegistryRecoveryInitConfig({
    chainId: effectiveChainId,
    client,
    credential
  })
  return {
    address: predictSliceWalletKernelAccountAddressFromInitConfig({
      chainId: effectiveChainId,
      credential: {
        credentialIdHash: credential.credentialIdHash,
        publicKey: credential.publicKey
      },
      factoryVersion: credential.factoryVersion,
      index: BigInt(credential.accountIndex),
      ...(initConfig === undefined ? {} : { initConfig })
    }),
    initConfig
  }
}

/** A present chain role authenticates a credential whose creation tuple stays intact. */
export const assertSliceWalletDeployedCredentialIdentity = ({
  credential,
  state
}: {
  credential: Pick<SliceWalletRegistryCredential, "publicKey">
  state: SliceWalletDeviceState
}) => {
  if (!state.deployed)
    throw new Error("A Slice Wallet account must be deployed.")
  if (
    !state.installed &&
    !isSliceWalletRootOwner({
      owner: state.rootOwner,
      publicKey: credential.publicKey
    })
  )
    throw new Error(
      "Deployed Slice Wallet passkey does not match local metadata."
    )
}

export const assertSliceWalletRegistryAccountIdentity = async (
  parameters: Parameters<typeof deriveSliceWalletRegistryAccountAddress>[0] & {
    client: SliceWalletPublicClient
  }
) => {
  const derived = await deriveSliceWalletRegistryAccountAddress(parameters)
  const { client, credential } = parameters
  if (
    credential.registrationKind === "existing_account" ||
    credential.registrationKind === "device"
  ) {
    // Recovery and device installs keep the account's original address.
    // Their registry rows prove no authority; its chain must hold this key.
    assertSliceWalletDeployedCredentialIdentity({
      credential,
      state: await readSliceWalletDeviceState({
        account: credential.accountAddress,
        client,
        credential
      })
    })
    return { ...derived, address: credential.accountAddress }
  }
  if (!isAddressEqual(derived.address, credential.accountAddress))
    throw new Error("Slice Wallet registry account does not match its root.")
  return derived
}
