import { type Address, isAddressEqual } from "viem"
import { readSliceWalletRoot } from "../protocol/authorization"
import {
  getSliceWalletP256SignerId,
  predictSliceWalletKernelAccountAddressFromInitConfig
} from "../protocol/index"
import { isSliceWalletRootOwner } from "../protocol/weightedRoot"
import { getSliceWalletRegistryRecoveryInitConfig } from "../recovery"
import type {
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

/**
 * The owners of a deployed account's root among `credential`'s, on the
 * client's chain: what `assertSliceWalletDeployedCredentialIdentity` reads.
 */
export const readSliceWalletCredentialOwnership = ({
  account,
  chainId,
  client,
  credential
}: {
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  credential: Pick<SliceWalletRegistryCredential, "publicKey">
}) =>
  readSliceWalletRoot({
    account,
    chainId,
    client,
    owners: [getSliceWalletP256SignerId(credential.publicKey)]
  })

/**
 * A deployed account authenticates a credential that is an owner of its
 * root whose weight alone reaches the threshold: one approval of its is the
 * root's (`readSliceWalletCredentialOwnership`).
 */
export const assertSliceWalletDeployedCredentialIdentity = ({
  credential,
  root
}: {
  credential: Pick<SliceWalletRegistryCredential, "publicKey">
  root: Awaited<ReturnType<typeof readSliceWalletCredentialOwnership>>
}) => {
  if (root.installHash === null)
    throw new Error("A Slice Wallet account must be deployed.")
  if (
    !isSliceWalletRootOwner({
      owners: root.signers,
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
    credential.registrationKind === "added"
  ) {
    // A recovery's passkey and one added after the account's creation keep
    // the account's original address. Their registry rows prove no
    // authority; its chain must hold this key as an owner.
    assertSliceWalletDeployedCredentialIdentity({
      credential,
      root: await readSliceWalletCredentialOwnership({
        account: credential.accountAddress,
        chainId: parameters.chainId ?? client.chain?.id ?? 8453,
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
