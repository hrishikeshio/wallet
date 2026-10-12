import { decodeFunctionData, type Hex, isAddressEqual } from "viem"
import { parseSliceWalletDeviceApproval } from "./deviceApproval"
import {
  encodeSliceWalletDeviceSignInProof,
  parseSliceWalletAccountSignature
} from "./protocol/accountSignature"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  kernelFactoryAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { assertSliceWalletAccountCreation } from "./rotation/creation"
import type { BuildSliceWalletDeviceSignInProofParameters } from "./types/device"
import type { SliceWalletAccountCreation } from "./types/rotation"

/**
 * A device passkey's signature for an account that does not hold it on this
 * chain yet, as a sign-in needs it: no transaction. `signature`, the device's
 * own ERC-1271 signature, goes inside an ERC-6492 wrapper whose preparation
 * hands the account the root's approval of the device. A verifier runs the
 * preparation in simulation and then asks the account; nothing is sent. Once
 * the account holds the device, the same bytes still verify: the account
 * accepts the signature and the preparation is not run.
 *
 * - With the account's `creation`, the preparation goes through Slice's
 *   bootstrap factory, compressed: it creates the account where it has no
 *   code, then hands in the approval. It throws on a chain whose deployment
 *   names no bootstrap factory, and for a creation that is not this chain's
 *   KernelFactory call deriving the account.
 * - Without it, the account itself takes the approval, which proves
 *   something only where the account has code.
 *
 * It reads no chain. Whether the approval is unused there and signed by the
 * chain's root is `resolveSliceWalletDeviceAction`'s to say; a proof built
 * from another approval verifies nowhere.
 */
export const buildSliceWalletDeviceSignInProof = ({
  account,
  approval,
  chainId,
  creation,
  credential,
  factoryVersion,
  signature
}: BuildSliceWalletDeviceSignInProofParameters): Hex => {
  const { index: approvalIndex, signature: approvalSignature } =
    parseSliceWalletDeviceApproval(approval)
  // KernelFactory's packages and index, once the creation is known to be
  // this account's on a chain that has the bootstrap factory.
  const readCreation = (given: SliceWalletAccountCreation) => {
    const { erc6492BootstrapFactory } = resolveSliceWalletDeployment({
      chainId,
      factoryVersion
    })
    if (
      erc6492BootstrapFactory === undefined ||
      !isAddressEqual(
        erc6492BootstrapFactory,
        sliceWalletKernelAddresses.erc6492BootstrapFactory
      )
    ) {
      throw new Error(
        `No Slice bootstrap factory is provisioned on chain ${chainId}, so a sign-in proof cannot carry the account's creation there.`
      )
    }
    assertSliceWalletAccountCreation({ account, chainId, creation: given })
    const [packages, index] = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: given.factoryData
    }).args
    return { index, packages }
  }
  const proof = encodeSliceWalletDeviceSignInProof({
    account,
    approvalIndex,
    approvalSignature,
    ...(creation === undefined ? {} : { creation: readCreation(creation) }),
    credential,
    signature
  })
  // What a verifier reads back must be this device's proof and nothing else.
  const read = parseSliceWalletAccountSignature({ account, signature: proof })
  if (
    read?.kind !== "device" ||
    read.proof === null ||
    read.proof.credential.publicKey.toLowerCase() !==
      credential.publicKey.toLowerCase() ||
    read.proof.credential.credentialIdHash.toLowerCase() !==
      credential.credentialIdHash.toLowerCase()
  ) {
    throw new Error(
      "A sign-in proof wraps the device passkey's own signature for the account, in no other wrapper."
    )
  }
  return proof
}
