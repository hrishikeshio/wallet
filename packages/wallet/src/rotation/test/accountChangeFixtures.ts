import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  encodeFunctionData,
  getAddress,
  type Hex,
  pad,
  slice,
  toHex
} from "viem"
import { sliceWalletKernelAddresses } from "../../protocol/constants"
import { getSliceWalletOwnerId } from "../../protocol/ownerKey"
import { parseSliceWalletUncompressedPublicKey } from "../../protocol/p256Server"
import { buildRecoveryPermissionInitConfig } from "../../protocol/recovery"
import { sliceWalletReplayableRotationNonceKey } from "../../protocol/rotationNonce"
import type { SliceWalletRecoveryGuardians } from "../../protocol/types/recovery"
import {
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "../../protocol/weightedRoot"
import type {
  SliceWalletAccountCreation,
  SliceWalletRotationEntry,
  SliceWalletRotationGas
} from "../../types/rotation"
import { getSliceWalletAccountCreation } from "../creation"
import {
  encodeSliceWalletChangeCallData,
  prepareSliceWalletReplayableOperation
} from "../operation"
import {
  createAccountChain,
  getModelRootLeaf,
  signRootAccountChange
} from "./accountChain"

/**
 * An owner: its registry row's fields, its key (its passkey's, then its
 * leanSPHINCS key) and its passkey's coordinates.
 */
export const passkey = (marker: number) => {
  const byte = toHex(marker, { size: 1 }).slice(2)
  const publicKey = `0x04${byte.repeat(64)}${byte.repeat(32)}` as Hex
  return {
    credentialIdHash: pad(toHex(marker), { size: 32 }),
    publicKey,
    ...parseSliceWalletUncompressedPublicKey(slice(publicKey, 0, 65))
  }
}
export type Passkey = ReturnType<typeof passkey>
export const first = passkey(0x11)
export const guardian: Address = "0x00000000000000000000000000000000000000A1"
export const recoveryGuardians: SliceWalletRecoveryGuardians = {
  guardians: [{ address: guardian, weight: 1 }],
  threshold: 1
}
export const recovery = await buildRecoveryPermissionInitConfig({
  chainId: 8453,
  recoveryGuardians
})
/** The account, created with its first passkey and a guardian's recovery. */
export const creation: SliceWalletAccountCreation =
  getSliceWalletAccountCreation({
    chainId: 8453,
    credential: first,
    index: 0n,
    initConfig: recovery.initConfig
  })
export const account = creation.account
/** The install hash every approval under the creation's root binds. */
export const creationInstallHash = getSliceWalletRootInstallHash({
  owners: [first],
  salt: sliceWalletRootCreationSalt
})
export const everyChain = [1, 10, 8453]

/** An owner's id, as WeightedValidator keeps it. */
export const ownerOf = ({ publicKey }: { publicKey: Hex }) =>
  getAddress(getSliceWalletOwnerId(publicKey))

/** WeightedValidator's `addOwner` of `added` at weight 1. */
export const addOwnerCall = (added: { publicKey: Hex }) => ({
  data: encodeFunctionData({
    abi: weightedValidatorAbi,
    args: [ownerOf(added), 1],
    functionName: "addOwner"
  }),
  to: sliceWalletKernelAddresses.weightedValidator,
  value: 0n
})

/** WeightedValidator's `removeOwner` of `removed`. */
export const removeOwnerCall = (removed: { publicKey: Hex }) => ({
  data: encodeFunctionData({
    abi: weightedValidatorAbi,
    args: [ownerOf(removed)],
    functionName: "removeOwner"
  }),
  to: sliceWalletKernelAddresses.weightedValidator,
  value: 0n
})

export const gas = (scale: bigint): SliceWalletRotationGas => ({
  callGasLimit: 700_000n + scale,
  maxFeePerGas: 0n,
  maxPriorityFeePerGas: 0n,
  preVerificationGas: 150_000n + scale,
  verificationGasLimit: 3_000_000n
})

type Call = { data: Hex; to: Address; value: bigint }
export type AccountChain = ReturnType<typeof createAccountChain>

/**
 * One replayable change of the account's root, as a copy is: `calls` at
 * `sequence` of the replayable rotation key, signed once for every chain by
 * `signer` under `installHash` (the creation's unless given), in these
 * tests' form of an approval.
 */
export const signChange = ({
  calls,
  installHash = creationInstallHash,
  sequence,
  signer
}: {
  calls: readonly Call[]
  installHash?: Hex
  sequence: bigint
  signer: { publicKey: Hex }
}): SliceWalletRotationEntry => {
  const nonce = (sliceWalletReplayableRotationNonceKey << 64n) | sequence
  const callData = encodeSliceWalletChangeCallData(calls)
  const { userOperation } = prepareSliceWalletReplayableOperation({
    account,
    callData,
    chainIds: everyChain,
    gas: gas(1n),
    nonce
  })
  return {
    callData,
    nonce,
    userOperation: {
      ...userOperation,
      signature: signRootAccountChange(
        getModelRootLeaf({ chainId: 1, installHash, userOperation }),
        signer
      )
    }
  }
}

export const createChains = (deployed: readonly number[] = everyChain) =>
  everyChain.map((chainId) => {
    const chain = createAccountChain({ account, chainId, creation })
    if (deployed.includes(chainId)) chain.deploy()
    return chain
  })

/** As another passkey, or its bundler, got an entry included on a chain. */
export const include = (chain: AccountChain, entry: SliceWalletRotationEntry) =>
  chain.include(entry.userOperation)
