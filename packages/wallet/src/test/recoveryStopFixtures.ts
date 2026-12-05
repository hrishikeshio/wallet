import { type Address, getAddress, type Hex, pad, toHex, zeroHash } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { encodeKernelCalls } from "../kernel/execution"
import type {
  SliceKernelCall,
  SliceWalletAccountTargetSigner,
  SliceWalletAccountTargetUserOperation,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import { sliceWalletKernelAddresses } from "../protocol/index"
import {
  getKernelValidatorValidationId,
  kernelEntryPoint
} from "../protocol/kernel"
import { getSliceWalletOwnerId } from "../protocol/ownerKey"
import { sliceWalletChainRotationNonceKey } from "../protocol/rotationNonce"
import {
  getSliceWalletRootInstallHash,
  getSliceWalletRootOperationApprovalHash,
  sliceWalletRootCreationSalt
} from "../protocol/weightedRoot"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import {
  buildSliceWalletRecoveryStop,
  getSliceWalletRecoveryStopNonceKey,
  serializeSliceWalletRecoveryStopEntry
} from "../recoveryStop"
import { sliceWalletRelayLimits } from "../relay/limits"
import type {
  SliceWalletRecoveryStop,
  SliceWalletRecoveryStopEvidence,
  SliceWalletRecoveryStopRequest
} from "../types/recoveryStop"
import type { SliceWalletAccountState } from "../types/rotation"
import { createTestOwner, signTestOwnerApproval } from "./testOwner"

export const idOrigin = "https://id.slice.so"
export const chainId = 31_337
export const account = getAddress("0x00000000000000000000000000000000000ACC01")

/** An owner: its passkey's credential, and both of its keys. */
export type Passkey = SliceWalletRegisteredRootCredential & {
  key: CryptoKey
  owner: Awaited<ReturnType<typeof createTestOwner>>
}

export const newPasskey = async (marker: number): Promise<Passkey> => {
  const owner = await createTestOwner()
  return {
    credentialIdHash: pad(toHex(marker), { size: 32 }),
    key: owner.key,
    owner,
    publicKey: owner.publicKey
  }
}

/** The passkey the account is created with, and one added since. */
export const first = await newPasskey(0xa1)
export const added = await newPasskey(0xa2)
/** A passkey that is no owner of the account anywhere. */
export const stranger = await newPasskey(0xa3)

/** The install hash every approval binds: the creation's, `first` alone. */
export const creationInstallHash = getSliceWalletRootInstallHash({
  owners: [first],
  salt: sliceWalletRootCreationSalt
})

/** A recovery's install: another salt, so another install hash. */
export const recoveredInstallHash = getSliceWalletRootInstallHash({
  owners: [first],
  salt: `0x${"5a".repeat(32)}`
})

/** The recovery permission `OnePromptStop.t.sol` runs a request under. */
export const recoveryPermissionId = "0x7ec0ae42" as const

export const requestOf = (
  requestKey = 0x51cen
): SliceWalletRecoveryStopRequest => ({
  permissionId: recoveryPermissionId,
  requestKey
})

/** A request's own EntryPoint key. */
export const requestKeyOf = (request = requestOf()) =>
  getSliceWalletRecoveryNonceKey(request)

/** A stop's own EntryPoint key for `request`. */
export const stopKeyOf = (request = requestOf()) =>
  getSliceWalletRecoveryStopNonceKey({ requestKey: request.requestKey })

export const signerOf = (
  passkey: Passkey,
  installHash: Hex = creationInstallHash
): SliceWalletAccountTargetSigner => ({
  credentialIdHash: passkey.credentialIdHash,
  installHash,
  publicKey: passkey.publicKey
})

/**
 * `by`'s packed approval of an operation's hash, as the root checks it: both
 * of its keys' of the operation's final hash.
 */
export const approvalOf = ({
  by,
  chainId: boundTo,
  hash,
  installHash = creationInstallHash,
  origin
}: {
  by: Passkey
  /** Null for a replayable operation. */
  chainId: number | null
  hash: Hex
  installHash?: Hex
  origin?: string
}) =>
  signTestOwnerApproval({
    hash: getSliceWalletRootOperationApprovalHash({
      chainId: boundTo ?? 0,
      installHash,
      replayable: boundTo === null,
      userOperationHash: hash,
      validator: sliceWalletKernelAddresses.weightedValidator
    }),
    ...(origin === undefined ? {} : { origin }),
    owner: by.owner
  })

/** The one-prompt stop of `request` that `by` signs once for every chain. */
export const signStop = async ({
  by,
  installHash = creationInstallHash,
  origin,
  request = requestOf(),
  sequence = 0n
}: {
  by: Passkey
  installHash?: Hex
  origin?: string
  request?: SliceWalletRecoveryStopRequest
  sequence?: bigint
}): Promise<SliceWalletRecoveryStop> => {
  const signer = signerOf(by, installHash)
  const { hash, userOperation } = buildSliceWalletRecoveryStop({
    account,
    gas: sliceWalletRelayLimits.signedGas,
    request,
    sequence,
    signer
  })
  return {
    request,
    sequence,
    signer,
    userOperation: {
      ...userOperation,
      signature: await approvalOf({
        by,
        chainId: null,
        hash,
        installHash,
        ...(origin === undefined ? {} : { origin })
      })
    }
  }
}

/**
 * The evidence of a fee-paying stop: `by`'s own operation of a stop on
 * `boundTo`, on the chain-bound rotation key, with fees.
 */
export const signEvidence = async ({
  by,
  calls,
  chainId: boundTo = chainId,
  installHash = creationInstallHash,
  nonce = sliceWalletChainRotationNonceKey << 64n
}: {
  by: Passkey
  calls: readonly SliceKernelCall[]
  chainId?: number
  installHash?: Hex
  nonce?: bigint
}): Promise<
  Pick<SliceWalletRecoveryStopEvidence, "chainId" | "signer" | "userOperation">
> => {
  const unsigned: SliceWalletAccountTargetUserOperation = {
    callData: encodeKernelCalls(calls),
    callGasLimit: 300_000n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 100_000_000n,
    nonce,
    preVerificationGas: 90_000n,
    sender: account,
    signature: "0x",
    verificationGasLimit: 200_000n
  }
  const hash = getUserOperationHash({
    chainId: boundTo,
    entryPointAddress: kernelEntryPoint.address,
    entryPointVersion: "0.9",
    userOperation: unsigned
  })
  return {
    chainId: boundTo,
    signer: signerOf(by, installHash),
    userOperation: {
      ...unsigned,
      signature: await approvalOf({ by, chainId: boundTo, hash, installHash })
    }
  }
}

/** A stop as it is stored beside the account's target: plain JSON. */
export const stopEntryOf = (
  stop: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">
) => serializeSliceWalletRecoveryStopEntry(stop)

/**
 * A chain's state as a stop reads it: whether the account has code, the
 * root's owners and install hash, and the EntryPoint sequences given (every
 * other key the scope names at 0).
 */
export const stateWith = ({
  deployed = true,
  installHash = creationInstallHash,
  owners = [first],
  sequences = []
}: {
  deployed?: boolean
  installHash?: Hex
  owners?: readonly Passkey[]
  sequences?: readonly (readonly [bigint, bigint])[]
} = {}): SliceWalletAccountState => {
  const ids: Address[] = owners.map(({ publicKey }) =>
    getSliceWalletOwnerId(publicKey)
  )
  const nonces = new Map<bigint, bigint>([
    [stopKeyOf(), 0n],
    [requestKeyOf(), 0n],
    [stopKeyOf(requestOf(7n)), 0n],
    [requestKeyOf(requestOf(7n)), 0n]
  ])
  for (const [key, sequence] of sequences) nonces.set(key, sequence)
  return {
    chainId,
    deployed,
    digest: zeroHash,
    funds: { balance: 0n, deposit: 0n },
    installNonceFloor: null,
    installNonces: new Map(),
    nonces,
    pendingProposals: [],
    permissions: new Map(),
    root: deployed
      ? {
          configuration: installHash,
          installHash,
          owners: ids,
          removed: [],
          threshold: 1,
          totalWeight: ids.length,
          validationId: getKernelValidatorValidationId(
            sliceWalletKernelAddresses.weightedValidator
          )
        }
      : {
          configuration: zeroHash,
          installHash: zeroHash,
          owners: [],
          removed: [],
          threshold: 0,
          totalWeight: 0,
          validationId: null
        }
  }
}
