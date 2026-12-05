import { getAddress, type Hex } from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import {
  getSliceWalletAccountTargetMarkers,
  hasSliceWalletAccountTargetAuthority
} from "../accountTarget"
import {
  buildSliceWalletAccountChangeCopyCalls,
  buildSliceWalletAccountTargetCalls,
  getSliceWalletAccountTargetChangeCalls
} from "../accountTargetCalls"
import { encodeKernelCalls } from "../kernel/execution"
import {
  buildSliceWalletAccountTargetProof,
  hashSliceWalletAccountTarget
} from "../protocol/accountTarget"
import { buildSliceWalletAccountTargetMarkerCalls } from "../protocol/accountTargetMarkers"
import { maxAcceptedSliceCallsPerBatch } from "../protocol/execution/utils/sliceUserOperationLimits"
import { getSliceWalletUserOperationFactoryArgs } from "../protocol/factoryValidation"
import {
  type SliceWalletAccountTarget,
  type SliceWalletAccountTargetRecovery,
  type SliceWalletAccountTargetSigner,
  type SliceWalletRegisteredRootCredential,
  sliceWalletKernelAddresses
} from "../protocol/index"
import {
  getKernelChainAgnosticUserOperationHash,
  kernelEntryPoint
} from "../protocol/kernel"
import {
  getSliceWalletAccountChangeCopyNonce,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import {
  encodeSliceWalletRootOperationsSignature,
  getSliceWalletRootOperationsApprovalHash,
  getSliceWalletRootOperationsProofLevels,
  getSliceWalletRootOperationsTree
} from "../protocol/weightedOperations"
import {
  getSliceWalletRootOperationApprovalHash,
  getSliceWalletRootProposalHash
} from "../protocol/weightedRoot"
import {
  getSliceWalletRelayOperationBatchGas,
  getSliceWalletRelayOperationSize
} from "../relay/batch"
import { getSliceWalletRelayCatchUpGas } from "../relay/cover"
import { sliceWalletRelayLimits } from "../relay/limits"
import type { SliceWalletAccountTargetCreation } from "../types/accountTarget"
import type { SliceWalletRecoveryStopRequest } from "../types/recoveryStop"
import type {
  SliceWalletAccountChangeChain,
  SliceWalletAccountChangeOperation,
  SliceWalletAccountChangeProofed,
  SliceWalletAccountChangeSkip,
  SliceWalletAccountCreation,
  SliceWalletReplayableUserOperation
} from "../types/rotation"
import { getSliceWalletAccountChangeNonce } from "./accountChanges"
import {
  getSliceWalletAccountChangeDummySignature,
  isWithinSliceWalletRelayBounds,
  priceSliceWalletAccountChangeOperation
} from "./changeSponsorship"
import { getSliceWalletAccountChangeGas } from "./estimate"

/**
 * How many of the account's catch-up copies a chain lacks before the change
 * that sets `version`, where copies alone bring it up: its replayable
 * rotation key stands at the version it is marked with (every change it
 * took was a copy), below `version - 1`, by no more than a relay sends
 * before one operation (`sliceWalletRelayLimits.copies`). Null for a chain
 * that took any change of its own, is in line already or lacks more: copies
 * don't bring it up.
 */
const copiesBehind = ({
  state,
  version
}: {
  state: SliceWalletAccountChangeChain["state"]
  version: number
}) => {
  const copies = state.nonces.get(sliceWalletReplayableRotationNonceKey)
  if (copies === undefined)
    throw new Error(
      "The account's state was read without the replayable rotation key: read it through getSliceWalletAccountTargetScope."
    )
  const { version: marked } = getSliceWalletAccountTargetMarkers({
    state,
    targetHash: null
  })
  const lacking = BigInt(version - 1) - marked
  return copies === marked &&
    lacking > 0n &&
    lacking <= BigInt(sliceWalletRelayLimits.copies)
    ? Number(lacking)
    : null
}

/**
 * Every operation of one account change, unsigned, signed later by one
 * approval (`getSliceWalletAccountChangeApproval`):
 *
 * - **Each chain's own operation** (`operations`), bound to that chain, its
 *   calls built from the chain's own state
 *   (`buildSliceWalletAccountTargetCalls`, with `own` and the markers), on
 *   the chain-bound rotation key where the chain stands
 *   (`getSliceWalletAccountChangeNonce`), priced at the chain's quote
 *   (`getSliceWalletRelayOperationGas`: its fees with room for the base fee
 *   to double, so an operation for a chain skipped for lack of ETH can
 *   still be sent later), its gas from its calls and the root's owners
 *   there (`getSliceWalletAccountChangeGas`). Where the account has no code
 *   and the signer is one of its creation's owners, the operation deploys
 *   it, through the chain's Slice Staker. A paymaster's fields may be added
 *   to an operation before the approval is asked.
 * - **The catch-up copy** (`copy`): the change itself, the same on every
 *   chain and charging nothing, for a chain brought up from its creation by
 *   copies alone: replayable, at the change's index in the account's copies
 *   (`getSliceWalletAccountChangeCopyNonce`), its gas from its calls,
 *   however many it makes, and the previous settings' owners, its approval
 *   checked without the precompile on any chain
 *   (`getSliceWalletAccountChangeGas`), and no
 *   `preVerificationGas`. Its calls (`buildSliceWalletAccountChangeCopyCalls`)
 *   start from `previous`: the stored target's settings, or the creation's
 *   for an account's first.
 *
 * Where the signer is no owner of a chain's root as it stands (where the
 * account has no code, none of its creation's), and copies alone brought
 * the chain where it is, its operation is the change itself on top of the
 * copies it lacks, at the rotation key's sequence they leave: the relay
 * sends the chain's deployment and those copies first, at most
 * `sliceWalletRelayLimits.copies` of them.
 *
 * A chain is left out with its reason (`skipped`), before anything is
 * signed:
 * - `current`: it needs nothing;
 * - `signer_not_owner`: the signer is no owner there, and copies don't
 *   bring it up (it lacks more than a relay sends before one operation);
 * - `no_staker`: the account has no code there and the chain has no Slice
 *   Staker to deploy it through;
 * - `too_many_calls`: its calls don't fit one operation, in number or in
 *   the gas the relayer's transaction executes it with
 *   (`sliceWalletRelayLimits.transactionGas`);
 * - `not_priced`: its quote prices no such operation, or the price takes it
 *   past its chain's safety envelope.
 */
export const prepareSliceWalletAccountChange = ({
  chains,
  creation,
  factoryVersion,
  own = [],
  previous,
  recoveryMethods = [],
  signer,
  stops = [],
  target
}: {
  chains: readonly SliceWalletAccountChangeChain[]
  /** How the account is created: KernelFactory's call, and its owners and recovery. */
  creation: SliceWalletAccountTargetCreation & {
    call: SliceWalletAccountCreation
  }
  factoryVersion?: string
  /** Calls of the signer's own, riding in each chain's operation. */
  own?: Parameters<typeof buildSliceWalletAccountTargetCalls>[0]["own"]
  /** The settings the change starts from: the stored target's, or the creation's. */
  previous: Pick<SliceWalletAccountTarget, "owners" | "recovery">
  recoveryMethods?: readonly SliceWalletAccountTargetRecovery[]
  signer: SliceWalletRegisteredRootCredential
  /** Requests each chain ends, from stops the caller verified (`buildSliceWalletAccountTargetCalls`). */
  stops?: readonly SliceWalletRecoveryStopRequest[]
  target: SliceWalletAccountTarget
}): {
  copy: SliceWalletReplayableUserOperation
  operations: readonly SliceWalletAccountChangeOperation[]
  /**
   * The levels of the approval's proof each operation was priced with: a
   * paymaster's fields are priced in at the same
   * (`sponsorSliceWalletAccountChangeOperation`).
   */
  proofLevels: number
  skipped: readonly SliceWalletAccountChangeSkip[]
} => {
  const account = getAddress(target.account)
  const [first] = chains
  // Every chain's operation and the copy are leaves of the one tree.
  const proofLevels = getSliceWalletRootOperationsProofLevels(chains.length + 1)
  const copyCalls = buildSliceWalletAccountChangeCopyCalls({
    chainId: first?.chainId ?? 8453,
    ...(factoryVersion === undefined ? {} : { factoryVersion }),
    next: target,
    previous
  })
  const copy: SliceWalletReplayableUserOperation = {
    ...getSliceWalletAccountChangeGas({
      calls: copyCalls,
      chainId: null,
      owners: previous.owners.length,
      proofLevels
    }),
    callData: encodeKernelCalls(copyCalls),
    maxFeePerGas: 0n,
    maxPriorityFeePerGas: 0n,
    nonce: getSliceWalletAccountChangeCopyNonce(target.version),
    preVerificationGas: 0n,
    sender: account,
    signature: "0x"
  }
  // The methods a chain may hold besides the target's: the previous
  // settings' and the creation's are always among them, so a change that
  // replaces the recovery method uninstalls the one it replaces.
  const named = [
    ...recoveryMethods,
    ...(previous.recovery === null ? [] : [previous.recovery]),
    ...(creation.recovery === null ? [] : [creation.recovery])
  ]
  const operations: SliceWalletAccountChangeOperation[] = []
  const skipped: SliceWalletAccountChangeSkip[] = []
  for (const { chainId, quote, state } of chains) {
    const skip = (reason: SliceWalletAccountChangeSkip["reason"]) => {
      skipped.push({ chainId, reason })
    }
    const planned = state.deployed
      ? null
      : getSliceWalletUserOperationFactoryArgs({
          chainId,
          factory: creation.call.factory,
          factoryData: creation.call.factoryData,
          ...(factoryVersion === undefined ? {} : { factoryVersion })
        })
    const owner = hasSliceWalletAccountTargetAuthority({
      creation,
      credential: signer,
      state
    })
    // Copies bring the chain to the previous settings, where the signer must
    // be an owner.
    const behind =
      owner ||
      !previous.owners.some(
        (held) =>
          held.credentialIdHash.toLowerCase() ===
          signer.credentialIdHash.toLowerCase()
      )
        ? null
        : copiesBehind({ state, version: target.version })
    if (!owner && behind === null) {
      skip("signer_not_owner")
      continue
    }
    // An operation that runs after copies runs on the code their
    // deployment made: only the one from the chain as it stands deploys.
    const deployment = behind === null ? planned : null
    if (!state.deployed && behind === null && deployment === null) {
      skip("no_staker")
      continue
    }
    // The chain's own calls from its state, or, on top of the copies it
    // lacks, the change itself. Only one operation that ends the change
    // (`final`) is signed: plain steps would ask for another prompt.
    const built =
      behind === null
        ? buildSliceWalletAccountTargetCalls({
            chainId,
            creation,
            ...(factoryVersion === undefined ? {} : { factoryVersion }),
            own,
            recoveryMethods: named,
            state,
            stops,
            target
          })
        : {
            final: true,
            operations: [
              [
                ...getSliceWalletAccountTargetChangeCalls({
                  account,
                  chainId,
                  ...(factoryVersion === undefined ? {} : { factoryVersion }),
                  next: target,
                  previous
                }),
                ...own,
                ...buildSliceWalletAccountTargetMarkerCalls({
                  account,
                  targetHash: hashSliceWalletAccountTarget(target),
                  version: target.version
                })
              ]
            ]
          }
    const [calls, ...more] = built.operations
    if (calls === undefined) {
      skip("current")
      continue
    }
    if (
      !built.final ||
      more.length > 0 ||
      calls.length > maxAcceptedSliceCallsPerBatch
    ) {
      skip("too_many_calls")
      continue
    }
    const limits = getSliceWalletAccountChangeGas({
      calls,
      chainId,
      ...(deployment === null
        ? {}
        : {
            deploys: {
              guardians:
                creation.recovery?.recoveryGuardians.guardians.length ?? 0
            }
          }),
      owners:
        behind === null && state.deployed
          ? state.root.owners.length
          : previous.owners.length,
      proofLevels
    })
    // Sent alone, the relayer's transaction executes it within its cap.
    if (
      getSliceWalletRelayOperationBatchGas(limits) >
      sliceWalletRelayLimits.transactionGas
    ) {
      skip("too_many_calls")
      continue
    }
    const unsigned = {
      callData: encodeKernelCalls(calls),
      ...(deployment === null ? {} : deployment),
      // After the copies it lacks, each of which moves this key on once.
      nonce:
        getSliceWalletAccountChangeNonce({ reference: state }) +
        BigInt(behind ?? 0),
      sender: account
    }
    // It repays the catch-up the relayer sends before it: the copies it
    // lacks, each priced as this change and its copy, and the deployment
    // where the account has no code.
    const repaysGas =
      behind === null
        ? 0n
        : getSliceWalletRelayCatchUpGas({
            copies: behind,
            copy: {
              callGasLimit: limits.callGasLimit,
              size: getSliceWalletRelayOperationSize({
                ...copy,
                signature: getSliceWalletAccountChangeDummySignature({
                  chainId,
                  proofLevels
                })
              }),
              verificationGasLimit: limits.verificationGasLimit
            },
            deployment: state.deployed
              ? null
              : {
                  factoryData: creation.call.factoryData,
                  guardians:
                    creation.recovery?.recoveryGuardians.guardians.length ?? 0
                },
            quote
          })
    const gas = priceSliceWalletAccountChangeOperation({
      chainId,
      limits,
      proofLevels,
      quote,
      repaysGas,
      unsigned
    })
    if (gas === null) {
      skip("not_priced")
      continue
    }
    const userOperation = { ...unsigned, ...gas, signature: "0x" as const }
    // Its price, a catch-up's charge in it, may take it past its chain's
    // envelope (Ethereum's cost ceiling at a high base fee): it isn't priced
    // there.
    if (!isWithinSliceWalletRelayBounds(chainId, userOperation)) {
      skip("not_priced")
      continue
    }
    operations.push({
      chainId,
      ...(repaysGas > 0n ? { repaysGas } : {}),
      userOperation
    })
  }
  return { copy, operations, proofLevels, skipped }
}

/** An operation's hash as the root checks it: chain-agnostic for none. */
const hashOf = ({ chainId, userOperation }: SliceWalletAccountChangeProofed) =>
  chainId === null
    ? getKernelChainAgnosticUserOperationHash({
        entryPointAddress: kernelEntryPoint.address,
        userOperation: { ...userOperation, signature: "0x" }
      })
    : getUserOperationHash({
        chainId,
        entryPointAddress: kernelEntryPoint.address,
        entryPointVersion: "0.9",
        userOperation: { ...userOperation, signature: "0x" }
      })

/**
 * What one approval of an account change approves: the Merkle root of
 * every one of its operations' final hashes under the root's `installHash`
 * (`getSliceWalletRootOperationApprovalHash`, the copy's without a chain),
 * as `WeightedUserOperations(root)` (`hash`, of which the signer's keys sign
 * its composite digest, `getSliceWalletCompositeKeyDigest`), and each
 * operation's proof, in the order given, with each one's proposal hash
 * (`getSliceWalletRootProposalHash`): the proposals' root its one approval
 * names. The operations are final: every field their hash covers is set,
 * a paymaster's included. One leaf is its own root.
 */
export const getSliceWalletAccountChangeApproval = ({
  installHash,
  operations
}: {
  installHash: Hex
  operations: readonly SliceWalletAccountChangeProofed[]
}) => {
  // The modules are at one address on every chain.
  const validator = sliceWalletKernelAddresses.weightedValidator
  const leaves = operations.map((operation) =>
    getSliceWalletRootOperationApprovalHash({
      chainId: operation.chainId ?? 0,
      installHash,
      replayable: operation.chainId === null,
      userOperationHash: hashOf(operation),
      validator
    })
  )
  const { proofs, root } = getSliceWalletRootOperationsTree(leaves)
  return {
    hash: getSliceWalletRootOperationsApprovalHash({ root, validator }),
    proofs,
    proposals: operations.map(({ chainId, userOperation }) =>
      getSliceWalletRootProposalHash({
        chainId: chainId ?? 0,
        installHash,
        replayable: chainId === null,
        userOperation,
        validator
      })
    ),
    root
  }
}

/**
 * Every operation of the change signed with the one approval: each one's
 * signature is the approval of the root with its own proof, and its own
 * proposal hash as the proposals' root
 * (`encodeSliceWalletRootOperationsSignature`), in the order
 * `getSliceWalletAccountChangeApproval` was given them. The approval is the
 * signer's (`encodeSliceWalletRootApproval`) of its `hash`.
 */
export const signSliceWalletAccountChange = <
  const Operation extends SliceWalletAccountChangeProofed
>({
  approval,
  operations,
  proofs,
  proposals,
  root
}: {
  approval: Hex
  operations: readonly Operation[]
  proofs: readonly (readonly Hex[])[]
  proposals: readonly Hex[]
  root: Hex
}): Operation[] =>
  operations.map((operation, index) => {
    const proof = proofs[index]
    const proposal = proposals[index]
    if (proof === undefined || proposal === undefined)
      throw new Error("Every operation of a change has its proof.")
    return {
      ...operation,
      userOperation: {
        ...operation.userOperation,
        signature: encodeSliceWalletRootOperationsSignature({
          approvals: approval,
          proof,
          proposal: { proof: [], root: proposal },
          root
        })
      }
    }
  })

/**
 * A change's proof of its target, from its signed catch-up copy: the
 * signer, the install hash it signed under and the copy
 * (`buildSliceWalletAccountTargetProof`). Every operation of the change
 * proves the same; the copy names no chain.
 */
export const getSliceWalletAccountChangeProof = ({
  copy,
  installHash,
  signer
}: {
  copy: SliceWalletReplayableUserOperation
  installHash: Hex
  signer: SliceWalletRegisteredRootCredential
}) => {
  const proofSigner: SliceWalletAccountTargetSigner = {
    credentialIdHash: signer.credentialIdHash,
    installHash,
    publicKey: signer.publicKey
  }
  return buildSliceWalletAccountTargetProof({
    chainId: null,
    signer: proofSigner,
    userOperation: copy
  })
}
