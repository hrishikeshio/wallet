import { type Address, type Hex, isAddressEqual } from "viem"
import {
  buildSliceWalletAccountTargetCalls,
  getSliceWalletAccountTargetAuthority,
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetScope,
  holdsSliceWalletAccountTarget
} from "../accountTarget"
import { decodeKernelCalls } from "../kernel/execution"
import {
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget
} from "../protocol/accountTarget"
import {
  getSliceWalletAccountTargetKey,
  readSliceWalletAccountTargetMarkers
} from "../protocol/accountTargetMarkers"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionId
} from "../protocol/devicePermission"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRow,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import {
  getKernelReplayableRootNonceKey,
  splitKernelNonce
} from "../protocol/kernel"
import { buildRecoveryPermissionInitConfig } from "../protocol/recovery"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import {
  getSliceWalletRecoveryStopNonceKey,
  resolveSliceWalletRecoveryStopAction
} from "../recoveryStop"
import { getSliceWalletRegistryAccountCreation } from "../rotation/creation"
import { getSliceWalletRotationNonceKey } from "../rotation/operation"
import type { SliceWalletDeviceApproval } from "../types/device"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import type { SliceWalletRegistryCredential } from "../types/registry"
import type {
  SliceWalletRelayChainRefusal,
  SliceWalletRelayCreation,
  SliceWalletRelayOperation,
  SliceWalletRelayOperationCandidate,
  SliceWalletRelayPasskey,
  SliceWalletRelayPlan,
  SliceWalletRelayStep
} from "../types/relay"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountState
} from "../types/rotation"
import { sliceWalletRelayLimits } from "./limits"

const sameHex = (left: Hex, right: Hex) =>
  left.toLowerCase() === right.toLowerCase()

const sorted = <Value extends bigint | string>(values: Iterable<Value>) =>
  [...new Set(values)].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0
  )

const permissionIdOf = ({ credentialIdHash }: { credentialIdHash: Hex }) =>
  getSliceWalletDevicePermissionId(credentialIdHash).toLowerCase() as Hex

/**
 * How the account is created on `chainId`, from the ID registry's rows of
 * its passkeys and with no chain read: KernelFactory's call, and the root
 * and recovery method the account stands with where it has no code. No row
 * is trusted: each is tried, and only one whose creation derives the
 * account's own address (`assertSliceWalletAccountCreation`) answers. Null
 * when none does.
 */
export const getSliceWalletRelayCreation = async ({
  account,
  chainId,
  credentials
}: {
  account: Address
  chainId: number
  /** The registry's rows for the account's passkeys, in any order. */
  credentials: readonly Pick<
    SliceWalletRegistryCredential,
    | "accountIndex"
    | "credentialIdHash"
    | "factoryVersion"
    | "publicKey"
    | "recoveryGuardians"
  >[]
}): Promise<SliceWalletRelayCreation | null> => {
  for (const credential of credentials) {
    const call = await getSliceWalletRegistryAccountCreation({
      account,
      chainId,
      credentials: [credential]
    })
    if (call === null) continue
    const { recoveryGuardians } = credential
    return {
      call,
      recovery:
        recoveryGuardians === null
          ? null
          : {
              permissionId: (
                await buildRecoveryPermissionInitConfig({
                  chainId,
                  factoryVersion: credential.factoryVersion,
                  recoveryGuardians
                })
              ).permissionId,
              recoveryGuardians
            },
      root: {
        credentialIdHash: credential.credentialIdHash,
        publicKey: credential.publicKey
      }
    }
  }
  return null
}

/**
 * What a relay knows of the account's creation, as the target's own
 * functions take it: how the account stands where it has no code, and its
 * recovery method as the one a chain may hold besides the target's.
 */
const targetReadingOf = (creation: SliceWalletRelayCreation | null) => ({
  ...(creation === null
    ? {}
    : { creation: { recovery: creation.recovery, root: creation.root } }),
  recoveryMethods:
    creation === null || creation.recovery === null ? [] : [creation.recovery]
})

/**
 * Whether the chain `state` was read from is in line with the account's
 * `target`: the state shows every field applied
 * (`holdsSliceWalletAccountTarget`), read as a relay reads a chain
 * (`getSliceWalletRelayScope`). The chain's markers are not asked: anyone
 * can set them there by sending it another chain's batch.
 */
export const holdsSliceWalletRelayTarget = ({
  creation,
  state,
  target
}: {
  creation: SliceWalletRelayCreation | null
  state: SliceWalletAccountState
  target: SliceWalletAccountTarget
}) =>
  holdsSliceWalletAccountTarget({ ...targetReadingOf(creation), state, target })

/**
 * What the one read of a chain covers for a relay
 * (`readSliceWalletAccountState`'s scope): each of `passkeys` (the ones to
 * install, and every operation's signer) with its approvals' keys and its
 * own EntryPoint key, the root's, and, when the account has a target, its
 * markers and everything it touches (`getSliceWalletAccountTargetScope`,
 * with the creation's recovery method as the one a chain may still hold).
 * For each of `stops` (the stop the request names for the chain, and the
 * account's stored ones): the stop's own key, the key of the request it
 * ends, and its signer's device permission, with no approval for a signer
 * that is not among `passkeys`. Bounded by the request's own bounds and the
 * stored stops', whatever the account went through.
 */
export const getSliceWalletRelayScope = ({
  creation,
  passkeys,
  row,
  stops = []
}: {
  creation: SliceWalletRelayCreation | null
  passkeys: readonly Pick<SliceWalletRelayPasskey, "approvals" | "credential">[]
  row: SliceWalletAccountTargetRow | null
  stops?: readonly Pick<SliceWalletRecoveryStop, "request" | "signer">[]
}): SliceWalletAccountChangeScope => {
  // One stop of the request and the stored ones, at most.
  if (stops.length > sliceWalletRelayLimits.storedStops + 1)
    throw new Error("One read covers no more stops than an account keeps.")
  const covered = [
    ...passkeys,
    ...stops
      .filter(
        ({ signer }, index) =>
          !passkeys.some(({ credential }) =>
            sameHex(credential.credentialIdHash, signer.credentialIdHash)
          ) &&
          stops.findIndex((other) =>
            sameHex(other.signer.credentialIdHash, signer.credentialIdHash)
          ) === index
      )
      .map(({ signer }) => ({
        approvals: [],
        credential: {
          credentialIdHash: signer.credentialIdHash,
          publicKey: signer.publicKey
        }
      }))
  ]
  const stopKeys = stops.flatMap(({ request, signer }) => [
    getSliceWalletRecoveryStopNonceKey({
      requestKey: request.requestKey,
      signer
    }),
    getSliceWalletRecoveryNonceKey(request)
  ])
  if (row !== null) {
    const scope = getSliceWalletAccountTargetScope({
      passkeys: covered,
      recoveryMethods: targetReadingOf(creation).recoveryMethods,
      target: row.target
    })
    return { ...scope, keys: sorted([...scope.keys, ...stopKeys]) }
  }
  // No target: no markers, and no recovery method to compare.
  const devices = sorted(
    covered.map(({ credential }) => permissionIdOf(credential))
  )
  return {
    devicePermissionIds: devices,
    guardians: [],
    installNonceKeys: sorted(
      covered.flatMap(({ approvals, credential }) =>
        approvals.map(({ index }) =>
          getSliceWalletDeviceInstallNonceKey({
            approvalIndex: index,
            permissionId: permissionIdOf(credential)
          })
        )
      )
    ),
    keys: sorted([
      getKernelReplayableRootNonceKey(),
      ...devices.map((permissionId) =>
        getSliceWalletRotationNonceKey({ kind: "permission", permissionId })
      ),
      ...stopKeys
    ]),
    permissionIds: devices,
    proposals: [],
    recoveryPermissionIds: []
  }
}

const sameCall = (
  left: SliceWalletAccountTargetCall,
  right: { data?: Hex; to: Address; value?: bigint }
) =>
  isAddressEqual(left.to, right.to) &&
  left.value === (right.value ?? 0n) &&
  sameHex(left.data, right.data ?? "0x")

type StopOperation = Extract<SliceWalletRelayOperation, { kind: "stop" }>

/** A stored stop as the operation a chain's plan sends. */
const storedStopOperation = (
  chainId: number,
  { request, signer, userOperation }: SliceWalletRecoveryStop
): StopOperation => ({
  chainIds: [chainId],
  kind: "stop",
  request,
  signer,
  userOperation
})

/**
 * The approvals a stop's signer may be installed with: its row's. None for
 * a passkey the account removed, and none where its row is not at hand or
 * holds another key: such a signer is never installed, and its stop runs
 * only where a chain still holds it.
 */
const stopApprovalsOf = (
  passkeys: readonly SliceWalletRelayPasskey[],
  signer: SliceWalletRecoveryStop["signer"]
) => {
  const held = passkeys.find(
    ({ credential }) =>
      sameHex(credential.credentialIdHash, signer.credentialIdHash) &&
      sameHex(credential.publicKey, signer.publicKey)
  )
  return held === undefined || held.removed ? [] : held.approvals
}

type Refused = { reason: SliceWalletRelayChainRefusal; status: "refused" }

const refused = (reason: SliceWalletRelayChainRefusal): Refused => ({
  reason,
  status: "refused"
})

/**
 * What the relayer does on the chain `state` was read from, for one
 * account: a deployment where the account has no code, the installation of
 * each approved passkey the chain does not hold, and one operation, in that
 * order; `current` when the chain needs none of it; or why nothing is sent
 * there. Everything is decided from that one read, the registry's rows and
 * the request. Nothing here sends: the plan is simulated first.
 *
 * Only on a chain Slice pays for (`sponsored`) does it deploy, install or
 * send an operation that charges no fee. Elsewhere a chain without code is
 * `no_code`, a passkey to install is `not_sponsored`, an operation's signer
 * the chain only approved is `signer_without_authority`, an operation with
 * no fee is `not_sponsored`, and stored stops are passed over.
 *
 * - **Deployment**: only where there is no code, from `creation`
 *   (`no_creation` without one). Never alone under a replaced root: where
 *   the account's target names another main passkey than the creation's,
 *   the account is deployed only together with an operation that brings
 *   the chain to the target (`creation_root_replaced` otherwise).
 * - **Installation**, for each of `install` and for an operation's signer:
 *   nothing where the chain holds the passkey as its root or as a device;
 *   the approval the chain's root signed, unused there, where it holds
 *   one; otherwise `approval_not_valid_here`, or `signer_without_authority`
 *   for a signer.
 * - **Operation** (`operation`, at most one), by its kind. **A change** the
 *   account pays for asks three things of the chain: the account has code
 *   there, or is deployed first where Slice pays (`no_code`); its signer
 *   holds the chain as it signed, its root for a root's signature and a
 *   device for a device's, installed first where Slice pays and the chain
 *   only approved it (`signer_without_authority`); and EntryPoint's next
 *   nonce on its key is its own (`nonce_mismatch`). What its calls do is
 *   the account's to pay for: the simulation shows whether they ran. The
 *   stored proof as a change that ends with the stored target's markers is
 *   that target's proof: the chain's standing against the target is asked
 *   first and its calls last, as of a target operation.
 *   **A target operation**, checked in this order. Kernel's floor is 0
 *   (`floor_raised`). The chain is not marked above the target's version,
 *   nor at it with another target (`not_above_version`): the markers are a
 *   floor there, and say nothing else. A chain marked with exactly this
 *   target whose state shows every field applied
 *   (`holdsSliceWalletAccountTarget`) is `current`: in line is what the
 *   state says, never the markers. The signer holds the chain as it
 *   signed, its root for a root's signature, a device (installed first
 *   where it is only approved) for a device's (`signer_without_authority`).
 *   EntryPoint's next nonce on the operation's key is the operation's
 *   (`nonce_mismatch`). And the operation does what this chain needs
 *   (`not_this_chains_change` otherwise): every call
 *   `buildSliceWalletAccountTargetCalls` builds from the chain's state for
 *   the signer is among its calls, in the one operation that ends with the
 *   markers; the chain's root is the target's once it ran (a root that
 *   differs is set by the target's main passkey alone, so another
 *   passkey's operation would leave the chain behind, and is not sent);
 *   the chain does not carry the target's markers yet (set again they
 *   revert the batch: a chain marked and not in line takes its missing
 *   steps with no markers, in a passkey's next operation there). The
 *   target's root has no device permission after the operation, including
 *   when installed for that operation. An operation signed for chains in
 *   one state is never used to mark a chain
 *   in another.
 *   **A stop** (`resolveSliceWalletRecoveryStopAction`): never where the
 *   account has no code, and no deployment is made for it (`no_code`, the
 *   whole chain's answer when the request names the stop for it). A chain
 *   where a stop at sequence 0 finds the request's key at 2 or more is
 *   `current`, and so is one past a later stop's sequence. Otherwise the
 *   stop's own key stands at its sequence (`nonce_mismatch`) and the chain
 *   holds its signer the way it signed, a device being installed first
 *   where it is only approved (`signer_without_authority`). A stop needs
 *   nothing else of the chain: no version, no floor, no target.
 * - **Stored stops** (`stops`): on a chain the request names no operation
 *   for, the first of them that has something to do there is its
 *   operation (`source: "stop"`), before the stored proof. Each is sent on
 *   its signature alone, whoever signed it: its signer's row is looked for
 *   among `passkeys` only for its approvals, and a signer that was removed,
 *   or has no row at hand, is never installed: its stop runs where the
 *   chain still holds it. One that has nothing to do, or cannot run, is
 *   passed over without a word.
 *
 * A refusal of an operation the request named refuses the chain. The
 * stored proof (`source: "stored"`) is tried where the request names none
 * and no stored stop is sent: where it cannot run, the chain's deployment
 * and installations still do, and its refusal is the chain's only when
 * nothing else is to be done. With a target stored and no operation at
 * all, a chain whose state is behind the target is
 * `stored_proof_not_relayable`, whatever it is marked with.
 *
 * `state` must cover the request and `stops` (`getSliceWalletRelayScope`),
 * and every passkey of `install` and a target operation's signer must be
 * among `passkeys`. `stops` are entries the caller read and verified
 * (`getSliceWalletRelayStoredStops`); one of another account is passed
 * over.
 */
export const planSliceWalletRelay = ({
  account,
  chainId,
  creation,
  idOrigin,
  install = [],
  operation = null,
  passkeys,
  row,
  sponsored,
  state,
  stops: storedStops = []
}: {
  account: Address
  chainId: number
  /** How the account is created; null when no registry row derives it. */
  creation: SliceWalletRelayCreation | null
  idOrigin: string
  /** The passkeys to install, by credential id hash. */
  install?: readonly Hex[]
  /** The operation for this chain: the request's, or the stored proof. */
  operation?: SliceWalletRelayOperationCandidate | null
  /** The registry's rows of the passkeys named and of the signers. */
  passkeys: readonly SliceWalletRelayPasskey[]
  /** The account's stored target and its proof, or null for none. */
  row: SliceWalletAccountTargetRow | null
  /**
   * Whether Slice pays for this chain's deployment, hand-ins and
   * operations that charge no fee.
   */
  sponsored: boolean
  state: SliceWalletAccountState
  /** The account's stored stops, each read and verified by the caller. */
  stops?: readonly SliceWalletRecoveryStop[]
}): SliceWalletRelayPlan => {
  if (storedStops.length > sliceWalletRelayLimits.storedStops)
    throw new Error("A plan considers no more stops than an account keeps.")
  // A stored stop charges no fee: only a chain Slice pays for takes one.
  const stops = sponsored ? storedStops : []
  /** The operation the request itself names for this chain. */
  const named =
    operation !== null && operation.source !== "stored" ? operation : null
  if (!sponsored) {
    if (named !== null && named.operation.kind !== "change")
      return refused("not_sponsored")
    if (install.length > 0) return refused("not_sponsored")
    if (!state.deployed) return refused("no_code")
  }
  // A stop deploys nothing: a chain the request names one for is refused
  // where the account has no code, before any deployment is considered.
  if (!state.deployed && named?.operation.kind === "stop")
    return refused("no_code")
  if (!state.deployed && creation === null) return refused("no_creation")
  const rowOf = (credentialIdHash: Hex) => {
    const held = passkeys.find(({ credential }) =>
      sameHex(credential.credentialIdHash, credentialIdHash)
    )
    if (held === undefined)
      throw new Error("A relay's passkey has no registry row at hand.")
    return held
  }
  const authorityOf = (
    credential: SliceWalletRegisteredRootCredential,
    approvals: readonly SliceWalletDeviceApproval[]
  ) =>
    getSliceWalletAccountTargetAuthority({
      account,
      approvals,
      // Read only where the account has no code, where a creation is known.
      creationRoot: creation?.root ?? credential,
      credential,
      idOrigin,
      state
    })
  /** How a passkey comes to act on this chain, or null when it cannot. */
  const holdOf = ({ approvals, credential }: SliceWalletRelayPasskey) => {
    const authority = authorityOf(credential, approvals)
    if (authority !== "approved") return authority
    // The one approval that counts here: each is tried alone.
    const approval = approvals.find(
      (candidate) => authorityOf(credential, [candidate]) === "approved"
    )
    return approval === undefined ? null : { approval, credential }
  }

  const steps: SliceWalletRelayStep[] = state.deployed
    ? []
    : [{ kind: "deploy" }]
  const installed = new Set<string>()
  const planInstall = ({
    approval,
    credential
  }: {
    approval: SliceWalletDeviceApproval
    credential: SliceWalletRegisteredRootCredential
  }) => {
    const id = credential.credentialIdHash.toLowerCase()
    if (installed.has(id)) return
    installed.add(id)
    steps.push({ approval, credential, kind: "install" })
  }
  for (const credentialIdHash of install) {
    const hold = holdOf(rowOf(credentialIdHash))
    if (hold === null) return refused("approval_not_valid_here")
    if (hold !== "root" && hold !== "device") planInstall(hold)
  }

  type Outcome =
    | Refused
    | { status: "current" }
    | { status: "planned"; steps: readonly SliceWalletRelayStep[] }

  /** A stop's part of the plan: a refusal, nothing, or its steps. */
  const planStop = (
    relayed: StopOperation,
    source: SliceWalletRelayOperationCandidate["source"]
  ): Outcome => {
    const { request, signer, userOperation } = relayed
    const credential = {
      credentialIdHash: signer.credentialIdHash,
      publicKey: signer.publicKey
    }
    const approvals = stopApprovalsOf(passkeys, signer)
    const { sequence } = splitKernelNonce(userOperation.nonce)
    const action = resolveSliceWalletRecoveryStopAction({
      approvals,
      idOrigin,
      state,
      stop: { request, sequence, signer, userOperation }
    })
    const send: SliceWalletRelayStep = {
      kind: "operation",
      operation: relayed,
      source
    }
    if (action === "no_code") return refused("no_code")
    if (action === "ended") return { status: "current" }
    // Past a later stop's sequence its bytes ran here, or another's did:
    // nothing tells, and nothing is to be sent. At sequence 0 the request
    // is not ended (`ended` is asked first) and these bytes never will be.
    if (action === "spent")
      return sequence === 0n ? refused("nonce_mismatch") : { status: "current" }
    if (action === "earlier_stop_missing") return refused("nonce_mismatch")
    if (action === "signer_without_authority")
      return refused("signer_without_authority")
    if (action === "send") return { status: "planned", steps: [send] }
    if (action === "install_then_send") {
      const hold = holdOf({ approvals, credential, removed: false })
      if (hold === null || hold === "root" || hold === "device")
        return refused("signer_without_authority")
      return {
        status: "planned",
        steps: [
          ...(installed.has(credential.credentialIdHash.toLowerCase())
            ? []
            : [{ ...hold, kind: "install" as const }]),
          send
        ]
      }
    }
    // Every action is named above: anything else plans nothing.
    throw new Error("A stop comes to no such action.")
  }

  type Relayed = Extract<
    SliceWalletRelayOperation,
    { kind: "change" | "target" }
  >
  /** The chain against the stored target: a refusal, `current`, or the target. */
  const standOnTarget = ():
    | Refused
    | { status: "current" }
    | SliceWalletAccountTarget => {
    if (row === null) throw new Error("A target operation needs the target.")
    const target = parseSliceWalletAccountTarget(row.target)
    const markers = getSliceWalletAccountTargetMarkers({
      state,
      targetHash: hashSliceWalletAccountTarget(target)
    })
    if (markers.floor !== 0n) return refused("floor_raised")
    // The markers are a floor: a chain marked above the target's version, or
    // at it with another target, takes nothing of this row. They never say
    // a chain is in line: its state does.
    const marked =
      BigInt(target.version) === markers.version && markers.holdsTarget === true
    if (BigInt(target.version) <= markers.version && !marked)
      return refused("not_above_version")
    if (marked && holdsSliceWalletRelayTarget({ creation, state, target }))
      return { status: "current" }
    return target
  }

  /** Whether an operation ends with the stored target's two markers. */
  const marksStoredTarget = ({ userOperation }: Relayed) => {
    if (row === null) return false
    const markers = readSliceWalletAccountTargetMarkers({
      account,
      callData: userOperation.callData
    })
    const target = parseSliceWalletAccountTarget(row.target)
    return (
      markers !== null &&
      markers.version === target.version &&
      markers.targetKey ===
        getSliceWalletAccountTargetKey(hashSliceWalletAccountTarget(target))
    )
  }

  /** The signer's hold and the nonce: a refusal, or the approval to hand in. */
  const standOf = ({ signer, userOperation }: Relayed) => {
    // The key that signed, with the approvals its row holds.
    const hold = holdOf({
      ...rowOf(signer.credentialIdHash),
      credential: {
        credentialIdHash: signer.credentialIdHash,
        publicKey: signer.publicKey
      }
    })
    // The validation the signature was made under must be how the signer
    // holds this chain (Kernel checks no other), and only Slice hands an
    // approval in.
    if (
      hold === null ||
      (signer.kind === "root") !== (hold === "root") ||
      (!sponsored && hold !== "root" && hold !== "device")
    )
      return refused("signer_without_authority")
    const { key, sequence } = splitKernelNonce(userOperation.nonce)
    const stands = state.nonces.get(key)
    if (stands === undefined)
      throw new Error("The chain was read without the operation's key.")
    if (stands !== sequence) return refused("nonce_mismatch")
    return { first: hold === "root" || hold === "device" ? null : hold }
  }

  /** Whether the operation is the one change this chain needs to reach `target`. */
  const doesTargetChange = (
    target: SliceWalletAccountTarget,
    { signer, userOperation }: Relayed,
    installsActing: boolean
  ) => {
    let calls: ReturnType<typeof decodeKernelCalls>
    let needed: ReturnType<typeof buildSliceWalletAccountTargetCalls>
    try {
      calls = decodeKernelCalls(userOperation.callData)
      needed = buildSliceWalletAccountTargetCalls({
        // The signer is the passkey that acts: the root's step is built
        // for the target's own root, and for no other passkey.
        acting: {
          credentialIdHash: signer.credentialIdHash,
          publicKey: signer.publicKey
        },
        chainId,
        ...targetReadingOf(creation),
        installsActing,
        state,
        target
      })
    } catch {
      // A chain whose settings no change of this signer's can be built
      // from: its root is neither the target's nor the creation's, and only
      // the target's main passkey applies anything there.
      return false
    }
    const carries = (call: SliceWalletAccountTargetCall) =>
      calls.some((candidate) => sameCall(call, candidate))
    return !(
      // The operation ends with the target's markers. A chain that carries
      // them and is not in line (anyone can send it another chain's batch)
      // would revert it: its missing steps go with no markers, in a
      // passkey's next operation there.
      needed.marked ||
      // The chain needs more than one operation: plain changes first, and
      // the markers only from a read that shows them applied.
      !needed.final ||
      // The chain's root differs and is not this signer's to set: the
      // operation would mark a chain it leaves behind on the main passkey.
      needed.rootLeft ||
      !needed.calls.every(carries)
    )
  }

  /**
   * A target operation's part of the plan, or a change's. The stored proof
   * as a change, ending with the target's markers, is checked as a target
   * operation is; any other change's calls are the account's to pay for.
   */
  const planRelayed = (
    relayed: Relayed,
    source: SliceWalletRelayOperationCandidate["source"]
  ): Outcome => {
    const target =
      relayed.kind === "target" ||
      (source === "stored" && marksStoredTarget(relayed))
        ? standOnTarget()
        : null
    if (target !== null && "status" in target) return target
    const stand = standOf(relayed)
    if ("status" in stand) return stand
    const { first } = stand
    if (target !== null && !doesTargetChange(target, relayed, first !== null))
      return refused("not_this_chains_change")
    return {
      status: "planned",
      steps: [
        ...(first === null ||
        installed.has(first.credential.credentialIdHash.toLowerCase())
          ? []
          : [{ ...first, kind: "install" as const }]),
        { kind: "operation", operation: relayed, source }
      ]
    }
  }

  /** An operation's part of the plan, by its kind and by no other rule. */
  const planOperation = ({
    operation: relayed,
    source
  }: SliceWalletRelayOperationCandidate): Outcome => {
    if (relayed.kind === "change") return planRelayed(relayed, source)
    // Only Slice pays for an operation that charges no fee.
    if (!sponsored) return refused("not_sponsored")
    if (relayed.kind === "target") return planRelayed(relayed, source)
    if (relayed.kind === "stop") return planStop(relayed, source)
    throw new Error("The relayer plans no such operation.")
  }

  /** The first stored stop that has something to do here, as planned. */
  const planStoredStop = () => {
    for (const stop of stops) {
      // An entry of another account is none of this one's.
      if (!isAddressEqual(stop.userOperation.sender, account)) continue
      const planned = planStop(storedStopOperation(chainId, stop), "stop")
      if (planned.status === "planned") return planned
    }
    return null
  }

  // The stored proof is tried only where it is one Slice may send here: an
  // operation the account pays for, or any where Slice pays.
  const stored =
    operation === null ||
    named !== null ||
    (!sponsored && operation.operation.kind !== "change")
      ? null
      : operation
  const outcome =
    named !== null
      ? planOperation(named)
      : (planStoredStop() ?? (stored === null ? null : planOperation(stored)))
  const rootReplaced =
    row !== null &&
    creation !== null &&
    !sameHex(row.target.root.publicKey, creation.root.publicKey)
  // A chain deployed now would answer to a passkey the account moved on
  // from, unless the same plan brings it to the target.
  if (!state.deployed && rootReplaced && outcome?.status !== "planned")
    return refused("creation_root_replaced")
  if (outcome?.status === "refused" && named !== null) return outcome
  if (outcome?.status === "planned") steps.push(...outcome.steps)
  if (steps.length > 0) return { status: "planned", steps }
  // Nothing to send: the stored proof's refusal, when it had one.
  if (outcome?.status === "refused") return outcome
  // No operation at all: whether the chain is behind is what its state
  // says, whatever it is marked with.
  if (
    outcome === null &&
    row !== null &&
    !holdsSliceWalletRelayTarget({
      creation,
      state,
      target: parseSliceWalletAccountTarget(row.target)
    })
  )
    return refused("stored_proof_not_relayable")
  return { status: "current" }
}

/**
 * Every step a request could come to on one chain, whatever the chain's
 * state: on a chain Slice pays for (`sponsored`), its deployment and the
 * installation of each named passkey and of the operation's signer from
 * each approval its row holds; and the operation.
 * Where the request names no operation for the chain, each stored stop
 * too, with its signer's installations unless the signer was removed.
 * Their transactions' fingerprints are how a request finds what an earlier
 * one already sent for it. At most one deployment, four approvals for each
 * of five passkeys and of each stored stop's signer, one operation and the
 * stored stops: 62 steps.
 */
export const listSliceWalletRelaySteps = ({
  account,
  chainId,
  creation,
  install = [],
  operation = null,
  passkeys,
  sponsored,
  stops = []
}: {
  account: Address
  chainId: number
  creation: SliceWalletRelayCreation | null
  install?: readonly Hex[]
  operation?: SliceWalletRelayOperationCandidate | null
  passkeys: readonly SliceWalletRelayPasskey[]
  sponsored: boolean
  stops?: readonly SliceWalletRecoveryStop[]
}): SliceWalletRelayStep[] => {
  // A stored stop is considered only where the request names no operation,
  // and only where Slice pays for it.
  const stored =
    !sponsored || (operation !== null && operation.source !== "stored")
      ? []
      : stops.filter(({ userOperation }) =>
          isAddressEqual(userOperation.sender, account)
        )
  const named = sorted(
    [
      ...install,
      ...(operation === null || operation.operation.signer.kind === "root"
        ? []
        : [operation.operation.signer.credentialIdHash]),
      ...stored
        .filter(
          ({ signer }) =>
            signer.kind === "device" &&
            stopApprovalsOf(passkeys, signer).length > 0
        )
        .map(({ signer }) => signer.credentialIdHash)
    ].map((credentialIdHash) => credentialIdHash.toLowerCase() as Hex)
  )
  return [
    ...(creation === null || !sponsored ? [] : [{ kind: "deploy" as const }]),
    ...(sponsored ? passkeys : [])
      .filter(({ credential }) =>
        named.includes(credential.credentialIdHash.toLowerCase() as Hex)
      )
      .flatMap(({ approvals, credential }) =>
        approvals.map((approval) => ({
          approval,
          credential,
          kind: "install" as const
        }))
      ),
    ...(operation === null
      ? []
      : [{ kind: "operation" as const, ...operation }]),
    ...stored.map((stop) => ({
      kind: "operation" as const,
      operation: storedStopOperation(chainId, stop),
      source: "stop" as const
    }))
  ]
}

/** The operation a relay sends on `chainId`, among the request's. */
export const getSliceWalletRelayOperationFor = ({
  chainId,
  operations
}: {
  chainId: number
  operations: readonly SliceWalletRelayOperation[]
}): SliceWalletRelayOperationCandidate | null => {
  const source = operations.findIndex(({ chainIds }) =>
    chainIds.includes(chainId)
  )
  const operation = operations[source]
  return operation === undefined ? null : { operation, source }
}
