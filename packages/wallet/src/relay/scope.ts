import type { Address, Hex } from "viem"
import {
  getSliceWalletAccountTargetScope,
  holdsSliceWalletAccountTarget
} from "../accountTarget"
import { sliceWalletAccountTargetVersionKey } from "../protocol/accountTargetMarkers"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetRow,
  SliceWalletRegisteredRootCredential
} from "../protocol/index"
import { getSliceWalletP256SignerId } from "../protocol/p256Server"
import { buildRecoveryPermissionInitConfig } from "../protocol/recovery"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import { getSliceWalletRecoveryNonceKey } from "../recovery"
import { getSliceWalletRecoveryStopNonceKey } from "../recoveryStop"
import { getSliceWalletRegistryAccountCreation } from "../rotation/creation"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import type { SliceWalletRegistryCredential } from "../types/registry"
import type {
  SliceWalletRelayCreation,
  SliceWalletRelayPasskey
} from "../types/relay"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountState
} from "../types/rotation"
import { sliceWalletRelayLimits } from "./limits"

const sorted = <Value extends bigint | string>(values: Iterable<Value>) =>
  [...new Set(values)].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0
  )

/**
 * How the account is created on `chainId`, from the ID registry's rows of
 * its passkeys and with no chain read: KernelFactory's call, and the owners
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
      // The passkey whose row derives the account is its one owner there.
      owners: [
        {
          credentialIdHash: credential.credentialIdHash,
          publicKey: credential.publicKey
        }
      ],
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
export const targetReadingOf = (creation: SliceWalletRelayCreation | null) => ({
  ...(creation === null
    ? {}
    : { creation: { owners: creation.owners, recovery: creation.recovery } }),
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
 * (`readSliceWalletAccountState`'s scope): both rotation keys and the
 * target's version marker; the owner slot of each of `passkeys` (every
 * operation's signer), of the creation's owners and of each stop's signer;
 * when the account has a target, its markers and everything it touches
 * (`getSliceWalletAccountTargetScope`, with the creation's recovery method
 * as the one a chain may still hold); and for each of `stops` (the stop the
 * request names for the chain, and the account's stored ones) the stop's
 * own key and the key of the request it ends. Bounded by the request's own
 * bounds and the stored stops', whatever the account went through.
 */
export const getSliceWalletRelayScope = ({
  creation,
  passkeys,
  row,
  stops = []
}: {
  creation: SliceWalletRelayCreation | null
  passkeys: readonly Pick<SliceWalletRelayPasskey, "credential">[]
  row: SliceWalletAccountTargetRow | null
  stops?: readonly Pick<SliceWalletRecoveryStop, "request" | "signer">[]
}): SliceWalletAccountChangeScope => {
  // One stop of the request and the stored ones, at most.
  if (stops.length > sliceWalletRelayLimits.storedStops + 1)
    throw new Error("One read covers no more stops than an account keeps.")
  const covered: SliceWalletRegisteredRootCredential[] = [
    ...passkeys.map(({ credential }) => credential),
    ...(creation?.owners ?? []),
    ...stops.map(({ signer }) => ({
      credentialIdHash: signer.credentialIdHash,
      publicKey: signer.publicKey
    }))
  ]
  const stopKeys = stops.flatMap(({ request }) => [
    getSliceWalletRecoveryStopNonceKey({ requestKey: request.requestKey }),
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
  // No target: no target marker, and the creation's recovery method alone.
  return {
    guardians: [],
    installNonceKeys: [sliceWalletAccountTargetVersionKey],
    keys: sorted([
      sliceWalletChainRotationNonceKey,
      sliceWalletReplayableRotationNonceKey,
      ...stopKeys
    ]),
    owners: sorted(
      covered.map(
        ({ publicKey }) =>
          getSliceWalletP256SignerId(publicKey).toLowerCase() as Address
      )
    ),
    permissionIds:
      creation?.recovery == null
        ? []
        : [creation.recovery.permissionId.toLowerCase() as Hex],
    proposals: []
  }
}
