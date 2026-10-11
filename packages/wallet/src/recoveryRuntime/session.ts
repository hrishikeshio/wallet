import { type Address, type Hex, hexToBytes, isAddress, isHex } from "viem"
import { parseSliceWalletRecoveryNonce } from "../recovery"
import { parseSliceWalletReplayableUserOperation } from "../rotation/serialization"
import type {
  SliceWalletRecoverySession,
  SliceWalletRecoverySessionCredential,
  SliceWalletRecoverySessionRequest,
  SliceWalletRecoverySiblingPhase
} from "../types/recoveryRuntime"

export const sliceWalletRecoverySessionStorageKey =
  "slice-wallet-recovery-session"

const isCredential = (value: Partial<SliceWalletRecoverySessionCredential>) =>
  typeof value.credentialId === "string" &&
  value.credentialId.length > 0 &&
  isHex(value.credentialIdHash ?? "", { strict: true }) &&
  hexToBytes(value.credentialIdHash as Hex).length === 32 &&
  isHex(value.credentialPublicKey ?? "", { strict: true }) &&
  hexToBytes(value.credentialPublicKey as Hex).length === 65

const phases: readonly SliceWalletRecoverySiblingPhase[] = [
  "requested",
  "rotation_proposed",
  "rotation_executed",
  "verified"
]
const sessionKeys = new Set([
  "accounts",
  "chainIds",
  "credentialIdHash",
  "credentialPublicKey",
  "guardianAddress",
  "idCredential",
  "signer"
])

/** Every chain a session may name: far more than any environment has. */
const maxSessionChains = 16

/**
 * A journaled request, checked as the runtime relies on it: both operations
 * well formed, for the same account, on one request key of the permission
 * (the creation at sequence 0, the execution at 1), and the execution
 * exactly the proposal the creation records.
 */
const isRequest = (
  value: Partial<SliceWalletRecoverySessionRequest>,
  account: Address
) => {
  try {
    if (
      typeof value !== "object" ||
      value === null ||
      !/^\d+$/.test(value.configurationEpoch ?? "") ||
      value.proposal === undefined ||
      !isHex(value.proposal.callData, { strict: true }) ||
      !/^\d+$/.test(value.proposal.nonce) ||
      !isHex(value.proposal.permissionId, { strict: true })
    )
      return false
    const creation = parseSliceWalletReplayableUserOperation(value.creation)
    const execution = parseSliceWalletReplayableUserOperation(value.execution)
    const request = parseSliceWalletRecoveryNonce(creation.nonce)
    return (
      creation.sender.toLowerCase() === account.toLowerCase() &&
      execution.sender.toLowerCase() === account.toLowerCase() &&
      request !== null &&
      request.sequence === 0n &&
      request.permissionId.toLowerCase() ===
        value.proposal.permissionId.toLowerCase() &&
      creation.nonce + 1n === execution.nonce &&
      execution.nonce === BigInt(value.proposal.nonce) &&
      execution.callData.toLowerCase() === value.proposal.callData.toLowerCase()
    )
  } catch {
    return false
  }
}

const isRequests = (
  requests: readonly SliceWalletRecoverySessionRequest[],
  account: Address,
  chainIds: readonly number[]
) => {
  if (!Array.isArray(requests) || requests.length === 0 || requests.length > 16)
    return false
  const covered = requests.flatMap((request) => request.chainIds ?? [])
  const [first] = requests
  return (
    covered.length === chainIds.length &&
    new Set(covered).size === covered.length &&
    chainIds.every((chainId) => covered.includes(chainId)) &&
    requests.every(
      (request) =>
        Array.isArray(request.chainIds) &&
        request.chainIds.length > 0 &&
        isRequest(request, account) &&
        // One request: the same proposal on every chain, signed once per
        // guardian epoch.
        first !== undefined &&
        BigInt(request.proposal.nonce) === BigInt(first.proposal.nonce) &&
        request.proposal.callData.toLowerCase() ===
          first.proposal.callData.toLowerCase() &&
        request.proposal.permissionId.toLowerCase() ===
          first.proposal.permissionId.toLowerCase()
    )
  )
}

export const parseSliceWalletRecoverySession = (
  value: string | null
): SliceWalletRecoverySession | null => {
  if (value === null) return null
  try {
    const parsed = JSON.parse(value) as Partial<SliceWalletRecoverySession>
    if (
      Object.keys(parsed).some((key) => !sessionKeys.has(key)) ||
      !Array.isArray(parsed.chainIds) ||
      parsed.chainIds.length === 0 ||
      parsed.chainIds.length > maxSessionChains ||
      new Set(parsed.chainIds).size !== parsed.chainIds.length ||
      parsed.chainIds.some(
        (chainId) => !Number.isSafeInteger(chainId) || chainId <= 0
      ) ||
      !isHex(parsed.credentialIdHash ?? "", { strict: true }) ||
      hexToBytes(parsed.credentialIdHash as Hex).length !== 32 ||
      !isHex(parsed.credentialPublicKey ?? "", { strict: true }) ||
      hexToBytes(parsed.credentialPublicKey as Hex).length !== 65 ||
      !isAddress(parsed.guardianAddress ?? "") ||
      (parsed.signer !== undefined && parsed.signer !== "wallet") ||
      (parsed.idCredential !== null &&
        !isCredential(parsed.idCredential ?? {})) ||
      !Array.isArray(parsed.accounts) ||
      parsed.accounts.length === 0 ||
      parsed.accounts.length > 32
    ) {
      return null
    }
    const indexes = new Set<number>()
    for (const account of parsed.accounts) {
      if (
        !isAddress(account.account ?? "") ||
        !Number.isInteger(account.accountIndex) ||
        account.accountIndex < 0 ||
        account.accountIndex > 31 ||
        indexes.has(account.accountIndex) ||
        !phases.includes(account.phase) ||
        (account.invalidatedEpoch !== undefined &&
          (!Number.isSafeInteger(account.invalidatedEpoch) ||
            account.invalidatedEpoch < 1)) ||
        !isCredential(account.temporaryCredential ?? {}) ||
        (account.phase === "verified"
          ? !/^0x04[\da-f]{128}$/i.test(account.verifiedRootPublicKey ?? "")
          : account.verifiedRootPublicKey !== undefined)
      ) {
        return null
      }
      indexes.add(account.accountIndex)
      // A verified recovery keeps no request; every other phase has one.
      if (
        account.phase === "verified"
          ? account.requests !== undefined
          : account.requests === undefined ||
            !isRequests(
              account.requests,
              account.account,
              parsed.chainIds ?? []
            )
      ) {
        return null
      }
    }
    return parsed as SliceWalletRecoverySession
  } catch {
    return null
  }
}

export const loadSliceWalletRecoverySession = ({
  chainIds,
  credentialIdHash,
  credentialPublicKey,
  guardianAddress,
  storage
}: {
  chainIds: readonly number[]
  credentialIdHash: Hex
  credentialPublicKey: Hex
  guardianAddress: Address
  storage: Storage
}) => {
  const session = parseSliceWalletRecoverySession(
    storage.getItem(sliceWalletRecoverySessionStorageKey)
  )
  if (session === null) return null
  if (
    session.chainIds.join(",") !== chainIds.join(",") ||
    session.credentialIdHash.toLowerCase() !== credentialIdHash.toLowerCase() ||
    session.credentialPublicKey.toLowerCase() !==
      credentialPublicKey.toLowerCase() ||
    session.guardianAddress.toLowerCase() !== guardianAddress.toLowerCase()
  ) {
    throw new Error("The saved recovery session belongs to another recovery.")
  }
  return session
}

export const retryExpiredRegistryChallenge = async <Result>(
  request: () => Promise<Result>
) => {
  try {
    return await request()
  } catch (error) {
    if (
      !(error instanceof Error) ||
      !/challenge.+(?:expired|missing)|(?:expired|missing).+challenge/i.test(
        error.message
      )
    ) {
      throw error
    }
    return request()
  }
}

export const saveSliceWalletRecoverySession = (
  storage: Storage,
  session: SliceWalletRecoverySession
) => {
  const serialized = JSON.stringify(session)
  if (serialized.includes("recoveryPrivateKey")) {
    throw new Error("Recovery sessions must never persist recovery secrets.")
  }
  if (parseSliceWalletRecoverySession(serialized) === null) {
    throw new Error("Recovery session is invalid.")
  }
  storage.setItem(sliceWalletRecoverySessionStorageKey, serialized)
}

/**
 * Journals `account`'s request, before anyone signs it or anything is sent:
 * a retry reuses it, its passkey and its hashes. A request for another
 * passkey replaces the account's earlier one.
 */
export const checkpointSliceWalletRecoveryRequest = ({
  account,
  accountIndex,
  credential,
  phase = "requested",
  requests,
  session,
  storage
}: {
  account: Address
  accountIndex: number
  credential: SliceWalletRecoverySessionCredential
  phase?: Exclude<SliceWalletRecoverySiblingPhase, "verified">
  requests: readonly SliceWalletRecoverySessionRequest[]
  session: SliceWalletRecoverySession
  storage: Storage
}) => {
  const existing = session.accounts.find(
    (candidate) => candidate.accountIndex === accountIndex
  )
  if (
    existing !== undefined &&
    existing.account.toLowerCase() !== account.toLowerCase()
  ) {
    throw new Error("The saved recovery checkpoint belongs to another account.")
  }
  const next = {
    ...session,
    accounts: [
      ...session.accounts.filter(
        (candidate) => candidate.accountIndex !== accountIndex
      ),
      {
        account,
        accountIndex,
        phase,
        requests,
        temporaryCredential: credential
      }
    ].sort((left, right) => left.accountIndex - right.accountIndex)
  } satisfies SliceWalletRecoverySession
  saveSliceWalletRecoverySession(storage, next)
  return next
}
