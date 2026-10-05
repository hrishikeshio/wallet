import { type Address, type Hex, hexToBytes, isAddress, isHex } from "viem"
import type {
  SliceWalletRecoveryProposalRecord,
  SliceWalletRecoverySession,
  SliceWalletRecoverySessionCredential,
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
  "rotation_proposed",
  "rotation_executed",
  "id_credential_registered",
  "id_rotation_proposed",
  "verified"
]
const sessionKeys = new Set([
  "accounts",
  "chainId",
  "credentialIdHash",
  "credentialPublicKey",
  "idCredential",
  "recoverySignerAddress",
  "signer",
  "temporaryCredential"
])

export const parseSliceWalletRecoverySession = (
  value: string | null
): SliceWalletRecoverySession | null => {
  if (value === null) return null
  try {
    const parsed = JSON.parse(value) as Partial<SliceWalletRecoverySession>
    if (
      Object.keys(parsed).some((key) => !sessionKeys.has(key)) ||
      !Number.isSafeInteger(parsed.chainId) ||
      (parsed.chainId ?? 0) <= 0 ||
      !isHex(parsed.credentialIdHash ?? "", { strict: true }) ||
      hexToBytes(parsed.credentialIdHash as Hex).length !== 32 ||
      !isHex(parsed.credentialPublicKey ?? "", { strict: true }) ||
      hexToBytes(parsed.credentialPublicKey as Hex).length !== 65 ||
      !isAddress(parsed.recoverySignerAddress ?? "") ||
      (parsed.signer !== undefined && parsed.signer !== "wallet") ||
      !isCredential(parsed.temporaryCredential ?? {}) ||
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
        (account.temporaryCredential !== undefined &&
          !isCredential(account.temporaryCredential)) ||
        (account.verifiedRootPublicKey !== undefined &&
          (account.phase !== "verified" ||
            !/^0x04[\da-f]{128}$/i.test(account.verifiedRootPublicKey)))
      ) {
        return null
      }
      indexes.add(account.accountIndex)
      if (account.proposal === null) continue
      if (
        !isHex(account.proposal.callData, { strict: true }) ||
        !/^\d+$/.test(account.proposal.nonce) ||
        !isHex(account.proposal.permissionId, { strict: true }) ||
        !isHex(account.proposal.submissionHash, { strict: true }) ||
        hexToBytes(account.proposal.submissionHash).length !== 32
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
  chainId,
  credentialIdHash,
  credentialPublicKey,
  recoverySignerAddress,
  storage
}: {
  chainId: number
  credentialIdHash: Hex
  credentialPublicKey: Hex
  recoverySignerAddress: Address
  storage: Storage
}) => {
  const session = parseSliceWalletRecoverySession(
    storage.getItem(sliceWalletRecoverySessionStorageKey)
  )
  if (session === null) return null
  if (
    session.chainId !== chainId ||
    session.credentialIdHash.toLowerCase() !== credentialIdHash.toLowerCase() ||
    session.credentialPublicKey.toLowerCase() !==
      credentialPublicKey.toLowerCase() ||
    session.recoverySignerAddress.toLowerCase() !==
      recoverySignerAddress.toLowerCase()
  ) {
    throw new Error("The saved recovery session belongs to another bundle.")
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

export const checkpointSliceWalletRecoveryProposal = ({
  account,
  accountIndex,
  credential,
  proposal,
  session,
  storage
}: {
  account: Address
  accountIndex: number
  credential: SliceWalletRecoverySessionCredential
  proposal: SliceWalletRecoveryProposalRecord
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
      ...session.accounts
        .filter((candidate) => candidate.accountIndex !== accountIndex)
        .map((candidate) => ({
          ...candidate,
          temporaryCredential:
            candidate.temporaryCredential ?? session.temporaryCredential
        })),
      {
        account,
        accountIndex,
        phase: "rotation_proposed" as const,
        proposal,
        temporaryCredential: credential
      }
    ].sort((left, right) => left.accountIndex - right.accountIndex),
    temporaryCredential: credential
  } satisfies SliceWalletRecoverySession
  saveSliceWalletRecoverySession(storage, next)
  return next
}
