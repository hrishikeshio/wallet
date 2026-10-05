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
  "verified"
]
const sessionKeys = new Set([
  "accounts",
  "chainIds",
  "credentialIdHash",
  "credentialPublicKey",
  "idCredential",
  "recoverySignerAddress",
  "signer"
])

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
      parsed.chainIds.length > 2 ||
      new Set(parsed.chainIds).size !== parsed.chainIds.length ||
      parsed.chainIds.some(
        (chainId) => !Number.isSafeInteger(chainId) || chainId <= 0
      ) ||
      !isHex(parsed.credentialIdHash ?? "", { strict: true }) ||
      hexToBytes(parsed.credentialIdHash as Hex).length !== 32 ||
      !isHex(parsed.credentialPublicKey ?? "", { strict: true }) ||
      hexToBytes(parsed.credentialPublicKey as Hex).length !== 65 ||
      !isAddress(parsed.recoverySignerAddress ?? "") ||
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
      const proposals: readonly Partial<SliceWalletRecoveryProposalRecord>[] =
        Array.isArray(account.proposals) ? account.proposals : []
      if (
        !Array.isArray(account.proposals) ||
        (account.phase === "verified" && proposals.length > 0) ||
        new Set(proposals.map((proposal) => proposal?.chainId)).size !==
          proposals.length
      ) {
        return null
      }
      for (const proposal of proposals) {
        if (
          typeof proposal !== "object" ||
          proposal === null ||
          proposal.chainId === undefined ||
          !parsed.chainIds.includes(proposal.chainId) ||
          proposal.callData === undefined ||
          proposal.nonce === undefined ||
          proposal.permissionId === undefined ||
          proposal.submissionHash === undefined ||
          !isHex(proposal.callData, { strict: true }) ||
          !/^\d+$/.test(proposal.nonce) ||
          !isHex(proposal.permissionId, { strict: true }) ||
          !isHex(proposal.submissionHash, { strict: true }) ||
          hexToBytes(proposal.submissionHash).length !== 32
        ) {
          return null
        }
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
  recoverySignerAddress,
  storage
}: {
  chainIds: readonly number[]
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
    session.chainIds.join(",") !== chainIds.join(",") ||
    session.credentialIdHash.toLowerCase() !== credentialIdHash.toLowerCase() ||
    session.credentialPublicKey.toLowerCase() !==
      credentialPublicKey.toLowerCase() ||
    session.recoverySignerAddress.toLowerCase() !==
      recoverySignerAddress.toLowerCase()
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
 * Records one chain's proposal for `account`. A proposal for the same
 * replacement passkey joins the ones already sent on other chains; one for
 * another passkey starts the account's recovery over.
 */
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
  const joins =
    existing !== undefined &&
    existing.phase === "rotation_proposed" &&
    existing.temporaryCredential.credentialIdHash.toLowerCase() ===
      credential.credentialIdHash.toLowerCase()
  const next = {
    ...session,
    accounts: [
      ...session.accounts.filter(
        (candidate) => candidate.accountIndex !== accountIndex
      ),
      {
        account,
        accountIndex,
        phase: "rotation_proposed" as const,
        proposals: [
          ...(joins
            ? existing.proposals.filter(
                ({ chainId }) => chainId !== proposal.chainId
              )
            : []),
          proposal
        ].sort(
          (left, right) =>
            session.chainIds.indexOf(left.chainId) -
            session.chainIds.indexOf(right.chainId)
        ),
        temporaryCredential: credential
      }
    ].sort((left, right) => left.accountIndex - right.accountIndex)
  } satisfies SliceWalletRecoverySession
  saveSliceWalletRecoverySession(storage, next)
  return next
}
