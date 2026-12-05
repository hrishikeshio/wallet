import {
  type Address,
  getAddress,
  isAddressEqual,
  keccak256,
  stringToHex
} from "viem"
import type { SliceWalletRecoveryGuardians } from "./protocol/index"
import {
  assembleSliceWalletRecoverySignerSignatures,
  parseSliceWalletRecoveryApprovalCode,
  tallySliceWalletRecoveryApprovals
} from "./recoveryApprovals"
import {
  encodeSliceWalletRecoveryRequest,
  getSliceWalletRecoveryFinalizationTypedDatas,
  getSliceWalletRecoveryRequestCode,
  getSliceWalletRecoveryRequestOperations
} from "./recoveryRequest"
import type {
  SliceWalletRecoveryApproval,
  SliceWalletRecoveryCollecting,
  SliceWalletRecoveryCollection,
  SliceWalletRecoveryCollectionStorage,
  SliceWalletRecoveryFinalizations,
  SliceWalletRecoveryRequest
} from "./types/recoveryRequest"
import type { SliceWalletRecoveryApprove } from "./types/recoveryRuntime"

/**
 * Collecting approvals for a recovery this browser asked for, wherever it
 * runs. Codes are kept per request (only signatures, never keys), so a
 * reload or a day's wait loses none; each is checked again when read.
 */

const storageKey = (request: SliceWalletRecoveryRequest) =>
  `slice-wallet-recovery-approvals:${keccak256(stringToHex(encodeSliceWalletRecoveryRequest(request)))}`

const readCodes = (
  storage: SliceWalletRecoveryCollectionStorage,
  key: string
): string[] => {
  try {
    const saved: unknown = JSON.parse(storage.getItem(key) ?? "[]")
    return Array.isArray(saved)
      ? saved.filter((code): code is string => typeof code === "string")
      : []
  } catch {
    return []
  }
}

/**
 * The approvals collected for `request`, checked against its guardians, and
 * how to add or drop one. A saved code that no longer checks out is dropped.
 * An approval a passkey signs checks only with `idOrigin`, where guardians'
 * passkeys sign.
 */
export const openSliceWalletRecoveryCollection = async ({
  idOrigin,
  recoveryGuardians,
  request,
  storage
}: {
  /** Slice ID's origin, where guardians' passkeys sign. */
  idOrigin?: string
  recoveryGuardians: SliceWalletRecoveryGuardians
  request: SliceWalletRecoveryRequest
  storage: SliceWalletRecoveryCollectionStorage
}): Promise<SliceWalletRecoveryCollection> => {
  const key = storageKey(request)
  const parse = (code: string) =>
    parseSliceWalletRecoveryApprovalCode({
      code,
      ...(idOrigin === undefined ? {} : { idOrigin }),
      recoveryGuardians,
      request
    })
  const entries: { approval: SliceWalletRecoveryApproval; code: string }[] = []
  const has = (guardian: Address) =>
    entries.some((entry) => isAddressEqual(entry.approval.guardian, guardian))
  for (const code of readCodes(storage, key)) {
    const approval = await parse(code).catch(() => null)
    if (approval !== null && !has(approval.guardian))
      entries.push({ approval, code })
  }
  const save = () => {
    try {
      storage.setItem(key, JSON.stringify(entries.map(({ code }) => code)))
    } catch (error) {
      console.error("[slice-wallet] Unable to keep the approval codes.", error)
    }
  }
  save()
  return {
    add: async (code) => {
      const approval = await parse(code)
      if (has(approval.guardian))
        throw new Error("That wallet’s approval is already here.")
      entries.push({ approval, code: code.replace(/\s+/g, "") })
      save()
      return approval
    },
    approvals: () => entries.map(({ approval }) => approval),
    clear: () => {
      try {
        storage.removeItem(key)
      } catch {
        // Nothing kept.
      }
    },
    remove: (guardian) => {
      const index = entries.findIndex((entry) =>
        isAddressEqual(entry.approval.guardian, guardian)
      )
      if (index === -1) return
      entries.splice(index, 1)
      save()
    },
    tally: () =>
      tallySliceWalletRecoveryApprovals({
        approvals: entries.map(({ approval }) => approval),
        recoveryGuardians,
        request
      })
  }
}

/**
 * The runtime's `approve` hook, for a requester below the threshold. It
 * rebuilds the request from what the runtime prepared and refuses
 * operations that differ; `collect` then shows the collection and resolves
 * once enough approvals are in and the user chose to sign (or rejects to
 * stop). The requester signs last, once per operation still unsigned, and
 * each operation's signer signature is assembled.
 */
export const createSliceWalletRecoveryApprove =
  ({
    collect,
    idOrigin,
    link,
    storage
  }: {
    collect: (collecting: SliceWalletRecoveryCollecting) => Promise<void>
    /** Slice ID's origin, where guardians' passkeys sign. */
    idOrigin?: string
    /** The link the other guardians open for `request`. */
    link: (request: SliceWalletRecoveryRequest) => string
    /** Read only when the hook runs, never when it is created. */
    storage: () => SliceWalletRecoveryCollectionStorage
  }): SliceWalletRecoveryApprove =>
  async ({ finalize, operations: given, proposal, request: prepared }) => {
    const origin = idOrigin === undefined ? {} : { idOrigin }
    const { recoveryGuardians, ...fields } = prepared
    const request: SliceWalletRecoveryRequest = {
      ...fields,
      finalizer: getAddress(fields.finalizer),
      nonce: proposal.nonce - 1n
    }
    const operations = getSliceWalletRecoveryRequestOperations(request)
    if (
      given.execution.hash.toLowerCase() !==
        operations.execution.hash.toLowerCase() ||
      (given.creation !== undefined &&
        given.creation.hash.toLowerCase() !==
          operations.creation.hash.toLowerCase())
    )
      throw new Error("The recovery’s operations don’t match its request.")
    const collection = await openSliceWalletRecoveryCollection({
      ...origin,
      recoveryGuardians,
      request,
      storage: storage()
    })
    await collect({
      collection,
      link: link(request),
      recoveryGuardians,
      request,
      requestCode: getSliceWalletRecoveryRequestCode(request)
    })
    const typedData = getSliceWalletRecoveryFinalizationTypedDatas(
      request,
      operations
    )
    const finalizations: SliceWalletRecoveryFinalizations = {}
    if (given.creation !== undefined)
      finalizations.creation = {
        approval: await finalize(typedData.creation),
        guardian: request.finalizer
      }
    finalizations.execution = {
      approval: await finalize(typedData.execution),
      guardian: request.finalizer
    }
    const signatures = await assembleSliceWalletRecoverySignerSignatures({
      approvals: collection.approvals(),
      finalizations,
      ...origin,
      recoveryGuardians,
      request
    })
    if (signatures.execution === undefined)
      throw new Error("The recovery’s finish wasn’t signed.")
    return {
      ...(signatures.creation === undefined
        ? {}
        : { creation: signatures.creation }),
      execution: signatures.execution
    }
  }
