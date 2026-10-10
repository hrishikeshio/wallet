import { type Address, type Hex, pad, toHex } from "viem"
import { getSliceWalletDevicePermissionId } from "../../deviceValidator"
import { encodeSliceWalletWebAuthnSignerData } from "../../permissionSigners"
import { sliceWalletKernelAddresses } from "../../protocol/constants"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionInstalls
} from "../../protocol/kernel"
import { buildRecoveryPermissionInitConfig } from "../../protocol/recovery"
import type { SliceKernelPermissionData } from "../../protocol/types/kernel"
import { parseSliceWalletUncompressedPublicKey } from "../../rootValidator"
import type {
  SliceWalletAccountChangeCandidate,
  SliceWalletAccountCreation,
  SliceWalletRotationAuthority,
  SliceWalletRotationEntry,
  SliceWalletRotationGas
} from "../../types/rotation"
import {
  admitSliceWalletAccountChangeCandidates,
  groupSliceWalletStoredAccountChanges,
  parseSliceWalletStoredAccountChanges
} from "../candidates"
import { prepareSliceWalletAccountChange } from "../change"
import { getSliceWalletAccountCreation } from "../creation"
import {
  createSliceWalletRotationEntry,
  getSliceWalletRotationNonceKey,
  getSliceWalletRotationOperation
} from "../operation"
import { serializeSliceWalletReplayableUserOperation } from "../serialization"
import {
  createAccountChain,
  signAccountChange,
  signDeviceAccountChange
} from "./accountChain"

/** A passkey: its registry row's fields and its key. */
export const passkey = (marker: number) => {
  const publicKey =
    `0x04${toHex(marker, { size: 1 }).slice(2).repeat(64)}` as Hex
  return {
    credentialIdHash: pad(toHex(marker), { size: 32 }),
    publicKey,
    ...parseSliceWalletUncompressedPublicKey(publicKey)
  }
}
export const first = passkey(0x11)
export const guardian: Address = "0x00000000000000000000000000000000000000A1"
export const recoveryGuardians = {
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
export const rootAuthority = { kind: "root" } as const
export const recoveryAuthority = {
  kind: "permission",
  permissionId: recovery.permissionId
} as const
export const everyChain = [1, 10, 8453]

/** A device passkey's permission: its install, its removal and its key. */
export const device = (marker: number) => {
  const credential = passkey(marker)
  const permission: SliceKernelPermissionData = {
    id: getSliceWalletDevicePermissionId(credential.credentialIdHash),
    policies: [
      {
        address: sliceWalletKernelAddresses.sudoPolicy,
        data: "0x",
        kind: "sudo"
      }
    ],
    signer: {
      address: sliceWalletKernelAddresses.webAuthnSigner,
      data: encodeSliceWalletWebAuthnSignerData(credential)
    }
  }
  return {
    authority: { kind: "permission", permissionId: permission.id } as const,
    credential,
    install: [
      {
        data: encodeKernelInstallPackagesCall(
          getKernelPermissionInstalls(permission)
        ),
        to: account,
        value: 0n
      }
    ],
    permissionId: permission.id,
    uninstall: encodeKernelPermissionUninstallCalls(account, permission)
  }
}

export const gas = (scale: bigint): SliceWalletRotationGas => ({
  callGasLimit: 700_000n + scale,
  maxFeePerGas: 1_000_000n * scale,
  maxPriorityFeePerGas: 1_000n * scale,
  preVerificationGas: 150_000n + scale,
  verificationGasLimit: 3_000_000n
})

type Call = { data: Hex; to: Address; value: bigint }
export type AccountChain = ReturnType<typeof createAccountChain>

/** One change, signed once per group: at `sequence` of its signer's key. */
export const signChange = async ({
  authority = rootAuthority,
  calls,
  fees = 1n,
  sequence,
  signer
}: {
  authority?: SliceWalletRotationAuthority
  calls: readonly Call[]
  /** Scales its fees: the same change signed again is another operation. */
  fees?: bigint
  sequence: bigint
  signer: { x: bigint }
}): Promise<SliceWalletRotationEntry> => {
  const groups = await prepareSliceWalletAccountChange({
    account,
    calls,
    chainIds: everyChain,
    estimateGas: async (chainId) => gas((chainId === 1 ? 100n : 1n) * fees),
    nonce: (getSliceWalletRotationNonceKey(authority) << 64n) | sequence
  })
  return createSliceWalletRotationEntry({
    groups,
    signatures: new Map(
      groups.map(({ group, hash }) => [
        group,
        authority.kind === "root"
          ? signAccountChange(hash, signer)
          : signDeviceAccountChange(hash, signer)
      ])
    )
  })
}

/** The ID registry's store: what it answers, as JSON, in recording order. */
export const createStore = () => {
  const items: {
    group: string
    ordinal: number
    userOperation: Record<string, string>
  }[] = []
  return {
    items,
    /** What Slice ID takes from an answer: whatever it admits. */
    read: (): SliceWalletAccountChangeCandidate[] =>
      admitSliceWalletAccountChangeCandidates({
        account,
        candidates: groupSliceWalletStoredAccountChanges(
          parseSliceWalletStoredAccountChanges(
            JSON.parse(JSON.stringify(items))
          )
        ),
        chainIds: everyChain
      }),
    write: (entry: SliceWalletRotationEntry) => {
      for (const { group, userOperation } of entry.operations)
        items.push({
          group,
          ordinal: items.length,
          userOperation:
            serializeSliceWalletReplayableUserOperation(userOperation)
        })
    }
  }
}

/** A device's own entries as candidates: not stored yet. */
export const own = (
  entries: readonly SliceWalletRotationEntry[]
): SliceWalletAccountChangeCandidate[] =>
  entries.map(({ callData, nonce, operations }) => ({
    callData,
    nonce,
    operations: operations.map((operation) => ({ ...operation, ordinal: null }))
  }))

export const createChains = (deployed: readonly number[] = everyChain) =>
  everyChain.map((chainId) => {
    const chain = createAccountChain({ account, chainId, creation })
    if (deployed.includes(chainId)) chain.deploy()
    return chain
  })

/** As another device, or its bundler, got an entry included on a chain. */
export const include = (
  chain: AccountChain,
  entry: SliceWalletRotationEntry
) => {
  const operation = getSliceWalletRotationOperation({
    chainId: chain.chainId,
    entry
  })
  if (operation === null) throw new Error("missing operation")
  return chain.include(operation)
}
