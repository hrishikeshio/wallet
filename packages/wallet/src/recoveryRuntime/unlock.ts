import {
  type Address,
  createPublicClient,
  type EIP1193Provider,
  isAddressEqual
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { loadSliceWalletAccountActivity } from "../accountActivity"
import { decryptSliceWalletRecoveryBundle } from "../recoveryBundle"
import { parseSliceWalletRecoveryCode } from "../recoveryCode"
import type { SliceWalletArgon2id } from "../types/recovery"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletRecoveryAccount,
  SliceWalletRecoveryUnlock,
  SliceWalletRecoveryWalletAccount
} from "../types/recoveryRuntime"
import {
  enumerateSliceWalletRecoveryBundleAccounts,
  enumerateSliceWalletRecoveryCodeAccounts
} from "./accounts"
import { createSliceWalletRecoveryRuntime } from "./runtime"
import { findSliceWalletRecoveryWalletAccounts } from "./walletAccounts"

type UnlockParameters = Omit<
  CreateSliceWalletRecoveryRuntimeParameters,
  "source"
> & {
  allowedChainIds: readonly number[]
  /** Lists every derived account, not only the first and those in use. */
  showAll?: boolean
}

/** The account a key opens on: its own, else the first it lists. */
const defaultAccount = (
  accounts: readonly SliceWalletRecoveryAccount[],
  account: Address,
  accountIndex: number
) =>
  accounts.find((row) => row.accountIndex === accountIndex) ??
  accounts[0] ?? { account, accountIndex }

/**
 * Unlocks a recovery key in this browser. The key stays in the returned
 * closure: it is never persisted, and no request carries it.
 */
export const unlockSliceWalletRecoveryKey = async ({
  allowedChainIds,
  recoveryCode,
  showAll = false,
  ...runtime
}: UnlockParameters & {
  recoveryCode: string
}): Promise<SliceWalletRecoveryUnlock> => {
  const parsed = parseSliceWalletRecoveryCode(recoveryCode)
  if (!allowedChainIds.includes(parsed.chainId)) {
    throw new Error(`Recovery is not enabled for chain ${parsed.chainId}.`)
  }
  const accounts = await enumerateSliceWalletRecoveryCodeAccounts({
    batchFetch: runtime.connect(parsed.chainId).batchFetch,
    recoveryCode,
    showAll
  })
  const opened = defaultAccount(accounts, parsed.account, parsed.accountIndex)
  return {
    accounts,
    activate: (selection = opened) =>
      createSliceWalletRecoveryRuntime({
        ...runtime,
        source: {
          accountIndex: selection.accountIndex,
          allowedChainIds,
          kind: "code",
          recoveryCode
        }
      }),
    chainId: parsed.chainId,
    defaultAccount: opened,
    signer: "key",
    signerAddress: privateKeyToAccount(parsed.recoveryPrivateKey).address
  }
}

/** Unlocks an encrypted recovery file from an earlier version of setup. */
export const unlockSliceWalletRecoveryBundle = async ({
  allowedChainIds,
  argon2id,
  bundle,
  passphrase,
  showAll = false,
  ...runtime
}: UnlockParameters & {
  argon2id: SliceWalletArgon2id
  bundle: string
  passphrase: string
}): Promise<SliceWalletRecoveryUnlock> => {
  const payload = await decryptSliceWalletRecoveryBundle({
    argon2id,
    bundle,
    passphrase
  })
  if (!allowedChainIds.includes(payload.chainId)) {
    throw new Error(
      "This recovery file’s network is not supported by this tool."
    )
  }
  const accounts = await enumerateSliceWalletRecoveryBundleAccounts({
    batchFetch: runtime.connect(payload.chainId).batchFetch,
    payload,
    showAll
  })
  const opened = defaultAccount(
    accounts,
    payload.account,
    Number(payload.accountIndex)
  )
  return {
    accounts,
    activate: (selection = opened) =>
      createSliceWalletRecoveryRuntime({
        ...runtime,
        source: {
          accountIndex: selection.accountIndex,
          kind: "bundle",
          payload
        }
      }),
    chainId: payload.chainId,
    defaultAccount: opened,
    signer: "key",
    signerAddress: payload.recoverySignerAddress
  }
}

/**
 * Connects a recovery wallet: finds the accounts it recovers on the first
 * allowed network where it recovers any, from the chain; when the chain shows
 * none, `lookup` may find accounts it was set up for that were never deployed.
 * Null when it recovers none.
 */
export const unlockSliceWalletRecoveryWallet = async ({
  allowedChainIds,
  lookup,
  provider,
  signerAddress,
  ...runtime
}: UnlockParameters & {
  /** Accounts created with this wallet as recovery, e.g. from the registry. */
  lookup?: (input: {
    chainId: number
    signerAddress: Address
  }) => Promise<readonly Omit<SliceWalletRecoveryWalletAccount, "activity">[]>
  provider: EIP1193Provider
  signerAddress: Address
}): Promise<SliceWalletRecoveryUnlock | null> => {
  const open = (
    chainId: number,
    accounts: readonly SliceWalletRecoveryWalletAccount[]
  ): SliceWalletRecoveryUnlock | null => {
    const [first] = accounts
    if (first === undefined) return null
    return {
      accounts,
      activate: (selection = first) => {
        const account = accounts.find((row) =>
          isAddressEqual(row.account, selection.account)
        )
        if (account === undefined)
          throw new Error("This wallet doesn’t recover that account.")
        return createSliceWalletRecoveryRuntime({
          ...runtime,
          source: {
            account,
            allowedChainIds,
            kind: "wallet",
            provider,
            signerAddress
          }
        })
      },
      chainId,
      defaultAccount: first,
      signer: "wallet",
      signerAddress
    }
  }
  for (const chainId of allowedChainIds) {
    const network = runtime.connect(chainId)
    const opened = open(
      chainId,
      await findSliceWalletRecoveryWalletAccounts({
        batchFetch: network.batchFetch,
        chainId,
        client: createPublicClient({
          chain: network.chain,
          transport: network.transport
        }),
        signerAddress
      })
    )
    if (opened !== null) return opened
  }
  const [chainId] = allowedChainIds
  if (lookup === undefined || chainId === undefined) return null
  const found = await lookup({ chainId, signerAddress })
  if (found.length === 0) return null
  const activity = await loadSliceWalletAccountActivity(
    found.map(({ account }) => account),
    { batchFetch: runtime.connect(chainId).batchFetch }
  )
  return open(
    chainId,
    found.map((row, index) => ({
      ...row,
      activity: activity[index] as NonNullable<(typeof activity)[number]>
    }))
  )
}
