import {
  type Address,
  createPublicClient,
  type EIP1193Provider,
  getAddress,
  isAddress,
  isAddressEqual,
  type LocalAccount
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { loadSliceWalletAccountActivity } from "../accountActivity"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians,
  type SliceWalletLeanSphincsSigner,
  type SliceWalletRecoveryGuardians
} from "../protocol/index"
import {
  resolveSliceWalletDeployment,
  sliceWalletKernelV4Ep09R1DeploymentProfileId
} from "../protocol/kernel"
import { parseSliceWalletRecoveryCode } from "../recoveryCode"
import { deriveSliceWalletRecoveryCodeKeys } from "../recoveryCodeKeys"
import { getSliceWalletAccountCreation } from "../rotation/creation"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletRecoveryAccount,
  SliceWalletRecoveryAccountCreation,
  SliceWalletRecoveryUnlock
} from "../types/recoveryRuntime"
import { enumerateSliceWalletRecoveryCodeAccounts } from "./accounts"
import { readSliceWalletRecoveryContext } from "./context"
import { createSliceWalletRecoveryNotice } from "./flow"
import { createSliceWalletRecoveryRuntime } from "./runtime"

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
 * closure: it is never persisted, and no request carries it. `leanSphincs`,
 * leanVM's signer, derives and signs with its leanSPHINCS key.
 */
export const unlockSliceWalletRecoveryKey = async ({
  allowedChainIds,
  leanSphincs,
  recoveryCode,
  showAll = false,
  ...runtime
}: UnlockParameters & {
  leanSphincs: SliceWalletLeanSphincsSigner
  recoveryCode: string
}): Promise<SliceWalletRecoveryUnlock> => {
  const parsed = parseSliceWalletRecoveryCode(recoveryCode)
  if (!allowedChainIds.includes(parsed.chainId)) {
    throw new Error(`Recovery is not enabled for chain ${parsed.chainId}.`)
  }
  const { privateKey } = await deriveSliceWalletRecoveryCodeKeys(
    parsed.recoverySeed
  )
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
          leanSphincs,
          recoveryCode
        }
      }),
    chainId: parsed.chainId,
    defaultAccount: opened,
    signer: "key",
    signerAddress: privateKeyToAccount(privateKey).address
  }
}

/**
 * An account address as a person typed or pasted it: 40 hex digits after
 * `0x`. One written in mixed case carries its own checksum, which catches a
 * mistyped character; all lower or upper case has none to check.
 */
export const parseSliceWalletRecoveryAccountAddress = (value: string) => {
  const typed = value.trim()
  if (!isAddress(typed, { strict: false }))
    throw createSliceWalletRecoveryNotice(
      "That isn’t an account address. It starts with 0x and has 40 more letters and numbers."
    )
  const body = typed.slice(2)
  if (
    body !== body.toLowerCase() &&
    body !== body.toUpperCase() &&
    !isAddress(typed, { strict: true })
  )
    throw createSliceWalletRecoveryNotice(
      "That address has a typo. Copy it again and paste it whole."
    )
  return getAddress(typed)
}

/**
 * The guardian sets a wallet may hold an account's recovery with: alone,
 * or with `others`, every wallet counting the same as Slice ID sets them
 * up. How many of them are needed isn't something a person always
 * remembers, and the chain tells: one candidate per possible number.
 */
export const getSliceWalletRecoveryWalletCandidates = ({
  others = [],
  wallet
}: {
  /** The account's other recovery wallets, as typed. */
  others?: readonly Address[]
  wallet: Address
}): SliceWalletRecoveryGuardians[] => {
  const keys = [wallet, ...others].map((address) => ({
    address,
    kind: "wallet" as const
  }))
  return keys.map((_key, index) =>
    createSliceWalletRecoveryGuardians({ keys, threshold: index + 1 })
  )
}

/**
 * Opens one account's recovery with a connected wallet. The account is
 * given: typed, read from a link, or prefilled by a lookup, since nothing
 * on a chain lists the accounts a wallet guards. Each chain is asked,
 * directly and once per candidate, whether one of `candidates` (the wallet
 * alone, unless told otherwise) is the account's recovery there: the first
 * that is on some chain is what the recovery runs with. Null when none is
 * anywhere: this wallet doesn't recover that account, or the address isn't
 * a Slice ID account's. `creation`, when given and when it derives the
 * account, also lets recovery deploy it where it has no code yet. The
 * wallet only signs; `payer`, a key the host keeps in the page, sends every
 * transaction.
 */
export const unlockSliceWalletRecoveryWallet = async ({
  account: typed,
  allowedChainIds,
  candidates,
  creation,
  payer,
  provider,
  signerAddress,
  ...runtime
}: UnlockParameters & {
  account: Address
  /** Guardian sets to try, in order (`getSliceWalletRecoveryWalletCandidates`). */
  candidates?: readonly SliceWalletRecoveryGuardians[]
  /** How the account was created, when a lookup told. */
  creation?: SliceWalletRecoveryAccountCreation
  payer: LocalAccount
  provider: EIP1193Provider
  signerAddress: Address
}): Promise<SliceWalletRecoveryUnlock | null> => {
  const account = getAddress(typed)
  const factoryVersion = resolveSliceWalletDeployment({
    chainId: runtime.authorizations.chainId,
    factoryVersion:
      creation?.factoryVersion ?? sliceWalletKernelV4Ep09R1DeploymentProfileId
  }).profile.id
  /** Whether the account's creation installs `guardians`; null when unknown. */
  const createdWith = async (guardians: SliceWalletRecoveryGuardians) => {
    if (creation === undefined) return null
    try {
      const { initConfig } = await buildRecoveryPermissionInitConfig({
        chainId: runtime.authorizations.chainId,
        factoryVersion,
        recoveryGuardians: guardians
      })
      getSliceWalletAccountCreation({
        account,
        chainId: runtime.authorizations.chainId,
        credential: {
          credentialIdHash: creation.credentialIdHash,
          publicKey: creation.credentialPublicKey
        },
        factoryVersion,
        index: BigInt(creation.accountIndex),
        initConfig: creation.initConfig
      })
      return initConfig.every((install) =>
        creation.initConfig.some(
          (candidate) =>
            candidate.moduleType === install.moduleType &&
            isAddressEqual(candidate.module, install.module) &&
            candidate.moduleData.toLowerCase() ===
              install.moduleData.toLowerCase() &&
            candidate.internalData.toLowerCase() ===
              install.internalData.toLowerCase()
        )
      )
    } catch {
      // A creation that doesn't derive the account tells nothing about it.
      return null
    }
  }
  const chains = allowedChainIds.map((chainId) => {
    const network = runtime.connect(chainId)
    const publicClient = createPublicClient({
      chain: network.chain,
      transport: network.transport
    })
    return {
      chain: network.chain,
      chainId,
      // Read once for every candidate; a chain that doesn't answer is
      // skipped, and tells nothing either way.
      deployed: publicClient.getCode({ address: account }).then(
        (code) => code !== undefined && code !== "0x",
        () => null
      ),
      publicClient,
      signerModule: resolveSliceWalletDeployment({ chainId, factoryVersion })
        .manifest.contracts.weightedSigner.address
    }
  })
  let unread = 0
  for (const guardians of candidates ??
    getSliceWalletRecoveryWalletCandidates({ wallet: signerAddress })) {
    const createdWithRecovery = await createdWith(guardians)
    const found = await Promise.all(
      chains.map(async (chain) => {
        const deployed = await chain.deployed
        if (deployed === null) return null
        return readSliceWalletRecoveryContext({
          account,
          chain,
          createdWithRecovery,
          deployed,
          expectedGuardians: guardians,
          factoryVersion,
          requestKeys: []
        }).catch(() => null)
      })
    )
    unread = found.filter((standing) => standing === null).length
    const at = found.findIndex((standing) => standing?.kind === "recoverable")
    const chain = chains[at]
    if (chain === undefined) continue
    const [activity] = await loadSliceWalletAccountActivity([account], {
      batchFetch: runtime.connect(chain.chainId).batchFetch
    })
    const opened = {
      account,
      accountIndex: creation?.accountIndex ?? 0,
      activity: activity as NonNullable<typeof activity>
    }
    return {
      accounts: [opened],
      activate: () =>
        createSliceWalletRecoveryRuntime({
          ...runtime,
          source: {
            account,
            allowedChainIds,
            ...(creation === undefined || createdWithRecovery === null
              ? {}
              : { creation }),
            kind: "wallet",
            payer,
            provider,
            recoveryGuardians: guardians,
            signerAddress
          }
        }),
      chainId: chain.chainId,
      defaultAccount: opened,
      signer: "wallet",
      signerAddress
    }
  }
  // No chain answered: that this wallet recovers nothing there isn't known.
  if (unread === chains.length)
    throw new Error("The network could not be reached to read the account.")
  return null
}
