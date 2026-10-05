import type { Hex } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { loadSliceWalletAccountActivity } from "../accountActivity"
import {
  predictSliceWalletKernelAccountAddressFromInitConfig,
  resolveSliceWalletRecoveryAccount,
  type SliceKernelInstall
} from "../protocol/index"
import {
  resolveSliceWalletDeployment,
  sliceWalletKernelV4Ep09R1DeploymentProfileId
} from "../protocol/kernel"
import { parseSliceWalletRecoveryCode } from "../recoveryCode"
import { getSliceWalletCredentialIdHash } from "../registry"
import type { SliceWalletAccountActivity } from "../types/account"
import type { SliceWalletRecoveryBundlePayload } from "../types/recovery"
import type {
  SliceWalletRecoveryAccount,
  SliceWalletRecoveryAccountEnumeration
} from "../types/recoveryRuntime"

/** The number of sibling accounts a recovery key can recover. */
export const sliceWalletRecoveryAccountCount = 32

const hasActivity = (activity: SliceWalletAccountActivity) => {
  const fields = [
    activity.code,
    activity.nativeBalance,
    ...Object.values(activity.tokenBalances)
  ]
  if (fields.some((field) => field.status === "unavailable")) return true
  return (
    (activity.code.status === "available" && activity.code.value !== null) ||
    (activity.nativeBalance.status === "available" &&
      BigInt(activity.nativeBalance.value) > 0n) ||
    Object.values(activity.tokenBalances).some(
      (balance) => balance.status === "available" && BigInt(balance.value) > 0n
    )
  )
}

const enumerate = async ({
  batchFetch,
  chainId,
  credentialIdHash,
  credentialPublicKey,
  factoryVersion,
  initConfig,
  showAll = false,
  tokens
}: SliceWalletRecoveryAccountEnumeration & {
  chainId: number
  credentialIdHash: Hex
  credentialPublicKey: Hex
  factoryVersion: string
  initConfig: readonly SliceKernelInstall[]
}): Promise<SliceWalletRecoveryAccount[]> => {
  const accounts = Array.from(
    { length: sliceWalletRecoveryAccountCount },
    (_, accountIndex) => ({
      account: predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId,
        credential: {
          credentialIdHash,
          publicKey: credentialPublicKey
        },
        factoryVersion,
        index: BigInt(accountIndex),
        initConfig
      }),
      accountIndex
    })
  )
  const activity = await loadSliceWalletAccountActivity(
    accounts.map(({ account }) => account),
    { batchFetch, ...(tokens === undefined ? {} : { tokens }) }
  )
  const rows = accounts.map(({ account, accountIndex }, index) => ({
    account,
    accountIndex,
    activity: activity[index]
  })) as SliceWalletRecoveryAccount[]
  return showAll
    ? rows
    : rows.filter(
        ({ accountIndex, activity: value }) =>
          accountIndex === 0 || hasActivity(value)
      )
}

/**
 * The accounts a recovery key can recover: the first, and every sibling with
 * code or funds (or all of them with `showAll`).
 */
export const enumerateSliceWalletRecoveryCodeAccounts = async ({
  recoveryCode,
  ...enumeration
}: SliceWalletRecoveryAccountEnumeration & { recoveryCode: string }) => {
  const payload = parseSliceWalletRecoveryCode(recoveryCode)
  const recoverySignerAddress = privateKeyToAccount(
    payload.recoveryPrivateKey
  ).address
  const { initConfig } = await resolveSliceWalletRecoveryAccount({
    account: payload.account,
    accountIndex: payload.accountIndex,
    chainId: payload.chainId,
    credential: {
      credentialIdHash: payload.credentialIdHash,
      publicKey: payload.credentialPublicKey
    },
    factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
    index: BigInt(payload.accountIndex),
    recoverySignerAddress
  })
  return enumerate({
    ...enumeration,
    chainId: payload.chainId,
    credentialIdHash: payload.credentialIdHash,
    credentialPublicKey: payload.credentialPublicKey,
    factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
    initConfig
  })
}

export const enumerateSliceWalletRecoveryBundleAccounts = async ({
  payload,
  ...enumeration
}: SliceWalletRecoveryAccountEnumeration & {
  payload: SliceWalletRecoveryBundlePayload
}) => {
  const deployment = resolveSliceWalletDeployment({
    chainId: payload.chainId,
    factoryVersion: payload.factoryVersion
  })
  if (deployment.factory.toLowerCase() !== payload.factory.toLowerCase()) {
    throw new Error("The recovery bundle factory does not match its profile.")
  }
  const credentialIdHash = getSliceWalletCredentialIdHash(payload.credentialId)
  const { initConfig } = await resolveSliceWalletRecoveryAccount({
    account: payload.account,
    accountIndex: Number(payload.accountIndex),
    chainId: payload.chainId,
    credential: {
      credentialIdHash,
      publicKey: payload.credentialPublicKey
    },
    factoryVersion: deployment.profile.id,
    index: BigInt(payload.accountIndex),
    recoverySignerAddress: payload.recoverySignerAddress
  })
  return enumerate({
    ...enumeration,
    chainId: payload.chainId,
    credentialIdHash,
    credentialPublicKey: payload.credentialPublicKey,
    factoryVersion: deployment.profile.id,
    initConfig
  })
}
