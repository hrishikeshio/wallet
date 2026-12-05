import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import {
  type Address,
  getAddress,
  type Hex,
  hexToBytes,
  isAddress,
  isAddressEqual,
  isHex
} from "viem"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "../protocol/accountPrediction"
import { resolveSliceWalletDeployment } from "../protocol/kernel/deploymentProfiles"
import { sliceWalletOwnerKeyPattern } from "../protocol/ownerKey"
import {
  buildRecoveryPermissionInitConfig,
  parseSliceWalletRecoveryGuardians
} from "../protocol/recovery"
import type { SliceWalletRecoveryGuardians } from "../protocol/types/recovery"
import type { SliceWalletRecoveryWalletAccount } from "../types/recoveryRuntime"

/**
 * What a guardian wallet signs to list the accounts it was set up for when
 * they were created: proof that it controls the address, bound to one fresh
 * registry challenge and one network.
 */
export const formatSliceWalletRecoveryWalletLookup = ({
  chainId,
  challenge,
  guardianAddress
}: {
  chainId: number
  challenge: Hex
  guardianAddress: Address
}) =>
  [
    "Slice ID Recovery",
    "",
    "List the Slice ID accounts this wallet can help recover.",
    "",
    "Version: 2",
    `Wallet: ${guardianAddress.toLowerCase()}`,
    `Chain ID: ${chainId}`,
    `Challenge: ${challenge}`
  ].join("\n")

const readJson = async (response: Response) => {
  if (!response.ok)
    throw new Error(
      `The Slice ID registry answered ${response.status} to the recovery lookup.`
    )
  return (await response.json()) as unknown
}

type RegistryRecoveryRow = {
  accountAddress: Address
  accountIndex: number
  credentialIdHash: Hex
  factoryVersion: string
  publicKey: Hex
  recoveryGuardians: SliceWalletRecoveryGuardians
}

/** A registry row, or null when any field is not what recovery needs. */
const readRow = (value: unknown): RegistryRecoveryRow | null => {
  if (typeof value !== "object" || value === null) return null
  const row = value as Record<string, unknown>
  if (
    typeof row.accountAddress !== "string" ||
    !isAddress(row.accountAddress) ||
    !Number.isInteger(row.accountIndex) ||
    (row.accountIndex as number) < 0 ||
    (row.accountIndex as number) > 31 ||
    typeof row.credentialIdHash !== "string" ||
    !isHex(row.credentialIdHash, { strict: true }) ||
    hexToBytes(row.credentialIdHash).length !== 32 ||
    typeof row.factoryVersion !== "string" ||
    typeof row.publicKey !== "string" ||
    !sliceWalletOwnerKeyPattern.test(row.publicKey)
  )
    return null
  try {
    return {
      accountAddress: row.accountAddress,
      accountIndex: row.accountIndex as number,
      credentialIdHash: row.credentialIdHash,
      factoryVersion: row.factoryVersion,
      publicKey: row.publicKey as Hex,
      recoveryGuardians: parseSliceWalletRecoveryGuardians(
        row.recoveryGuardians
      )
    }
  } catch {
    return null
  }
}

/**
 * The accounts created with this wallet among their guardians, from the
 * Slice ID registry, including those never deployed: a convenience that
 * fills in what a person could type (the account's address and its other
 * recovery wallets) and adds how the account was created, which lets
 * recovery deploy it where it has no code yet. Recovery never needs it. The
 * wallet signs a fresh challenge to prove it controls the address; each
 * answer is checked by deriving its address from its creation and
 * guardians, so the registry is not trusted.
 */
export const lookupSliceWalletRecoveryWalletAccounts = async ({
  chainId,
  fetch: fetchImpl = fetch,
  signMessage,
  signerAddress
}: {
  chainId: number
  fetch?: typeof fetch
  signMessage: (message: string) => Promise<Hex>
  signerAddress: Address
}): Promise<SliceWalletRecoveryWalletAccount[]> => {
  const guardianAddress = getAddress(signerAddress)
  const post = (path: string, body: object) =>
    fetchImpl(new URL(path, getSliceServiceOrigin("id")), {
      body: JSON.stringify(body),
      headers: { "content-type": "application/json" },
      method: "POST"
    }).then(readJson)
  const issued = (await post("/v1/registry/recovery-accounts/challenges", {
    chainId,
    guardianAddress
  })) as { challenge?: unknown }
  if (
    typeof issued.challenge !== "string" ||
    !isHex(issued.challenge, { strict: true })
  )
    throw new Error("The Slice ID registry issued no recovery challenge.")
  const challenge = issued.challenge
  const signature = await signMessage(
    formatSliceWalletRecoveryWalletLookup({
      chainId,
      challenge,
      guardianAddress
    })
  )
  const answer = (await post("/v1/registry/recovery-accounts", {
    chainId,
    challenge,
    guardianAddress,
    signature
  })) as { accounts?: unknown }
  if (!Array.isArray(answer.accounts))
    throw new Error("The Slice ID registry answered no recovery accounts.")
  const accounts: SliceWalletRecoveryWalletAccount[] = []
  for (const value of answer.accounts) {
    const row = readRow(value)
    // Only accounts this wallet guards.
    if (
      row === null ||
      !row.recoveryGuardians.guardians.some(({ address }) =>
        isAddressEqual(address, guardianAddress)
      )
    )
      continue
    try {
      const factoryVersion = resolveSliceWalletDeployment({
        chainId,
        factoryVersion: row.factoryVersion
      }).profile.id
      const credential = {
        credentialIdHash: row.credentialIdHash,
        publicKey: row.publicKey
      }
      const { initConfig } = await buildRecoveryPermissionInitConfig({
        chainId,
        factoryVersion,
        recoveryGuardians: row.recoveryGuardians
      })
      const account = predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId,
        credential,
        factoryVersion,
        index: BigInt(row.accountIndex),
        initConfig
      })
      // Only an account these guardians' recovery derives is kept.
      if (!isAddressEqual(account, row.accountAddress)) continue
      accounts.push({
        account,
        creation: {
          accountIndex: row.accountIndex,
          credentialIdHash: credential.credentialIdHash,
          credentialPublicKey: credential.publicKey,
          factoryVersion,
          initConfig
        },
        recoveryGuardians: row.recoveryGuardians
      })
    } catch {
      // An unknown deployment profile recovers nothing here.
    }
  }
  return accounts
}
