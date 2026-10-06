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
import { buildRecoveryPermissionInitConfig } from "../protocol/recovery"
import type { SliceWalletRecoveryWalletAccount } from "../types/recoveryRuntime"

/**
 * What a recovery wallet signs to list the accounts it was set up for when
 * they were created: proof that it controls the address, bound to one fresh
 * registry challenge and one network.
 */
export const formatSliceWalletRecoveryWalletLookup = ({
  chainId,
  challenge,
  recoverySignerAddress
}: {
  chainId: number
  challenge: Hex
  recoverySignerAddress: Address
}) =>
  [
    "Slice ID Recovery",
    "",
    "List the Slice ID accounts this wallet can recover.",
    "",
    "Version: 1",
    `Wallet: ${recoverySignerAddress.toLowerCase()}`,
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

const isRow = (
  value: unknown
): value is {
  accountAddress: Address
  accountIndex: number
  credentialIdHash: Hex
  factoryVersion: string
  publicKey: Hex
} => {
  if (typeof value !== "object" || value === null) return false
  const row = value as Record<string, unknown>
  return (
    typeof row.accountAddress === "string" &&
    isAddress(row.accountAddress) &&
    Number.isInteger(row.accountIndex) &&
    (row.accountIndex as number) >= 0 &&
    (row.accountIndex as number) <= 31 &&
    typeof row.credentialIdHash === "string" &&
    isHex(row.credentialIdHash, { strict: true }) &&
    hexToBytes(row.credentialIdHash).length === 32 &&
    typeof row.factoryVersion === "string" &&
    typeof row.publicKey === "string" &&
    /^0x04[0-9a-fA-F]{128}$/.test(row.publicKey)
  )
}

/**
 * The accounts created with this wallet as their recovery method, from the
 * Slice ID registry, including those never deployed. The wallet signs a fresh
 * challenge to prove it controls the address; each answer is checked by
 * deriving its address from its creation, so the registry is not trusted.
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
}): Promise<Omit<SliceWalletRecoveryWalletAccount, "activity">[]> => {
  const recoverySignerAddress = getAddress(signerAddress)
  const post = (path: string, body: object) =>
    fetchImpl(new URL(path, getSliceServiceOrigin("id")), {
      body: JSON.stringify(body),
      headers: { "content-type": "application/json" },
      method: "POST"
    }).then(readJson)
  const issued = (await post("/v1/registry/recovery-accounts/challenges", {
    chainId,
    recoverySignerAddress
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
      recoverySignerAddress
    })
  )
  const answer = (await post("/v1/registry/recovery-accounts", {
    chainId,
    challenge,
    recoverySignerAddress,
    signature
  })) as { accounts?: unknown }
  if (!Array.isArray(answer.accounts))
    throw new Error("The Slice ID registry answered no recovery accounts.")
  const accounts: Omit<SliceWalletRecoveryWalletAccount, "activity">[] = []
  for (const row of answer.accounts) {
    if (!isRow(row)) continue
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
        recoverySignerAddress
      })
      const account = predictSliceWalletKernelAccountAddressFromInitConfig({
        chainId,
        credential,
        factoryVersion,
        index: BigInt(row.accountIndex),
        initConfig
      })
      // Only an account this wallet's recovery derives is kept.
      if (!isAddressEqual(account, row.accountAddress)) continue
      accounts.push({
        account,
        accountIndex: row.accountIndex,
        chainId,
        credentialIdHash: credential.credentialIdHash,
        credentialPublicKey: credential.publicKey,
        factoryVersion,
        initConfig
      })
    } catch {
      // An unknown deployment profile recovers nothing here.
    }
  }
  return accounts
}
