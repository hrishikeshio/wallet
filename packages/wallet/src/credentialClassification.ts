import { type Address, isAddressEqual } from "viem"
import { getChainId, getCode, multicall } from "viem/actions"
import { getAction } from "viem/utils"
import { getSliceWalletDevicePermissionId } from "./protocol/devicePermission"
import {
  getSliceWalletChainPolicy,
  predictSliceWalletKernelAccountAddress
} from "./protocol/index"
import {
  kernelAccountAbi,
  kernelModuleType,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import {
  isSliceWalletRootOwner,
  sliceWalletWeightedValidatorAbi
} from "./protocol/weightedRoot"
import type { SliceWalletPublicClient } from "./types/account"
import type {
  SliceWalletCredentialAccountRead,
  SliceWalletCredentialRowClassification,
  SliceWalletRegistryCredential
} from "./types/registry"

/** Kernel reports the device permission's signer as installed only while it is the WebAuthn signer. */
const getDevicePermissionSignerRead = ({
  account,
  chainId,
  credentialIdHash
}: {
  account: Address
  chainId: number
  credentialIdHash: `0x${string}`
}) =>
  ({
    abi: kernelAccountAbi,
    address: account,
    args: [
      kernelModuleType.signer,
      getSliceWalletChainPolicy(chainId).contracts.webAuthnSigner.address,
      getSliceWalletDevicePermissionId(credentialIdHash)
    ],
    functionName: "isModuleInstalled"
  }) as const

export const isSliceWalletDevicePermissionActive = async ({
  account,
  chainId,
  client,
  credentialIdHash
}: {
  account: Address
  chainId: number
  client: SliceWalletPublicClient
  credentialIdHash: `0x${string}`
}) => {
  const [installed] = await getAction(
    client,
    multicall,
    "multicall"
  )({
    allowFailure: false,
    contracts: [
      getDevicePermissionSignerRead({
        account,
        chainId,
        credentialIdHash
      })
    ]
  })
  return installed === true
}

/**
 * A credential row's status on a chain from what the chain holds of its
 * account (`read`; null where that couldn't be read): active where the
 * passkey holds the root alone or is installed as a device, or, where the
 * account has no code, where the row's own creation derives the account.
 * Registration records creation history, not the passkey's role now: a
 * former root may be a device, and a device may be root.
 */
export const classifySliceWalletCredentialRow = async ({
  chainId,
  credential,
  read
}: {
  chainId: number
  credential: SliceWalletRegistryCredential
  read: SliceWalletCredentialAccountRead | null
}): Promise<SliceWalletCredentialRowClassification["status"]> => {
  if (read === null) return "unavailable"
  if (read.deployed)
    return read.deviceInstalled ||
      isSliceWalletRootOwner({
        owner: read.rootOwner,
        publicKey: credential.publicKey
      })
      ? "active"
      : "inactive"
  if (credential.registrationKind === "device") return "inactive"
  try {
    const derived = await predictSliceWalletKernelAccountAddress({
      chainId,
      credential: {
        credentialIdHash: credential.credentialIdHash,
        publicKey: credential.publicKey
      },
      index: BigInt(credential.accountIndex),
      factoryVersion: resolveSliceWalletDeployment({
        chainId,
        factoryVersion: credential.factoryVersion
      }).profile.id,
      recoveryGuardians: credential.recoveryGuardians
    })
    return isAddressEqual(derived, credential.accountAddress)
      ? "active"
      : "inactive"
  } catch {
    return "inactive"
  }
}

/**
 * Each row's status on a chain (`classifySliceWalletCredentialRow`), read
 * from the chain through `client`: the chain id, each account's code, and
 * one multicall of the deployed accounts' roots and device permissions.
 */
export const classifySliceWalletCredentialRows = async ({
  chainId,
  client,
  rows
}: {
  chainId: number
  client: SliceWalletPublicClient
  rows: readonly SliceWalletRegistryCredential[]
}): Promise<readonly SliceWalletCredentialRowClassification[]> => {
  const classify = (
    reads: readonly (SliceWalletCredentialAccountRead | null)[]
  ) =>
    Promise.all(
      rows.map(async (credential, index) => ({
        credential,
        status: await classifySliceWalletCredentialRow({
          chainId,
          credential,
          read: reads[index] ?? null
        })
      }))
    )
  try {
    if ((await getAction(client, getChainId, "getChainId")({})) !== chainId)
      return classify([])
  } catch {
    return classify([])
  }
  const reads: (SliceWalletCredentialAccountRead | null)[] = await Promise.all(
    rows.map(async ({ accountAddress }) => {
      try {
        const code = await getAction(
          client,
          getCode,
          "getCode"
        )({ address: accountAddress })
        return code === undefined || code === "0x"
          ? { deployed: false as const }
          : { deployed: true as const, deviceInstalled: false, rootOwner: null }
      } catch {
        return null
      }
    })
  )
  const deployedIndexes = reads.flatMap((read, index) =>
    read?.deployed === true ? [index] : []
  )
  if (deployedIndexes.length === 0) return classify(reads)
  try {
    const results = await getAction(
      client,
      multicall,
      "multicall"
    )({
      allowFailure: true,
      contracts: deployedIndexes.flatMap((index) => {
        const row = rows[index]
        if (row === undefined) throw new Error("Credential row is missing.")
        return [
          {
            abi: sliceWalletWeightedValidatorAbi,
            address: resolveSliceWalletDeployment({
              chainId,
              factoryVersion: row.factoryVersion
            }).rootValidator,
            args: [row.accountAddress],
            functionName: "weightedStorage"
          },
          getDevicePermissionSignerRead({
            account: row.accountAddress,
            chainId,
            credentialIdHash: row.credentialIdHash
          })
        ] as const
      })
    })
    deployedIndexes.forEach((rowIndex, index) => {
      const credential = rows[rowIndex]
      const root = results[index * 2]
      const device = results[index * 2 + 1]
      if (credential === undefined) return
      // The passkey holds the root alone: all of its weight.
      const [totalWeight, , firstOwner] =
        root?.status === "success"
          ? (root.result as readonly [number, number, Address])
          : [0, 0, null]
      const read = {
        deployed: true as const,
        deviceInstalled: device?.status === "success" && device.result === true,
        rootOwner: totalWeight === 1 ? firstOwner : null
      }
      // A failed read leaves the row unavailable, unless the other one
      // already makes it active.
      reads[rowIndex] =
        (root?.status === "success" && device?.status === "success") ||
        read.deviceInstalled ||
        isSliceWalletRootOwner({
          owner: read.rootOwner,
          publicKey: credential.publicKey
        })
          ? read
          : null
    })
  } catch {
    for (const index of deployedIndexes) reads[index] = null
  }
  return classify(reads)
}
