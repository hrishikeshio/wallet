import {
  type Address,
  ContractFunctionExecutionError,
  ContractFunctionZeroDataError,
  isAddressEqual
} from "viem"
import { getChainId, multicall } from "viem/actions"
import { getAction } from "viem/utils"
import { getSliceWalletDevicePermissionId } from "./protocol/devicePermission"
import {
  getSliceWalletChainPolicy,
  predictSliceWalletKernelAccountAddress
} from "./protocol/index"
import {
  getKernelValidatorValidationId,
  kernelAccountAbi,
  kernelModuleType,
  kernelRootAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import {
  getSliceWalletRootSoleOwner,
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
 * Whether the account's own `root` view failed only because its address
 * holds no code: the chain answered that call, with nothing. A request that
 * failed, the whole batch's included, tells nothing of the code.
 */
const answeredNothing = (error: Error) =>
  error instanceof ContractFunctionExecutionError &&
  error.functionName === "root" &&
  error.cause instanceof ContractFunctionZeroDataError

/**
 * Each row's status on a chain (`classifySliceWalletCredentialRow`), read
 * from the chain through `client` in two requests: the chain id, then one
 * multicall of each account's Kernel root (whether it has code, and whether
 * WeightedValidator is its root), root owners and device permission.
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
  if (rows.length === 0) return classify([])
  // Async, so an unknown factory version refuses like a failed read.
  const readRows = async () => {
    const rootValidators = rows.map(
      ({ factoryVersion }) =>
        resolveSliceWalletDeployment({ chainId, factoryVersion }).rootValidator
    )
    const results = await getAction(
      client,
      multicall,
      "multicall"
    )({
      allowFailure: true,
      contracts: rows.flatMap(
        (row, index) =>
          [
            // An account without code answers nothing, which viem reports
            // as a failure to decode.
            {
              abi: kernelRootAbi,
              address: row.accountAddress,
              functionName: "root"
            },
            {
              abi: sliceWalletWeightedValidatorAbi,
              address: rootValidators[index],
              args: [row.accountAddress],
              functionName: "weightedStorage"
            },
            getDevicePermissionSignerRead({
              account: row.accountAddress,
              chainId,
              credentialIdHash: row.credentialIdHash
            })
          ] as const
      )
    })
    return { results, rootValidators }
  }
  const reads = await readRows().catch(() => null)
  if (reads === null) return classify([])
  const { results, rootValidators } = reads
  return classify(
    rows.map((credential, index) => {
      const [code, root, device] = results.slice(index * 3, index * 3 + 3)
      if (code === undefined) return null
      if (code.status === "failure")
        return answeredNothing(code.error) ? { deployed: false as const } : null
      // WeightedValidator's storage holds the root's owners only while
      // Kernel's root is WeightedValidator; otherwise no passkey holds it.
      const weightedRoot =
        typeof code.result === "string" &&
        code.result.toLowerCase() ===
          getKernelValidatorValidationId(rootValidators[index])
      const read = {
        deployed: true as const,
        deviceInstalled: device?.status === "success" && device.result === true,
        rootOwner:
          weightedRoot && root?.status === "success"
            ? getSliceWalletRootSoleOwner(
                root.result as readonly [number, number, Address]
              )
            : null
      }
      // A failed read leaves the row unavailable, unless the other one
      // already makes it active.
      return ((!weightedRoot || root?.status === "success") &&
        device?.status === "success") ||
        read.deviceInstalled ||
        isSliceWalletRootOwner({
          owner: read.rootOwner,
          publicKey: credential.publicKey
        })
        ? read
        : null
    })
  )
}
