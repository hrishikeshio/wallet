import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  ContractFunctionExecutionError,
  ContractFunctionZeroDataError,
  isAddressEqual
} from "viem"
import { getChainId, multicall } from "viem/actions"
import { getAction } from "viem/utils"
import {
  getSliceWalletP256SignerId,
  predictSliceWalletKernelAccountAddress
} from "./protocol/index"
import {
  getKernelValidatorValidationId,
  kernelRootAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import type { SliceWalletPublicClient } from "./types/account"
import type {
  SliceWalletCredentialAccountRead,
  SliceWalletCredentialRowClassification,
  SliceWalletRegistryCredential
} from "./types/registry"

/**
 * A credential row's status on a chain from what the chain holds of its
 * account (`read`; null where that couldn't be read): active where the
 * passkey is an owner of the root, or, where the account has no code, where
 * the row's own creation derives the account. A passkey added after the
 * account's creation is an owner only on a chain its change reached.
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
  if (read.deployed) return read.owner ? "active" : "inactive"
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
 * WeightedValidator is its root) and the row's passkey's owner slot.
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
              abi: weightedValidatorAbi,
              address: rootValidators[index],
              args: [
                getSliceWalletP256SignerId(row.publicKey),
                row.accountAddress
              ],
              functionName: "owners"
            }
          ] as const
      )
    })
    return { results, rootValidators }
  }
  const reads = await readRows().catch(() => null)
  if (reads === null) return classify([])
  const { results, rootValidators } = reads
  return classify(
    rows.map((_, index) => {
      const [code, slot] = results.slice(index * 2, index * 2 + 2)
      if (code === undefined) return null
      if (code.status === "failure")
        return answeredNothing(code.error) ? { deployed: false as const } : null
      // WeightedValidator's owners hold the root only while Kernel's root
      // is WeightedValidator; otherwise no passkey holds it.
      if (
        typeof code.result !== "string" ||
        code.result.toLowerCase() !==
          getKernelValidatorValidationId(rootValidators[index])
      )
        return { deployed: true as const, owner: false }
      // A failed read of the slot leaves the row unavailable.
      if (slot?.status !== "success" || !Array.isArray(slot.result)) return null
      const [weight] = slot.result
      return { deployed: true as const, owner: weight > 0 }
    })
  )
}
