import { type Address, bytesToBigInt, hexToBytes, isAddressEqual } from "viem"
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
import type { SliceWalletPublicClient } from "./types/account"
import type {
  SliceWalletCredentialRowClassification,
  SliceWalletRegistryCredential
} from "./types/registry"

const rootValidatorStorageAbi = [
  {
    inputs: [{ name: "kernel", type: "address" }],
    name: "webAuthnValidatorStorage",
    outputs: [
      { name: "pubKeyX", type: "uint256" },
      { name: "pubKeyY", type: "uint256" }
    ],
    stateMutability: "view",
    type: "function"
  }
] as const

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

const publicKeyCoordinates = (publicKey: `0x${string}`) => {
  const bytes = hexToBytes(publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4) return null
  return {
    x: bytesToBigInt(bytes.slice(1, 33)),
    y: bytesToBigInt(bytes.slice(33, 65))
  }
}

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

export const classifySliceWalletCredentialRows = async ({
  chainId,
  client,
  rows
}: {
  chainId: number
  client: SliceWalletPublicClient
  rows: readonly SliceWalletRegistryCredential[]
}): Promise<readonly SliceWalletCredentialRowClassification[]> => {
  const deployments = rows.map((credential) =>
    resolveSliceWalletDeployment({
      chainId,
      factoryVersion: credential.factoryVersion
    })
  )
  try {
    if ((await getAction(client, getChainId, "getChainId")({})) !== chainId) {
      return rows.map((credential) => ({
        credential,
        status: "unavailable"
      }))
    }
  } catch {
    return rows.map((credential) => ({
      credential,
      status: "unavailable"
    }))
  }

  const codeResults = await Promise.all(
    rows.map(async (credential) => {
      try {
        return {
          code: await getAction(
            client,
            getCode,
            "getCode"
          )({
            address: credential.accountAddress
          }),
          status: "available" as const
        }
      } catch {
        return { status: "unavailable" as const }
      }
    })
  )
  const statuses: Array<"active" | "inactive" | "unavailable"> = rows.map(
    () => "unavailable"
  )
  const deployedRootIndexes: number[] = []
  const deployedDeviceIndexes: number[] = []

  await Promise.all(
    rows.map(async (credential, index) => {
      const codeResult = codeResults[index]
      if (codeResult?.status !== "available") return
      if (codeResult.code === undefined || codeResult.code === "0x") {
        if (credential.registrationKind === "device") {
          statuses[index] = "inactive"
          return
        }
        try {
          const derived = await predictSliceWalletKernelAccountAddress({
            chainId,
            credential: {
              credentialIdHash: credential.credentialIdHash,
              publicKey: credential.publicKey
            },
            index: BigInt(credential.accountIndex),
            factoryVersion: deployments[index]?.profile.id,
            recoveryGuardians: credential.recoveryGuardians
          })
          statuses[index] = isAddressEqual(derived, credential.accountAddress)
            ? "active"
            : "inactive"
        } catch {
          statuses[index] = "inactive"
        }
        return
      }
      if (credential.registrationKind === "device") {
        deployedDeviceIndexes.push(index)
      } else {
        deployedRootIndexes.push(index)
      }
    })
  )

  if (deployedRootIndexes.length > 0) {
    try {
      const results = await getAction(
        client,
        multicall,
        "multicall"
      )({
        allowFailure: true,
        contracts: deployedRootIndexes.map((index) => ({
          abi: rootValidatorStorageAbi,
          address: deployments[index]?.rootValidator,
          args: [rows[index]?.accountAddress],
          functionName: "webAuthnValidatorStorage"
        }))
      })
      results.forEach((result, resultIndex) => {
        const rowIndex = deployedRootIndexes[resultIndex]
        if (rowIndex === undefined || result.status === "failure") return
        const expected = publicKeyCoordinates(rows[rowIndex]?.publicKey)
        statuses[rowIndex] =
          expected !== null &&
          result.result[0] === expected.x &&
          result.result[1] === expected.y
            ? "active"
            : "inactive"
      })
    } catch {
      // The prefilled unavailable status is intentionally preserved.
    }
  }

  if (deployedDeviceIndexes.length > 0) {
    try {
      const results = await getAction(
        client,
        multicall,
        "multicall"
      )({
        allowFailure: true,
        contracts: deployedDeviceIndexes.map((index) => {
          const row = rows[index]
          if (row === undefined) throw new Error("Credential row is missing.")
          return getDevicePermissionSignerRead({
            account: row.accountAddress,
            chainId,
            credentialIdHash: row.credentialIdHash
          })
        })
      })
      results.forEach((result, resultIndex) => {
        const rowIndex = deployedDeviceIndexes[resultIndex]
        if (rowIndex === undefined || result.status === "failure") return
        statuses[rowIndex] = result.result === true ? "active" : "inactive"
      })
    } catch {
      // The prefilled unavailable status is intentionally preserved.
    }
  }

  return rows.map((credential, index) => ({
    credential,
    status: statuses[index] ?? "unavailable"
  }))
}
