import {
  type Address,
  getAbiItem,
  getAddress,
  type Hex,
  isAddressEqual,
  pad,
  slice,
  toFunctionSelector
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getLogs, getTransaction, getTransactionReceipt } from "viem/actions"
import { getAction } from "viem/utils"
import { loadSliceWalletAccountActivity } from "../accountActivity"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "../protocol/accountPrediction"
import { assertSliceWalletFactoryArgs } from "../protocol/factoryValidation"
import { kernelFactoryAbi, kernelStakerAbi } from "../protocol/kernel/abi"
import { resolveSliceWalletDeployment } from "../protocol/kernel/deploymentProfiles"
import { decodeKernelStakerFactoryArgs } from "../protocol/kernel/factory"
import { buildRecoveryPermissionInitConfig } from "../protocol/recovery"
import {
  readSliceWalletRecoveryGuardians,
  weightedEcdsaSignerAbi
} from "../protocol/recoveryGuardians"
import type { SliceKernelClient } from "../protocol/types/kernel"
import { getRecoveryConfig } from "../recovery"
import type {
  SliceWalletRecoveryAccountEnumeration,
  SliceWalletRecoveryWalletAccount
} from "../types/recoveryRuntime"

const guardianAddedEvent = getAbiItem({
  abi: weightedEcdsaSignerAbi,
  name: "GuardianAdded"
})

const accountDeployedEvent = getAbiItem({
  abi: entryPoint09Abi,
  name: "AccountDeployed"
})
const deploySelector = toFunctionSelector(kernelFactoryAbi[0])
const deployWithFactorySelector = toFunctionSelector(kernelStakerAbi[0])

/** Accounts a wallet is checked against at most: every Slice account it recovers. */
const maxWalletAccounts = 32

/**
 * How an account was created, read from its deployment: the factory call is
 * part of the transaction that deployed it, whatever wrapped it. Null when
 * the account was never deployed or not by the Slice factory.
 */
export const readSliceWalletAccountCreation = async ({
  account,
  chainId,
  client
}: {
  account: Address
  chainId: number
  client: SliceKernelClient
}) => {
  const deployment = resolveSliceWalletDeployment({ chainId })
  const [deployed] = await getAction(
    client,
    getLogs,
    "getLogs"
  )({
    address: entryPoint09Address,
    args: { sender: account },
    event: accountDeployedEvent,
    fromBlock: "earliest",
    toBlock: "latest"
  })
  if (deployed?.transactionHash == null) return null
  const transaction = await getAction(
    client,
    getTransaction,
    "getTransaction"
  )({ hash: deployed.transactionHash })
  // The initCode names the factory and its call: Slice's Staker forwarding to
  // KernelFactory (a bundled deployment), or KernelFactory itself (one its
  // signer submitted, such as a recovery). Search case-insensitively; decode
  // the original bytes.
  const input = transaction.input.toLowerCase()
  const { staker } = deployment
  const deployments = [
    {
      marker: `${deployment.factory.slice(2).toLowerCase()}${deploySelector.slice(2)}`,
      unwrap: (factoryData: Hex) => factoryData
    },
    ...(staker === null
      ? []
      : [
          {
            marker: `${staker.slice(2).toLowerCase()}${deployWithFactorySelector.slice(2)}`,
            unwrap: (factoryData: Hex) => {
              const call = decodeKernelStakerFactoryArgs({
                factory: staker,
                factoryData,
                staker
              })
              if (
                call === null ||
                !isAddressEqual(call.factory, deployment.factory)
              )
                throw new Error("Not a KernelFactory deployment.")
              return call.factoryData
            }
          }
        ])
  ]
  for (const { marker, unwrap } of deployments) {
    for (
      let at = input.indexOf(marker);
      at !== -1;
      at = input.indexOf(marker, at + 2)
    ) {
      try {
        const creation = await assertSliceWalletFactoryArgs({
          chainId,
          client,
          factory: deployment.factory,
          factoryData: unwrap(`0x${transaction.input.slice(at + 40)}` as Hex)
        })
        const credential = {
          credentialIdHash: creation.credentialIdHash,
          publicKey: creation.publicKey
        }
        if (
          isAddressEqual(
            predictSliceWalletKernelAccountAddressFromInitConfig({
              chainId,
              credential,
              factoryVersion: creation.factoryVersion,
              index: BigInt(creation.accountIndex),
              initConfig: creation.initConfig
            }),
            account
          )
        )
          return creation
      } catch {
        // Another account's deployment in the same bundle, or unrelated bytes.
      }
    }
  }
  return null
}

/**
 * The Slice accounts a wallet guards: those whose installed recovery
 * permission lists it among its guardians. WeightedECDSASigner logs every
 * guardian it adds; the transaction that added this one names the
 * permission through the timelock policy's logs for the same account. Each
 * permission is confirmed live and canonical onchain, its guardians read
 * back, and each account's creation gives its index and original passkey,
 * as a recovery key would.
 */
export const findSliceWalletRecoveryWalletAccounts = async ({
  batchFetch,
  chainId,
  client,
  signerAddress,
  tokens
}: SliceWalletRecoveryAccountEnumeration & {
  chainId: number
  client: SliceKernelClient
  signerAddress: Address
}): Promise<SliceWalletRecoveryWalletAccount[]> => {
  const deployment = resolveSliceWalletDeployment({ chainId })
  const guardian = getAddress(signerAddress)
  const signerModule = deployment.manifest.contracts.weightedEcdsaSigner.address
  const timelockPolicy = deployment.manifest.contracts.timelockPolicy.address
  const logs = await getAction(
    client,
    getLogs,
    "getLogs"
  )({
    address: signerModule,
    args: { guardian },
    event: guardianAddedEvent,
    fromBlock: "earliest",
    toBlock: "latest"
  })
  const installs = new Map<Lowercase<Address>, Set<Hex>>()
  for (const { args, transactionHash } of logs) {
    const kernel = args.kernel?.toLowerCase() as Lowercase<Address> | undefined
    if (kernel === undefined || transactionHash === null) continue
    if (!installs.has(kernel) && installs.size === maxWalletAccounts) continue
    installs.set(
      kernel,
      (installs.get(kernel) ?? new Set()).add(transactionHash)
    )
  }
  const found = await Promise.all(
    [...installs].map(async ([kernel, transactions]) => {
      const account = getAddress(kernel)
      const walletTopic = pad(kernel, { size: 32 }).toLowerCase()
      // The permission ids the timelock policy logged for this account in
      // the transactions that added the guardian.
      const ids = new Set<Hex>()
      for (const hash of transactions) {
        const receipt = await getAction(
          client,
          getTransactionReceipt,
          "getTransactionReceipt"
        )({ hash })
        for (const log of receipt.logs) {
          const [, wallet, id] = log.topics
          if (
            isAddressEqual(log.address, timelockPolicy) &&
            wallet?.toLowerCase() === walletTopic &&
            id !== undefined
          )
            ids.add(id.toLowerCase() as Hex)
        }
      }
      for (const id of ids) {
        const permissionId = slice(id, 0, 4)
        const recoveryGuardians = await readSliceWalletRecoveryGuardians({
          account,
          client,
          permissionId,
          signerModule
        })
        // A later removal, or a permission this wallet left, recovers nothing.
        if (
          recoveryGuardians === null ||
          !recoveryGuardians.guardians.some(({ address }) =>
            isAddressEqual(address, guardian)
          )
        )
          continue
        // Only Slice's canonical recovery permission for these guardians.
        const canonical = await buildRecoveryPermissionInitConfig({
          chainId,
          factoryVersion: deployment.profile.id,
          recoveryGuardians
        })
        if (canonical.permissionId.toLowerCase() !== permissionId.toLowerCase())
          continue
        const config = await getRecoveryConfig({
          account,
          client,
          permissionId
        })
        if (!config.initialized) continue
        const creation = await readSliceWalletAccountCreation({
          account,
          chainId,
          client
        })
        if (creation === null) return null
        return {
          account,
          accountIndex: creation.accountIndex,
          chainId,
          credentialIdHash: creation.credentialIdHash,
          credentialPublicKey: creation.publicKey,
          factoryVersion: creation.factoryVersion,
          initConfig: creation.initConfig,
          recoveryGuardians
        }
      }
      return null
    })
  )
  const accounts = found
    .filter((row): row is NonNullable<typeof row> => row !== null)
    .sort((left, right) => left.accountIndex - right.accountIndex)
  if (accounts.length === 0) return []
  const activity = await loadSliceWalletAccountActivity(
    accounts.map(({ account }) => account),
    { batchFetch, ...(tokens === undefined ? {} : { tokens }) }
  )
  return accounts.map((row, index) => ({
    ...row,
    activity: activity[index] as NonNullable<(typeof activity)[number]>
  }))
}
