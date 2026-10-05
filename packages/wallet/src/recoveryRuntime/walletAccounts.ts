import {
  type Address,
  getAbiItem,
  getAddress,
  type Hex,
  isAddressEqual,
  pad,
  toFunctionSelector
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getLogs, getTransaction, readContract } from "viem/actions"
import { getAction } from "viem/utils"
import { loadSliceWalletAccountActivity } from "../accountActivity"
import { predictSliceWalletKernelAccountAddressFromInitConfig } from "../protocol/accountPrediction"
import { assertSliceWalletFactoryArgs } from "../protocol/factoryValidation"
import { kernelFactoryAbi, kernelStakerAbi } from "../protocol/kernel/abi"
import { resolveSliceWalletDeployment } from "../protocol/kernel/deploymentProfiles"
import { decodeKernelStakerFactoryArgs } from "../protocol/kernel/factory"
import { buildRecoveryPermissionInitConfig } from "../protocol/recovery"
import type { SliceKernelClient } from "../protocol/types/kernel"
import { getRecoveryConfig } from "../recovery"
import type {
  SliceWalletRecoveryAccountEnumeration,
  SliceWalletRecoveryWalletAccount
} from "../types/recoveryRuntime"

const timelockConfigUpdatedEvent = {
  anonymous: false,
  inputs: [
    { indexed: true, name: "wallet", type: "address" },
    { indexed: true, name: "id", type: "bytes32" },
    { indexed: false, name: "delay", type: "uint256" },
    { indexed: false, name: "expirationPeriod", type: "uint256" },
    { indexed: false, name: "guardian", type: "address" },
    { indexed: false, name: "epoch", type: "uint256" }
  ],
  name: "TimelockConfigUpdated",
  type: "event"
} as const

const ecdsaSignerAbi = [
  {
    inputs: [
      { name: "id", type: "bytes32" },
      { name: "wallet", type: "address" }
    ],
    name: "signer",
    outputs: [{ name: "", type: "address" }],
    stateMutability: "view",
    type: "function"
  }
] as const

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
 * The Slice accounts a wallet can recover: those whose installed recovery
 * permission names it as the signer. Installs are found from the timelock
 * policy's events and confirmed live onchain; each account's creation gives
 * its index and original passkey, as a recovery key would.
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
  const signer = getAddress(signerAddress)
  const { permissionId } = await buildRecoveryPermissionInitConfig({
    chainId,
    factoryVersion: deployment.profile.id,
    recoverySignerAddress: signer
  })
  const id = pad(permissionId, { dir: "right", size: 32 })
  const logs = await getAction(
    client,
    getLogs,
    "getLogs"
  )({
    address: deployment.manifest.contracts.timelockPolicy.address,
    args: { id },
    event: timelockConfigUpdatedEvent,
    fromBlock: "earliest",
    toBlock: "latest"
  })
  const candidates = [
    ...new Set(
      logs
        .map(({ args }) => args.wallet?.toLowerCase())
        .filter((wallet): wallet is Lowercase<Address> => wallet !== undefined)
    )
  ]
    .slice(0, maxWalletAccounts)
    .map((wallet) => getAddress(wallet))
  const found = await Promise.all(
    candidates.map(async (account) => {
      const [owner, config] = await Promise.all([
        getAction(
          client,
          readContract,
          "readContract"
        )({
          abi: ecdsaSignerAbi,
          address: deployment.manifest.contracts.ecdsaSigner.address,
          args: [id, account],
          functionName: "signer"
        }),
        getRecoveryConfig({ account, client, permissionId })
      ])
      // A later removal, or the same id for another signer, recovers nothing.
      if (!config.initialized || !isAddressEqual(owner, signer)) return null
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
        initConfig: creation.initConfig
      }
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
