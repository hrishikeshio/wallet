import { describe, expect, it } from "bun:test"
import {
  type Address,
  concat,
  createPublicClient,
  custom,
  decodeFunctionData,
  type EIP1193Provider,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionData,
  getAbiItem,
  type Hex,
  isAddressEqual,
  pad,
  recoverTypedDataAddress,
  toFunctionSelector
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { anvil, base } from "viem/chains"
import {
  encodeSliceWalletRootValidatorData,
  predictSliceWalletKernelAccountAddressFromInitConfig
} from "../protocol/accountPrediction"
import { kernelFactoryAbi } from "../protocol/kernel/abi"
import { resolveSliceWalletDeployment } from "../protocol/kernel/deploymentProfiles"
import { getKernelStakerFactoryArgs } from "../protocol/kernel/factory"
import {
  buildRecoveryPermissionInitConfig,
  normalizeSliceWalletRecoveryGuardians
} from "../protocol/recovery"
import {
  getSliceWalletRecoveryFinalizationTypedData,
  weightedEcdsaSignerAbi
} from "../protocol/recoveryGuardians"
import { parseJsonRpcPayload } from "../rpc/readPayload"
import type { SliceWalletAccountActivityBatchRequest } from "../types/account"
import {
  createSliceWalletRecoveryWalletSigner,
  discoverSliceWalletRecoveryInjectedWallets
} from "./wallet"
import {
  findSliceWalletRecoveryWalletAccounts,
  readSliceWalletAccountCreation
} from "./walletAccounts"

const walletKey = `0x${"77".repeat(32)}` as const
const wallet = privateKeyToAccount(walletKey)
const otherWallet = privateKeyToAccount(`0x${"78".repeat(32)}`)
const deployment = resolveSliceWalletDeployment({ chainId: base.id })
const credential = {
  credentialIdHash: `0x${"44".repeat(32)}` as const,
  publicKey: `0x04${"55".repeat(64)}` as const
}

/** A wallet whose provider signs with a local key, as an extension would. */
const providerFor = (
  account = wallet,
  calls: { method: string; params?: unknown }[] = [],
  chain: { id: number; known: boolean } = { id: base.id, known: true }
) =>
  ({
    request: async ({
      method,
      params
    }: {
      method: string
      params?: readonly unknown[]
    }) => {
      calls.push({ method, params })
      if (method === "eth_chainId") return `0x${chain.id.toString(16)}`
      if (method === "eth_requestAccounts" || method === "eth_accounts")
        return [account.address]
      if (method === "personal_sign") {
        const [data] = params as [Hex, Address]
        return account.signMessage({ message: { raw: data } })
      }
      if (method === "eth_signTypedData_v4") {
        const [, json] = params as [Address, string]
        const { domain, message, primaryType, types } = JSON.parse(json)
        const { EIP712Domain: _domain, ...messageTypes } = types
        return account.signTypedData({
          domain,
          message,
          primaryType,
          types: messageTypes
        })
      }
      if (method === "wallet_switchEthereumChain") {
        if (!chain.known)
          throw Object.assign(new Error("Unrecognized chain ID"), {
            code: 4902
          })
        chain.id = Number.parseInt(
          (params as [{ chainId: Hex }])[0].chainId,
          16
        )
        return null
      }
      if (method === "wallet_addEthereumChain") {
        chain.known = true
        return null
      }
      throw new Error(`Unexpected wallet request ${method}`)
    }
  }) as EIP1193Provider

describe("recovery wallet signer", () => {
  it("signs typed data with its own key, as a guardian finalizes an operation", async () => {
    const signer = createSliceWalletRecoveryWalletSigner({
      address: wallet.address,
      chain: base,
      provider: providerFor()
    })
    const typedData = getSliceWalletRecoveryFinalizationTypedData({
      chainId: base.id,
      configurationEpoch: 1n,
      replayable: false,
      signerModule: deployment.manifest.contracts.weightedEcdsaSigner.address,
      userOperationHash: `0x${"ab".repeat(32)}`
    })
    const signature = await signer.account.signTypedData(typedData)

    expect(signature).toBe(await wallet.signTypedData(typedData))
    expect(await recoverTypedDataAddress({ ...typedData, signature })).toBe(
      wallet.address
    )
  })

  it("moves the wallet to the recovery's network, adding it when unknown", async () => {
    const calls: { method: string }[] = []
    const chain = { id: 1, known: false }
    const signer = createSliceWalletRecoveryWalletSigner({
      address: wallet.address,
      chain: base,
      provider: providerFor(wallet, calls, chain)
    })
    await signer.prepareTransaction()
    expect(chain.id).toBe(base.id)
    expect(calls.map(({ method }) => method)).toEqual([
      "eth_chainId",
      "wallet_switchEthereumChain",
      "wallet_addEthereumChain",
      "wallet_switchEthereumChain"
    ])
    calls.length = 0
    await signer.prepareTransaction()
    expect(calls.map(({ method }) => method)).toEqual(["eth_chainId"])
  })

  it("lists the browser's wallets, falling back to the injected one", async () => {
    const target = new EventTarget() as EventTarget & {
      ethereum?: EIP1193Provider
    }
    const provider = providerFor()
    target.addEventListener("eip6963:requestProvider", () => {
      target.dispatchEvent(
        new CustomEvent("eip6963:announceProvider", {
          detail: {
            info: { name: "Rabby", rdns: "io.rabby", uuid: "rabby-1" },
            provider
          }
        })
      )
    })
    expect(
      await discoverSliceWalletRecoveryInjectedWallets(
        target as unknown as Window,
        10
      )
    ).toEqual([{ id: "rabby-1", name: "Rabby", provider, rdns: "io.rabby" }])
    const quiet = new EventTarget() as EventTarget & {
      ethereum?: EIP1193Provider
    }
    quiet.ethereum = provider
    expect(
      await discoverSliceWalletRecoveryInjectedWallets(
        quiet as unknown as Window,
        10
      )
    ).toEqual([{ id: "injected", name: "Browser wallet", provider }])
  })
})

describe("recovery wallet accounts", () => {
  it("finds the deployed accounts a wallet guards, with how they were created", async () => {
    // Two of three guardians, the wallet among them.
    const recoveryGuardians = normalizeSliceWalletRecoveryGuardians({
      guardians: [
        wallet,
        otherWallet,
        privateKeyToAccount(`0x${"79".repeat(32)}`)
      ].map(({ address }) => ({ address, weight: 1 })),
      threshold: 2
    })
    const recovery = await buildRecoveryPermissionInitConfig({
      chainId: base.id,
      recoveryGuardians
    })
    const id = pad(recovery.permissionId, { dir: "right", size: 32 })
    const rootInstall = {
      internalData: "0x" as const,
      module: deployment.rootValidator,
      moduleData: encodeSliceWalletRootValidatorData(credential),
      moduleType: 1n
    }
    const account = predictSliceWalletKernelAccountAddressFromInitConfig({
      chainId: base.id,
      credential,
      index: 2n,
      initConfig: recovery.initConfig
    })
    // Guarded once, then the guardian set changed: the permission it was in
    // holds other guardians now.
    const formerlyGuarded =
      "0x9999999999999999999999999999999999999999" as const
    const factoryData = encodeFunctionData({
      abi: kernelFactoryAbi,
      args: [[rootInstall, ...recovery.initConfig], 2n],
      functionName: "deploy"
    })
    // A bundle that wraps the deployment: only its bytes are searched.
    const bundleInput = concat([
      toFunctionSelector("function multicall(bytes[])"),
      pad("0x01"),
      deployment.factory,
      factoryData,
      pad("0x02")
    ])
    const signerModule =
      deployment.manifest.contracts.weightedEcdsaSigner.address
    const timelockPolicy = deployment.manifest.contracts.timelockPolicy.address
    const transactionFor = (kernel: Address) =>
      isAddressEqual(kernel, account)
        ? (`0x${"0d".repeat(32)}` as const)
        : (`0x${"0f".repeat(32)}` as const)
    const log = (
      address: Address,
      topics: readonly Hex[],
      data: Hex = "0x",
      transactionHash: Hex = `0x${"0d".repeat(32)}`
    ) => ({
      address,
      blockHash: `0x${"01".repeat(32)}`,
      blockNumber: "0x1",
      data,
      logIndex: "0x0",
      removed: false,
      topics,
      transactionHash,
      transactionIndex: "0x0"
    })
    const guardianAdded = (kernel: Address) =>
      log(
        signerModule,
        encodeEventTopics({
          abi: weightedEcdsaSignerAbi,
          args: { guardian: wallet.address, kernel },
          eventName: "GuardianAdded"
        }) as Hex[],
        encodeAbiParameters([{ type: "uint24" }], [1]),
        transactionFor(kernel)
      )
    // The timelock policy's log for the account, in the same transaction:
    // only its indexed wallet and id are read.
    const timelockLog = (kernel: Address) =>
      log(
        timelockPolicy,
        [`0x${"aa".repeat(32)}`, pad(kernel, { size: 32 }), id],
        "0x",
        transactionFor(kernel)
      )
    const guardianSlot = (target: Address, guardian: Address) => {
      if (!isAddressEqual(target, account)) return { next: target, weight: 0 }
      const ordered = recoveryGuardians.guardians.map(({ address }) => address)
      const at = ordered.findIndex((address) =>
        isAddressEqual(address, guardian)
      )
      return at === -1
        ? { next: target, weight: 0 }
        : { next: ordered[at + 1] ?? account, weight: 1 }
    }
    const refused: string[] = []
    const request = async ({
      method,
      params
    }: {
      method: string
      params?: readonly unknown[]
    }) => {
      // Discovery runs on Slice's RPC: every read must pass its policy.
      if (
        parseJsonRpcPayload({
          id: 1,
          jsonrpc: "2.0",
          method,
          params: params ?? []
        } as never) === null
      )
        refused.push(method)
      if (method === "eth_chainId") return `0x${base.id.toString(16)}`
      if (method === "eth_getLogs") {
        const [filter] = params as [{ address: Address }]
        if (isAddressEqual(filter.address, entryPoint09Address))
          return [
            log(
              entryPoint09Address,
              encodeEventTopics({
                abi: [
                  getAbiItem({ abi: entryPoint09Abi, name: "AccountDeployed" })
                ],
                args: { sender: account, userOpHash: `0x${"0e".repeat(32)}` }
              }) as Hex[],
              encodeAbiParameters(
                [{ type: "address" }, { type: "address" }],
                [
                  deployment.factory,
                  "0x0000000000000000000000000000000000000000"
                ]
              )
            )
          ]
        return [account, formerlyGuarded].map(guardianAdded)
      }
      if (method === "eth_getTransactionReceipt") {
        const [hash] = params as [Hex]
        const kernel =
          hash === transactionFor(account) ? account : formerlyGuarded
        return {
          blockHash: `0x${"01".repeat(32)}`,
          blockNumber: "0x1",
          contractAddress: null,
          cumulativeGasUsed: "0x1",
          effectiveGasPrice: "0x1",
          from: otherWallet.address,
          gasUsed: "0x1",
          logs: [guardianAdded(kernel), timelockLog(kernel)],
          logsBloom: `0x${"00".repeat(256)}`,
          status: "0x1",
          to: entryPoint09Address,
          transactionHash: hash,
          transactionIndex: "0x0",
          type: "0x0"
        }
      }
      if (method === "eth_getTransactionByHash")
        return {
          blockHash: `0x${"01".repeat(32)}`,
          blockNumber: "0x1",
          from: otherWallet.address,
          gas: "0x1",
          gasPrice: "0x1",
          hash: `0x${"0d".repeat(32)}`,
          input: bundleInput,
          nonce: "0x0",
          r: "0x1",
          s: "0x1",
          to: entryPoint09Address,
          transactionIndex: "0x0",
          type: "0x0",
          v: "0x1b",
          value: "0x0"
        }
      if (method === "eth_call") {
        const [call] = params as [{ data: Hex; to: Address }]
        if (isAddressEqual(call.to, signerModule)) {
          const decoded = decodeFunctionData({
            abi: weightedEcdsaSignerAbi,
            data: call.data
          })
          if (decoded.functionName === "weightedStorage") {
            const [, target] = decoded.args
            return isAddressEqual(target, account)
              ? encodeAbiParameters(
                  [{ type: "uint24" }, { type: "uint24" }, { type: "address" }],
                  [3, 2, recoveryGuardians.guardians[0]?.address as Address]
                )
              : encodeAbiParameters(
                  [{ type: "uint24" }, { type: "uint24" }, { type: "address" }],
                  [1, 1, "0x0000000000000000000000000000000000000077"]
                )
          }
          if (decoded.functionName === "guardian") {
            const [guardian, , target] = decoded.args
            if (
              !isAddressEqual(target, account) &&
              isAddressEqual(
                guardian,
                "0x0000000000000000000000000000000000000077"
              )
            )
              return encodeAbiParameters(
                [{ type: "uint24" }, { type: "address" }],
                [1, target]
              )
            const slot = guardianSlot(target, guardian)
            return encodeAbiParameters(
              [{ type: "uint24" }, { type: "address" }],
              [slot.weight, slot.next]
            )
          }
        }
        return encodeAbiParameters(
          [
            { type: "uint48" },
            { type: "uint48" },
            { type: "address" },
            { type: "bool" }
          ],
          [
            259_200,
            2_592_000,
            "0x0000000000000000000000000000000000000000",
            true
          ]
        )
      }
      throw new Error(`Unexpected request ${method}`)
    }
    const accounts = await findSliceWalletRecoveryWalletAccounts({
      batchFetch: async (
        requests: readonly SliceWalletAccountActivityBatchRequest[]
      ) =>
        requests.map(({ id: requestId, method }) => ({
          id: requestId,
          jsonrpc: "2.0" as const,
          result: method === "eth_getCode" ? "0x01" : "0x0"
        })),
      chainId: base.id,
      client: createPublicClient({
        chain: base,
        transport: custom({ request })
      }),
      signerAddress: wallet.address
    })
    expect(refused).toEqual([])
    expect(accounts).toHaveLength(1)
    expect(accounts[0]).toMatchObject({
      account,
      accountIndex: 2,
      chainId: base.id,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey: credential.publicKey,
      factoryVersion: deployment.profile.id,
      recoveryGuardians
    })
    // The same installs; decoded bytes come back in lowercase hex.
    const lower = (
      installs: readonly { internalData: Hex; moduleData: Hex }[] = []
    ) =>
      installs.map((install) => ({
        ...install,
        internalData: install.internalData.toLowerCase(),
        moduleData: install.moduleData.toLowerCase()
      }))
    expect(lower(accounts[0]?.initConfig)).toEqual(lower(recovery.initConfig))
  })

  it("reads how an account was created through the Slice Staker", async () => {
    const local = resolveSliceWalletDeployment({ chainId: anvil.id })
    const { staker } = local
    if (staker === null) throw new Error("Anvil's Slice Staker is missing.")
    const packages = [
      {
        internalData: "0x" as const,
        module: local.rootValidator,
        moduleData: encodeSliceWalletRootValidatorData(credential),
        moduleType: 1n
      }
    ]
    const account = predictSliceWalletKernelAccountAddressFromInitConfig({
      chainId: anvil.id,
      credential,
      index: 3n,
      initConfig: []
    })
    const deployment = getKernelStakerFactoryArgs({
      factory: local.factory,
      factoryData: encodeFunctionData({
        abi: kernelFactoryAbi,
        args: [packages, 3n],
        functionName: "deploy"
      }),
      staker
    })
    // handleOps carries the initCode: the Staker, then its call.
    const input = concat([
      toFunctionSelector("function handleOps(bytes[])"),
      pad("0x01"),
      deployment.factory,
      deployment.factoryData,
      pad("0x02")
    ])
    const request = async ({ method }: { method: string }) => {
      if (method === "eth_chainId") return `0x${anvil.id.toString(16)}`
      if (method === "eth_getLogs")
        return [
          {
            address: entryPoint09Address,
            blockHash: `0x${"01".repeat(32)}`,
            blockNumber: "0x1",
            data: encodeAbiParameters(
              [{ type: "address" }, { type: "address" }],
              [staker, "0x0000000000000000000000000000000000000000"]
            ),
            logIndex: "0x0",
            removed: false,
            topics: encodeEventTopics({
              abi: [
                getAbiItem({ abi: entryPoint09Abi, name: "AccountDeployed" })
              ],
              args: { sender: account, userOpHash: `0x${"0e".repeat(32)}` }
            }),
            transactionHash: `0x${"0d".repeat(32)}`,
            transactionIndex: "0x0"
          }
        ]
      if (method === "eth_getTransactionByHash")
        return {
          blockHash: `0x${"01".repeat(32)}`,
          blockNumber: "0x1",
          from: otherWallet.address,
          gas: "0x1",
          gasPrice: "0x1",
          hash: `0x${"0d".repeat(32)}`,
          input,
          nonce: "0x0",
          r: "0x1",
          s: "0x1",
          to: entryPoint09Address,
          transactionIndex: "0x0",
          type: "0x0",
          v: "0x1b",
          value: "0x0"
        }
      throw new Error(`Unexpected request ${method}`)
    }

    expect(
      await readSliceWalletAccountCreation({
        account,
        chainId: anvil.id,
        client: createPublicClient({
          chain: anvil,
          transport: custom({ request })
        })
      })
    ).toMatchObject({
      accountIndex: 3,
      credentialIdHash: credential.credentialIdHash,
      initConfig: [],
      publicKey: credential.publicKey
    })
  })
})
