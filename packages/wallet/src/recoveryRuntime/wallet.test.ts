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
  recoverMessageAddress,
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
  createRecoveryPermission
} from "../protocol/recovery"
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
  it("signs the operation hash exactly as the recovery key would", async () => {
    const hash = `0x${"ab".repeat(32)}` as const
    const signer = createSliceWalletRecoveryWalletSigner({
      address: wallet.address,
      chain: base,
      provider: providerFor()
    })
    const permission = createRecoveryPermission({
      recoverySigner: signer.account,
      recoverySignerAddress: wallet.address
    })
    const signature = await permission.signer.account.signMessage({
      message: { raw: hash }
    })
    // The ECDSA signer accepts the personal-message form of the hash.
    expect(signature).toBe(await wallet.signMessage({ message: { raw: hash } }))
    expect(
      await recoverMessageAddress({ message: { raw: hash }, signature })
    ).toBe(wallet.address)
    expect(permission.id).toBe(
      createRecoveryPermission({
        recoveryPrivateKey: walletKey,
        recoverySignerAddress: wallet.address
      }).id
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
  it("finds the deployed accounts a wallet recovers, with how they were created", async () => {
    const recovery = await buildRecoveryPermissionInitConfig({
      chainId: base.id,
      recoverySignerAddress: wallet.address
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
    // Installed the same permission id, but for another signer.
    const stranger = "0x9999999999999999999999999999999999999999" as const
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
    const configUpdated = {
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
    const log = (address: Address, topics: Hex[], data: Hex = "0x") => ({
      address,
      blockHash: `0x${"01".repeat(32)}`,
      blockNumber: "0x1",
      data,
      logIndex: "0x0",
      removed: false,
      topics,
      transactionHash: `0x${"0d".repeat(32)}`,
      transactionIndex: "0x0"
    })
    const configData = encodeAbiParameters(
      [
        { type: "uint256" },
        { type: "uint256" },
        { type: "address" },
        { type: "uint256" }
      ],
      [259_200n, 2_592_000n, "0x0000000000000000000000000000000000000000", 1n]
    )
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
        return [account, stranger].map((wallet) =>
          log(
            deployment.manifest.contracts.timelockPolicy.address,
            encodeEventTopics({
              abi: [configUpdated],
              args: { id, wallet }
            }) as Hex[],
            configData
          )
        )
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
        const owner = (target: Address) =>
          isAddressEqual(target, account) ? wallet.address : otherWallet.address
        if (
          isAddressEqual(
            call.to,
            deployment.manifest.contracts.ecdsaSigner.address
          )
        ) {
          const { args } = decodeFunctionData({
            abi: [
              {
                inputs: [{ type: "bytes32" }, { type: "address" }],
                name: "signer",
                outputs: [{ type: "address" }],
                stateMutability: "view",
                type: "function"
              }
            ],
            data: call.data
          })
          return encodeAbiParameters([{ type: "address" }], [owner(args[1])])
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
      factoryVersion: deployment.profile.id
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
