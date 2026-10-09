#!/usr/bin/env bun

import {
  createPublicClient,
  createWalletClient,
  defineChain,
  getAddress,
  hashTypedData,
  http,
  isAddressEqual,
  parseErc6492Signature,
  parseEventLogs
} from "viem"
import {
  createBundlerClient,
  entryPoint09Abi,
  getUserOperationHash
} from "viem/account-abstraction"
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "../src/p256"
import { createSliceWalletPermissionAccount } from "../src/permissionAccount"
import {
  buildRecoveryPermissionInitConfig,
  buildSliceWalletPermissionEnableTypedData,
  createNativeTransferCallRule,
  createSliceWalletRecoveryKeyGuardians,
  getSliceWalletChainPolicy,
  getWalletPermissionId,
  getWalletPermissionValidAfter,
  type SliceWalletFrameSession,
  sliceWalletEntryPoint,
  sliceWalletKernelAddresses
} from "../src/protocol/index"
import { kernelFactoryAbi } from "../src/protocol/kernel"
import { encodeSliceWalletRecoveryCode } from "../src/recoveryCode"
import { createSliceWalletRecoveryRuntime } from "../src/recoveryRuntime/runtime"
import { getSliceWalletCredentialIdHash } from "../src/registry"
import {
  createSliceWalletRegisteredKernelAccount,
  getSliceWalletRootValidatorPublicKey,
  parseSliceWalletUncompressedPublicKey
} from "../src/rootValidator"
import type { SliceWalletSignerFrameClient } from "../src/types/frame"

const broadcaster = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
const recipient = "0x0000000000000000000000000000000000008128" as const
const depositValue = 20_000_000_000_000_000n
const rootKey = await generateSliceWalletP256KeyPair()
const registeredRootCredential = {
  credentialIdHash:
    "0xa5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5" as const,
  publicKey: rootKey.publicKeyHex
}

const configurations = [
  {
    bundlerUrl: process.argv[4] ?? "http://127.0.0.1:4337",
    chainId: 31_337,
    rpcUrl: process.argv[2] ?? "http://127.0.0.1:8545"
  },
  {
    bundlerUrl: process.argv[5] ?? "http://127.0.0.1:4338",
    chainId: 10,
    rpcUrl: process.argv[3] ?? "http://127.0.0.1:8546"
  }
] as const

const localChain = (chainId: number, rpcUrl: string) =>
  defineChain({
    id: chainId,
    name: `Slice Wallet Anvil ${chainId}`,
    nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
    rpcUrls: { default: { http: [rpcUrl] } },
    contracts: {
      multicall3: {
        address: "0xcA11bde05977b3631167028862bE2a173976CA11"
      }
    }
  })

const results = await Promise.all(
  configurations.map(async ({ bundlerUrl, chainId, rpcUrl }) => {
    const chain = defineChain({
      id: chainId,
      name: `Slice Wallet Anvil ${chainId}`,
      nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
      rpcUrls: { default: { http: [rpcUrl] } },
      contracts: {
        multicall3: {
          address: "0xcA11bde05977b3631167028862bE2a173976CA11"
        }
      }
    })
    const publicClient = createPublicClient({ chain, transport: http(rpcUrl) })
    if ((await publicClient.getChainId()) !== chainId) {
      throw new Error(`Wallet e2e RPC ${rpcUrl} returned the wrong chain.`)
    }
    const recovery = await buildRecoveryPermissionInitConfig({
      client: publicClient,
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
        broadcaster.address
      )
    })
    const account = await createSliceWalletRegisteredKernelAccount({
      chainId,
      client: publicClient,
      credential: registeredRootCredential,
      initConfig: recovery.initConfig,
      rootSigner: (challenge) =>
        encodeSliceWalletSyntheticWebAuthnSignature({
          chainId,
          challenge,
          key: rootKey.privateKey,
          origin: "http://localhost",
          rpId: "localhost",
          usePrecompiled: false
        })
    })
    // Signatures carry the KernelFactory call (compressed through the
    // bootstrap factory where it is deployed), so they verify on a chain with
    // no Slice Staker as on one with it.
    const message = "Slice Kernel v4 ERC-6492"
    const signature = await account.signMessage({ message })
    const proof = parseErc6492Signature(signature)
    const expectedProofFactory =
      chainId === 31_337
        ? sliceWalletKernelAddresses.erc6492BootstrapFactory
        : sliceWalletKernelAddresses.factory
    if (
      proof.address === undefined ||
      !isAddressEqual(proof.address, expectedProofFactory)
    ) {
      throw new Error(
        `Wallet e2e signature on chain ${chainId} does not carry the KernelFactory deployment.`
      )
    }
    if (
      !(await publicClient.verifyMessage({
        address: account.address,
        message,
        signature
      }))
    ) {
      throw new Error(`ERC-6492 verification failed on chain ${chainId}.`)
    }
    const walletClient = createWalletClient({
      account: broadcaster,
      chain,
      transport: http(rpcUrl)
    })
    const depositHash = await walletClient.writeContract({
      abi: entryPoint09Abi,
      address: sliceWalletEntryPoint.address,
      args: [account.address],
      functionName: "depositTo",
      value: depositValue
    })
    await publicClient.waitForTransactionReceipt({ hash: depositHash })

    if (chainId === 31_337) {
      // The first operation deploys the account through Slice's Staker, the
      // staked factory ERC-7562 bundlers require.
      const rootBundlerClient = createBundlerClient({
        account,
        chain,
        client: publicClient,
        transport: http(bundlerUrl)
      })
      const deploymentHash = await rootBundlerClient.sendUserOperation({
        calls: [{ data: "0x", to: recipient, value: 0n }]
      })
      const deploymentReceipt =
        await rootBundlerClient.waitForUserOperationReceipt({
          hash: deploymentHash
        })
      if (!deploymentReceipt.success) {
        throw new Error(`Wallet e2e deployment failed on chain ${chainId}.`)
      }
      const [deployed] = parseEventLogs({
        abi: entryPoint09Abi,
        eventName: "AccountDeployed",
        logs: deploymentReceipt.receipt.logs
      })
      const staker = getSliceWalletChainPolicy(chainId).contracts.sliceStaker
      if (
        deployed === undefined ||
        staker.address === null ||
        !isAddressEqual(deployed.args.factory, staker.address)
      ) {
        throw new Error(
          `Wallet e2e did not deploy through the Slice Staker on chain ${chainId}.`
        )
      }
    } else {
      // Chain 10's manifest has no Slice Staker, so no operation can deploy
      // the account there; anyone can still create it through KernelFactory.
      const refused = await account.getFactoryArgs().then(
        () => false,
        (error: Error) =>
          error.message.includes(
            `No Slice Staker is provisioned on chain ${chainId}`
          )
      )
      if (!refused) {
        throw new Error(
          `Wallet e2e built a deployment on chain ${chainId}, which has no Slice Staker.`
        )
      }
      const creationHash = await walletClient.writeContract({
        abi: kernelFactoryAbi,
        address: sliceWalletKernelAddresses.factory,
        args: [account.initialPackages, 0n],
        functionName: "deploy"
      })
      await publicClient.waitForTransactionReceipt({ hash: creationHash })
    }
    const sessionKey = await generateSliceWalletP256KeyPair()
    const validUntil = Math.floor(Date.now() / 1_000) + 3_600
    const policy = {
      account: account.address,
      calls: [createNativeTransferCallRule({ maximumValue: 1n, recipient })],
      chainId,
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 3_600 },
      validAfter: getWalletPermissionValidAfter(),
      validUntil,
      version: 1
    } as const
    const session = {
      account: account.address,
      chainId,
      expiresAt: validUntil,
      grantKind: "generic",
      permissionId: getWalletPermissionId(policy, sessionKey.signerId),
      policy,
      publicKey: sessionKey.publicKeyHex,
      signerId: sessionKey.signerId
    } satisfies SliceWalletFrameSession
    const frameClient: SliceWalletSignerFrameClient = {
      destroy: () => {},
      request: async (request) => {
        if (request.method !== "signScopedUserOperation") {
          throw new Error(
            "The two-chain drill received an unexpected frame request."
          )
        }
        const userOperationHash = getUserOperationHash({
          chainId,
          entryPointAddress: sliceWalletEntryPoint.address,
          entryPointVersion: "0.9",
          userOperation: {
            ...request.params.userOperation,
            signature: "0x"
          }
        })
        return {
          proposalHash: `0x${"00".repeat(32)}`,
          signature: await encodeSliceWalletSyntheticWebAuthnSignature({
            chainId,
            challenge: userOperationHash,
            key: sessionKey.privateKey,
            origin: "http://localhost",
            rpId: "localhost",
            usePrecompiled: false
          }),
          userOperationHash
        }
      }
    }
    const enableTypedData = await buildSliceWalletPermissionEnableTypedData({
      address: account.address,
      client: publicClient,
      session
    })
    const enableSignature = await encodeSliceWalletSyntheticWebAuthnSignature({
      chainId,
      challenge: hashTypedData(enableTypedData),
      key: rootKey.privateKey,
      origin: "http://localhost",
      rpId: "localhost",
      usePrecompiled: false
    })

    const permissionAccount = await createSliceWalletPermissionAccount({
      accountIndex: 0n,
      address: account.address,
      client: publicClient,
      credential: registeredRootCredential,
      enableNonce: enableTypedData.message.nonce,
      enableSignature,
      frameClient,
      mode: "generic",
      session
    })
    const sessionBundlerClient = createBundlerClient({
      account: permissionAccount,
      chain,
      client: publicClient,
      transport: http(bundlerUrl)
    })
    const userOperationHash = await sessionBundlerClient.sendUserOperation({
      calls: [{ data: "0x", to: recipient, value: 0n }]
    })
    const receipt = await sessionBundlerClient.waitForUserOperationReceipt({
      hash: userOperationHash
    })
    if (!receipt.success) {
      throw new Error(`Wallet e2e user operation failed on chain ${chainId}.`)
    }
    const code = await publicClient.getCode({ address: account.address })
    if (code === undefined || code === "0x") {
      throw new Error(
        `Wallet e2e account was not deployed on chain ${chainId}.`
      )
    }
    return {
      account: getAddress(account.address),
      chainId,
      permissionId: session.permissionId,
      signerId: session.signerId,
      userOperationHash
    }
  })
)

if (results[0]?.account !== results[1]?.account) {
  throw new Error("Counterfactual wallet address differs across local chains.")
}
console.log(JSON.stringify(results, null, 2))

/**
 * One recovery across both chains, as Slice ID runs it: chain 10 stands for
 * the authorization chain, where the account was never deployed, and 31337
 * for the wallet chain, where it was. The recovery key proposes on both (the
 * proposal deploys the account on chain 10 with its recovery), waits out one
 * timelock and executes both rotations together.
 */
const [walletConfiguration, authorizationConfiguration] = configurations
const recoveryKey = generatePrivateKey()
const recoverySigner = privateKeyToAccount(recoveryKey)
const recoveryRootKey = await generateSliceWalletP256KeyPair()
const recoveryRootCredentialId = Buffer.from(
  crypto.getRandomValues(new Uint8Array(16))
).toString("base64url")
const recoveryRootCredential = {
  credentialIdHash: getSliceWalletCredentialIdHash(recoveryRootCredentialId),
  publicKey: recoveryRootKey.publicKeyHex
}
const walletChain = localChain(
  walletConfiguration.chainId,
  walletConfiguration.rpcUrl
)
const walletPublicClient = createPublicClient({
  chain: walletChain,
  transport: http(walletConfiguration.rpcUrl)
})
const recoveryInit = await buildRecoveryPermissionInitConfig({
  chainId: walletConfiguration.chainId,
  client: walletPublicClient,
  recoveryGuardians: createSliceWalletRecoveryKeyGuardians(
    recoverySigner.address
  )
})
const recoverableAccount = await createSliceWalletRegisteredKernelAccount({
  chainId: walletConfiguration.chainId,
  client: walletPublicClient,
  credential: recoveryRootCredential,
  initConfig: recoveryInit.initConfig,
  rootSigner: (challenge) =>
    encodeSliceWalletSyntheticWebAuthnSignature({
      chainId: walletConfiguration.chainId,
      challenge,
      key: recoveryRootKey.privateKey,
      origin: "http://localhost",
      rpId: "localhost",
      usePrecompiled: false
    })
})
// Deployed on the wallet chain only.
const recoverableDeposit = await createWalletClient({
  account: broadcaster,
  chain: walletChain,
  transport: http(walletConfiguration.rpcUrl)
}).writeContract({
  abi: entryPoint09Abi,
  address: sliceWalletEntryPoint.address,
  args: [recoverableAccount.address],
  functionName: "depositTo",
  value: depositValue
})
await walletPublicClient.waitForTransactionReceipt({ hash: recoverableDeposit })
const recoverableDeployment = createBundlerClient({
  account: recoverableAccount,
  chain: walletChain,
  client: walletPublicClient,
  transport: http(walletConfiguration.bundlerUrl)
})
const recoverableReceipt =
  await recoverableDeployment.waitForUserOperationReceipt({
    hash: await recoverableDeployment.sendUserOperation({
      calls: [{ data: "0x", to: recipient, value: 0n }]
    })
  })
if (!recoverableReceipt.success)
  throw new Error("The recoverable account did not deploy on the wallet chain.")
const recoveryClients = new Map(
  configurations.map(({ chainId, rpcUrl }) => [
    chainId,
    createPublicClient({
      chain: localChain(chainId, rpcUrl),
      transport: http(rpcUrl)
    })
  ])
)
const authorizationClient = recoveryClients.get(
  authorizationConfiguration.chainId
)
if (authorizationClient === undefined)
  throw new Error("The authorization chain's client is missing.")
if (
  (await authorizationClient.getCode({
    address: recoverableAccount.address
  })) !== undefined
)
  throw new Error("The recoverable account must start undeployed on chain 10.")
// The recovery key pays every recovery transaction on both chains.
for (const client of recoveryClients.values())
  await client.request({
    method: "anvil_setBalance" as never,
    params: [recoverySigner.address, "0x56bc75e2d63100000"] as never
  })
const recoveryStorage = (() => {
  const values = new Map<string, string>()
  return {
    clear: () => values.clear(),
    getItem: (key: string) => values.get(key) ?? null,
    get length() {
      return values.size
    },
    key: (index: number) => [...values.keys()][index] ?? null,
    removeItem: (key: string) => {
      values.delete(key)
    },
    setItem: (key: string, value: string) => {
      values.set(key, value)
    }
  } satisfies Storage
})()
const replacementKey = await generateSliceWalletP256KeyPair()
const recovery = await createSliceWalletRecoveryRuntime({
  authorizations: {
    chainId: authorizationConfiguration.chainId,
    invalidationCall: { data: "0x", to: recipient, value: 0n },
    readEpoch: async () => 0
  },
  connect: (chainId) => {
    const configuration = configurations.find(
      (candidate) => candidate.chainId === chainId
    )
    if (configuration === undefined)
      throw new Error(`No local chain ${chainId}.`)
    return {
      batchFetch: async () => [],
      chain: localChain(chainId, configuration.rpcUrl),
      transport: http(configuration.rpcUrl)
    }
  },
  createReplacementCredential: async () => ({
    id: Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString(
      "base64url"
    ),
    publicKey: replacementKey.publicKeyHex
  }),
  rpId: "localhost",
  source: {
    allowedChainIds: configurations.map(({ chainId }) => chainId),
    kind: "code",
    recoveryCode: encodeSliceWalletRecoveryCode({
      account: recoverableAccount.address,
      accountIndex: 0,
      chainId: walletConfiguration.chainId,
      credentialIdHash: recoveryRootCredential.credentialIdHash,
      credentialPublicKey: recoveryRootCredential.publicKey,
      recoveryPrivateKey: recoveryKey
    })
  },
  storage: recoveryStorage,
  walletChainId: walletConfiguration.chainId
})
if (
  recovery.chainIds.join(",") !==
  `${authorizationConfiguration.chainId},${walletConfiguration.chainId}`
)
  throw new Error("Recovery must run on the authorization chain first.")
await recovery.propose()
const proposed = await recovery.getStatus()
if (
  proposed.chains.some(({ proposal }) => proposal?.status !== "pending") ||
  !proposed.chains.every(({ deployed }) => deployed)
)
  throw new Error(
    `Recovery did not propose on both chains: ${JSON.stringify(
      proposed.chains.map(({ chainId, deployed, proposal }) => ({
        chainId,
        deployed,
        status: proposal?.status
      }))
    )}`
  )
// One timelock, waited out on both chains together.
for (const client of recoveryClients.values()) {
  await client.request({
    method: "evm_increaseTime" as never,
    params: [proposed.config.delaySec + 60] as never
  })
  await client.request({ method: "evm_mine" as never, params: [] as never })
}
await recovery.execute()
const replacementRoot = parseSliceWalletUncompressedPublicKey(
  replacementKey.publicKeyHex
)
for (const [chainId, client] of recoveryClients) {
  const root = await getSliceWalletRootValidatorPublicKey({
    account: recoverableAccount.address,
    chainId,
    client
  })
  if (root?.x !== replacementRoot.x || root.y !== replacementRoot.y)
    throw new Error(`Recovery did not rotate the root on chain ${chainId}.`)
}
const recovered = await recovery.getStatus()
if (!recovered.chains.every(({ recovered: rotated }) => rotated))
  throw new Error("The recovery status does not report both rotations.")
console.log(
  JSON.stringify(
    {
      recovery: {
        account: recoverableAccount.address,
        chains: recovered.chains.map(({ chainId, proposal }) => ({
          chainId,
          status: proposal?.status
        }))
      }
    },
    null,
    2
  )
)
