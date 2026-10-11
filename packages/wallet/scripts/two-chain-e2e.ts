#!/usr/bin/env bun

import {
  concat,
  createPublicClient,
  createWalletClient,
  defineChain,
  getAddress,
  hashMessage,
  hashTypedData,
  http,
  isAddressEqual,
  parseAbi,
  parseErc6492Signature,
  parseEventLogs,
  toPrefixedMessage
} from "viem"
import {
  createBundlerClient,
  entryPoint09Abi,
  getUserOperationHash
} from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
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
import {
  encodeKernelPermissionSignature,
  getKernelDomain,
  getKernelPermissionValidationId,
  kernelFactoryAbi,
  kernelValidationInfoAbi
} from "../src/protocol/kernel"
import { createSliceWalletRegisteredKernelAccount } from "../src/rootValidator"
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

// The runner starts both chains and bundlers on ports the system assigns: no
// port is known beforehand to fall back to, the dev stack's least of all.
const urlArgument = (index: number) => {
  const url = process.argv[index]
  if (url === undefined) {
    throw new Error(
      "Wallet e2e: run scripts/run-wallet-two-chain-e2e.sh, which passes the RPC and bundler URLs."
    )
  }
  return url
}

const configurations = [
  {
    bundlerUrl: urlArgument(4),
    chainId: 31_337,
    rpcUrl: urlArgument(2)
  },
  {
    bundlerUrl: urlArgument(5),
    chainId: 10,
    rpcUrl: urlArgument(3)
  }
] as const

const _localChain = (chainId: number, rpcUrl: string) =>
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
    // The grant's key runs the grant's calls and signs no message for the
    // account: Kernel holds DenySignaturePolicy last among the grant's
    // policies, and refuses the session key's signature in the form it takes
    // the root's.
    const { policies } = await publicClient.readContract({
      abi: kernelValidationInfoAbi,
      address: account.address,
      args: [getKernelPermissionValidationId(session.permissionId)],
      functionName: "validationInfo"
    })
    const lastPolicy = policies.at(-1)
    if (
      policies.length !== 4 ||
      lastPolicy === undefined ||
      !isAddressEqual(
        lastPolicy,
        sliceWalletKernelAddresses.denySignaturePolicy
      )
    ) {
      throw new Error(
        `Wallet e2e grant does not end with DenySignaturePolicy on chain ${chainId}.`
      )
    }
    const personalSignHash = hashTypedData({
      domain: getKernelDomain({ account: account.address, chainId }),
      message: { prefixed: toPrefixedMessage(message) },
      primaryType: "PersonalSign",
      types: { PersonalSign: [{ name: "prefixed", type: "bytes" }] }
    })
    const signPersonalSignHash = (key: typeof rootKey.privateKey) =>
      encodeSliceWalletSyntheticWebAuthnSignature({
        chainId,
        challenge: personalSignHash,
        key,
        origin: "http://localhost",
        rpId: "localhost",
        usePrecompiled: false
      })
    const [rootAnswer, grantAnswer] = await Promise.all(
      [
        concat(["0x00", await signPersonalSignHash(rootKey.privateKey)]),
        concat([
          "0x02",
          session.permissionId,
          encodeKernelPermissionSignature({
            policySignatures: policies.map(() => "0x" as const),
            signerSignature: await signPersonalSignHash(sessionKey.privateKey)
          })
        ])
      ].map((messageSignature) =>
        publicClient.readContract({
          abi: parseAbi([
            "function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)"
          ]),
          address: account.address,
          args: [hashMessage(message), messageSignature],
          functionName: "isValidSignature"
        })
      )
    )
    if (rootAnswer !== "0x1626ba7e" || grantAnswer !== "0xffffffff") {
      throw new Error(
        `Wallet e2e grant's key signs messages for the account on chain ${chainId}.`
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

// Recovery runs in replayable mode, one operation for every chain of an
// environment, so it can't span this drill's development and production
// chains: scripts/recovery-two-chain-e2e.ts covers it on chains 10 and 8453.
