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
  createSliceWalletRecoveryGuardians,
  getSliceWalletChainPolicy,
  getWalletPermissionId,
  getWalletPermissionValidAfter,
  type SliceWalletFrameSession,
  sliceWalletEntryPoint,
  sliceWalletKernelAddresses,
  toWalletPermissionPolicies
} from "../src/protocol/index"
import {
  encodeKernelPermissionSignature,
  getKernelDomain,
  getKernelPermissionValidationId,
  kernelValidationInfoAbi
} from "../src/protocol/kernel"
import { resolveSliceWalletDeployment } from "../src/protocol/kernel/deploymentProfiles"
import {
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "../src/protocol/weightedRoot"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRegisteredKernelAccount
} from "../src/rootValidator"
import { createTestOwner, testOwnerSigner } from "../src/test/testOwner"
import type { SliceWalletSignerFrameClient } from "../src/types/frame"

const broadcaster = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
const recipient = "0x0000000000000000000000000000000000008128" as const
const depositValue = 20_000_000_000_000_000n
// The account's owner: a passkey and its leanSPHINCS key.
const rootKey = await createTestOwner()
const rootInstallHash = getSliceWalletRootInstallHash({
  owners: [{ publicKey: rootKey.publicKey }],
  salt: sliceWalletRootCreationSalt
})
const registeredRootCredential = {
  credentialIdHash:
    "0xa5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5" as const,
  publicKey: rootKey.publicKey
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
      recoveryGuardians: createSliceWalletRecoveryGuardians({
        keys: [{ address: broadcaster.address, kind: "wallet" }],
        threshold: 1
      })
    })
    // The root's packed approvals, under the configuration the account is
    // created with: the passkey that creates it under the creation salt.
    const rootSigner = createSliceWalletLocalRootSigner({
      chainId,
      client: publicClient,
      publicKey: rootKey.publicKey,
      rootInstallHash,
      sign: testOwnerSigner(rootKey)
    })
    const account = await createSliceWalletRegisteredKernelAccount({
      chainId,
      client: publicClient,
      credential: registeredRootCredential,
      initConfig: recovery.initConfig,
      rootSigner
    })
    // Signatures carry the KernelFactory call, so they verify before the
    // account is deployed: compressed through the bootstrap factory where
    // the chain's record holds it, to the KernelFactory itself until then.
    const { erc6492BootstrapFactory, factory } = resolveSliceWalletDeployment({
      chainId
    })
    const message = "Slice Kernel v4 ERC-6492"
    const signature = await account.signMessage({ message })
    const proof = parseErc6492Signature(signature)
    if (
      proof.address === undefined ||
      !isAddressEqual(proof.address, erc6492BootstrapFactory ?? factory)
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

    const sessionKey = await generateSliceWalletP256KeyPair()
    const validUntil = Math.floor(Date.now() / 1_000) + 3_600
    const policy = {
      account: account.address,
      calls: [createNativeTransferCallRule({ recipient })],
      chainId,
      // Room for a local chain's fees: GasPolicy charges each operation's most.
      feeLimit: { allowance: 10n ** 18n, periodSec: 604_800 },
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 3_600 },
      spendingLimits: [],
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
    // The root's approval of the enable digest, as Slice ID's permission
    // ceremony signs it.
    const enableSignature = await rootSigner(
      hashTypedData(enableTypedData),
      "typed_data",
      { purpose: "typed_data", typedData: enableTypedData }
    )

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
      policies.length !== toWalletPermissionPolicies(session.policy).length ||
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
    const [rootAnswer, grantAnswer] = await Promise.all(
      [
        // Deployed now: the root's signature is Kernel's, with no wrapper.
        await account.signMessage({ message }),
        concat([
          "0x02",
          session.permissionId,
          encodeKernelPermissionSignature({
            policySignatures: policies.map(() => "0x" as const),
            signerSignature: await encodeSliceWalletSyntheticWebAuthnSignature({
              chainId,
              challenge: personalSignHash,
              key: sessionKey.privateKey,
              origin: "http://localhost",
              rpId: "localhost",
              usePrecompiled: false
            })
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
