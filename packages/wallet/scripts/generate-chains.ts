#!/usr/bin/env bun

import { spawnSync } from "node:child_process"
import { readFileSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"
import { sliceAnvilChain } from "@slicekit/abi/deployments"
import { arbitrum, base, mainnet, optimism } from "viem/chains"
import deployments from "../../contracts/wallet/deployments/addresses.json"
import policy from "../config/chains.policy.json"
import {
  hasCompleteSliceWalletAdmissionEvidence,
  hasVerifiedCheckoutAuthorityDeployment,
  hasVerifiedGenericAuthorityDeployment,
  hasVerifiedManagementAuthorityDeployment,
  minimumSliceStakerUnstakeDelaySec
} from "./lib/chainAdmission"

const outputPath = resolve(import.meta.dir, "../src/protocol/chains.ts")
const checkOnly = process.argv.includes("--check")

if (deployments.version !== 4 || policy.version !== 1) {
  throw new Error("Unsupported Slice wallet chain input version.")
}

const chainIds = deployments.supportedChainIds
  .map(String)
  .sort((first, second) => Number(first) - Number(second))
const policyChainIds = Object.keys(policy.chains).sort(
  (first, second) => Number(first) - Number(second)
)
if (chainIds.join(",") !== policyChainIds.join(",")) {
  throw new Error(
    "Wallet deployment supportedChainIds and chain policy must match."
  )
}

// Slice's modules that log for wallet accounts (src/utils/SliceAccount.sol in
// packages/contracts/wallet), each with the block it was deployed at on each
// chain, where Slice's indexer reads its events from.
const indexedWalletContractNames = [
  "timelockPolicy",
  "weightedValidator",
  "weightedSigner",
  "scopedCallPolicy",
  "domainSignaturePolicy",
  "grantSignaturePolicy",
  "spendingLimitHook",
  "parentExecutor",
  "gasPolicy"
] as const
type IndexedWalletContractName = (typeof indexedWalletContractNames)[number]
const isIndexedWalletContractName = (
  name: string
): name is IndexedWalletContractName =>
  (indexedWalletContractNames as readonly string[]).includes(name)

// The revocation registry belongs to the authorization chain, where Slice ID
// configures it (`getSliceIdAuthorizationChain`). The deployment facts record
// it with the wallet contracts it is deployed beside; wallet manifests don't.
const authorizationChainContractNames = new Set([
  "authorizationRevocationRegistry",
  "delegationVerifier"
])
const isWalletContract = ([name]: readonly [string, unknown]) =>
  !authorizationChainContractNames.has(name)
// Their addresses, one on every chain, are emitted on their own: the wallet
// refuses app calls to them all the same (`sliceWalletInfrastructureAddresses`).
const authorizationContractAddresses = Object.fromEntries(
  [...authorizationChainContractNames].map((name) => {
    const contract = (
      deployments.contracts as Partial<Record<string, { address: string }>>
    )[name]
    if (contract === undefined) {
      throw new Error(`Missing deployment facts for ${name}.`)
    }
    return [name, contract.address]
  })
)
// The Staker's salt is a deployment input, not a manifest fact.
const { salt: _stakerSalt, ...sliceStaker } = deployments.contracts.sliceStaker
const walletContracts = Object.fromEntries(
  Object.entries({ ...deployments.contracts, sliceStaker }).filter(
    isWalletContract
  )
)
const developmentStaker = deployments.development.sliceStaker

const entries = chainIds.map((chainId) => {
  const chain = [mainnet, optimism, base, arbitrum].find(
    (chain) => chain.id === Number(chainId)
  )
  if (!chain?.contracts.multicall3) {
    throw new Error(
      `Missing Multicall3 deployment for wallet chain ${chainId}.`
    )
  }
  const policyChain = policy.chains[chainId as keyof typeof policy.chains]
  const deployment =
    deployments.chains[chainId as keyof typeof deployments.chains]
  if (deployment === undefined || deployment.chainId !== Number(chainId)) {
    throw new Error(`Missing deployment facts for wallet chain ${chainId}.`)
  }
  // deploy-wallet-contracts.sh keeps its own list of the logging modules: a
  // block it records for another name would otherwise be dropped unread.
  const recordedBlocks = Object.keys(deployment.deploymentBlocks ?? {}).sort()
  if (
    recordedBlocks.join(",") !==
    [...indexedWalletContractNames].sort().join(",")
  ) {
    throw new Error(
      `Wallet chain ${chainId} must record a deployment block for exactly the logging modules.`
    )
  }
  // The indexer reads each indexed contract's events from its deployment
  // block, recorded with its runtime by deploy-wallet-contracts.sh.
  const deploymentBlocks = Object.fromEntries(
    indexedWalletContractNames.map((name) => {
      const block =
        (deployment.deploymentBlocks as Partial<Record<string, number | null>>)[
          name
        ] ?? null
      const runtimeCodeHash = (
        deployment.runtimeCodeHashes as Partial<
          Record<string, `0x${string}` | null>
        >
      )[name]
      if (
        (block === null) !== (runtimeCodeHash == null) ||
        (block !== null && !(Number.isSafeInteger(block) && block >= 0))
      ) {
        throw new Error(
          `Wallet chain ${chainId} must record ${name}'s deployment block exactly when it records its runtime.`
        )
      }
      return [name, block]
    })
  ) as Record<IndexedWalletContractName, number | null>

  if (!/^[1-9]\d*$/.test(policyChain.appPermissions.defaultFeeLimitWei)) {
    throw new Error(
      `Wallet chain ${chainId} needs a default fee limit for app permissions.`
    )
  }
  if (
    !/^\d+$/.test(policyChain.sliceStaker.minimumStakeWei) ||
    policyChain.sliceStaker.minimumUnstakeDelaySec <
      minimumSliceStakerUnstakeDelaySec
  ) {
    throw new Error(
      `Wallet chain ${chainId} needs a Slice Staker stake and an unstake delay of at least one day.`
    )
  }
  const stakerRequirement = {
    ...policyChain.sliceStaker,
    owner: deployments.contracts.sliceStaker.owner
  }
  const admitted = hasCompleteSliceWalletAdmissionEvidence(
    deployment,
    stakerRequirement
  )
  const genericAuthorityAdmitted = hasVerifiedGenericAuthorityDeployment(
    deployment,
    stakerRequirement
  )
  const checkoutAuthorityAdmitted = hasVerifiedCheckoutAuthorityDeployment(
    deployment,
    stakerRequirement
  )
  const managementAuthorityAdmitted = hasVerifiedManagementAuthorityDeployment(
    deployment,
    stakerRequirement
  )

  return {
    admitted,
    appPermissions: policyChain.appPermissions,
    authorityAdmission: {
      checkout: checkoutAuthorityAdmitted,
      generic: genericAuthorityAdmitted,
      management: managementAuthorityAdmitted
    },
    chain: {
      contracts: { multicall3: chain.contracts.multicall3 },
      blockExplorers: {
        default: {
          name: `${policyChain.chain.name} Explorer`,
          url: policyChain.chain.blockExplorerUrl
        }
      },
      // A client's default polling and cache times follow it.
      blockTime: policyChain.chain.blockTime,
      id: deployment.chainId,
      name: policyChain.chain.name,
      nativeCurrency: policyChain.chain.nativeCurrency,
      rpcUrls: {
        default: { http: [policyChain.defaultTransports.rpcUrl] }
      }
    },
    defaultTransports: policyChain.defaultTransports,
    deploymentBlocks,
    executionSafety: policyChain.executionSafety,
    funding: policyChain.funding,
    rip7212Available: deployment.verification.rip7212Available,
    runtimeCodeHashes: Object.fromEntries(
      Object.keys(walletContracts).map((name) => [
        name,
        (
          deployment.runtimeCodeHashes as Partial<
            Record<string, `0x${string}` | null>
          >
        )[name] ?? null
      ])
    )
  }
})

const contractNames = Object.keys(walletContracts)
if (contractNames.some((name) => !/^[A-Za-z_$][\w$]*$/.test(name))) {
  throw new Error("Wallet deployment contract names must be identifiers.")
}
// A contract whose runtime holds the chain it was created on (an EIP-712
// domain: Solady caches the chain id and separator as immutables) can't be
// described on a local chain by Base's hash: the development manifest records
// none for it. Slice's EIP-712 modules are named, since a single chain's
// record shows no difference; any other is found by its chains' runtimes
// differing.
const eip712ContractNames = new Set([
  "cosignedSessionSigner",
  "weightedSigner",
  "weightedValidator"
])
const chainBoundContractNames = contractNames.filter(
  (name) =>
    eip712ContractNames.has(name) ||
    new Set(
      entries
        .map(({ runtimeCodeHashes }) => runtimeCodeHashes[name])
        .filter((hash) => hash !== null)
    ).size > 1
)
const contractEntries = contractNames
  .map(
    (name) => `  ${name}: {
    ...canonicalContracts.${name},
    runtimeCodeHash: runtimeCodeHashes.${name} ?? null${
      isIndexedWalletContractName(name)
        ? `,\n    deploymentBlock: deploymentBlocks.${name}`
        : ""
    }
  }`
  )
  .join(",\n")

const generated = `// Auto-generated from contracts deployment facts and wallet chain policy.
// Run: bun run generate:chains

import type { Hex } from "viem"
import type {
  SliceWalletChainManifest,
  SliceWalletContractDeployments
} from "./types/chains"

const parseBigIntFields = (manifest: Omit<SliceWalletChainManifest, "appPermissions" | "executionSafety"> & {
  appPermissions: { readonly defaultFeeLimitWei: string }
  executionSafety: { readonly [Key in keyof SliceWalletChainManifest["executionSafety"]]: string }
}): SliceWalletChainManifest => ({
  ...manifest,
  appPermissions: Object.freeze({
    defaultFeeLimitWei: BigInt(manifest.appPermissions.defaultFeeLimitWei)
  }),
  executionSafety: Object.freeze({
    maxCallGasLimit: BigInt(manifest.executionSafety.maxCallGasLimit),
    maxFeePerGas: BigInt(manifest.executionSafety.maxFeePerGas),
    maxNativeCostWei: BigInt(manifest.executionSafety.maxNativeCostWei),
    maxPaymasterPostOpGasLimit: BigInt(manifest.executionSafety.maxPaymasterPostOpGasLimit),
    maxPaymasterVerificationGasLimit: BigInt(manifest.executionSafety.maxPaymasterVerificationGasLimit),
    maxPrefundWei: BigInt(manifest.executionSafety.maxPrefundWei),
    maxPreVerificationGas: BigInt(manifest.executionSafety.maxPreVerificationGas),
    maxPriorityFeePerGas: BigInt(manifest.executionSafety.maxPriorityFeePerGas),
    maxVerificationGasLimit: BigInt(manifest.executionSafety.maxVerificationGasLimit)
  })
})

const freezeManifest = (manifest: SliceWalletChainManifest) => {
  Object.freeze(manifest.authorityAdmission)
  Object.freeze(manifest.chain.nativeCurrency)
  Object.freeze(manifest.chain.rpcUrls.default.http)
  Object.freeze(manifest.chain.rpcUrls.default)
  Object.freeze(manifest.chain.rpcUrls)
  Object.freeze(manifest.chain.contracts?.multicall3)
  Object.freeze(manifest.chain.contracts)
  if (manifest.chain.blockExplorers !== undefined) {
    Object.freeze(manifest.chain.blockExplorers.default)
    Object.freeze(manifest.chain.blockExplorers)
  }
  Object.freeze(manifest.chain)
  for (const contract of Object.values(manifest.contracts)) {
    Object.freeze(contract)
  }
  Object.freeze(manifest.contracts)
  Object.freeze(manifest.defaultTransports)
  Object.freeze(manifest.funding.sponsoredSecurityOperations)
  Object.freeze(manifest.funding)
  return Object.freeze(manifest)
}

const canonicalContracts = ${JSON.stringify(walletContracts, null, 2)} as const
const deployments = ${JSON.stringify(entries, null, 2)} as const

const buildContracts = (
  runtimeCodeHashes: Readonly<Record<keyof typeof canonicalContracts, Hex | null>>,
  deploymentBlocks: Readonly<Record<${indexedWalletContractNames.map((name) => JSON.stringify(name)).join(" | ")}, number | null>>
) => ({
${contractEntries}
}) satisfies SliceWalletContractDeployments

const productionManifests = Object.fromEntries(
  deployments.map(({ deploymentBlocks, runtimeCodeHashes, ...deployment }) => {
    const manifest = {
      ...deployment,
      contracts: buildContracts(runtimeCodeHashes, deploymentBlocks)
    }
    return [manifest.chain.id, freezeManifest(parseBigIntFields(manifest))]
  })
) as Readonly<Record<number, SliceWalletChainManifest>>

const canonicalDevelopmentManifest = productionManifests[8453]
if (canonicalDevelopmentManifest === undefined) {
  throw new Error("The canonical Base wallet manifest is missing.")
}

// Their runtimes hold the chain each was created on, so Base's hashes don't
// describe a local chain's copies.
const chainBoundContractNames = new Set<string>(${JSON.stringify(chainBoundContractNames)})
// The indexer reads these from their deployment block.
const indexedContractNames = new Set<string>(${JSON.stringify(indexedWalletContractNames)})

const developmentManifest = freezeManifest({
  ...canonicalDevelopmentManifest,
  admitted: true,
  authorityAdmission: { checkout: true, generic: true, management: true },
  chain: ${JSON.stringify(sliceAnvilChain, null, 2)},
  contracts: Object.fromEntries(
    Object.entries(canonicalDevelopmentManifest.contracts).map(
      ([name, contract]) => [
        name,
        name === "sliceStaker"
          ? // Anvil's Staker is owned by Anvil's first account, which seeds it.
            ${JSON.stringify({ ...developmentStaker, runtimeCodeHash: null }, null, 2)}
          : {
              ...contract,
              runtimeCodeHash: chainBoundContractNames.has(name)
                ? null
                : contract.runtimeCodeHash,
              // Anvil's wallet contracts are read from its genesis.
              ...(indexedContractNames.has(name) ? { deploymentBlock: 0 } : {})
            }
      ]
    )
  ) as SliceWalletChainManifest["contracts"],
  defaultTransports: {
    bundlerUrl: "http://127.0.0.1:4337",
    paymasterUrl: "http://127.0.0.1:4338",
    rpcUrl: "http://127.0.0.1:8545"
  },
  rip7212Available: false
})

export const sliceWalletChainManifests = Object.freeze({
  ...productionManifests,
  [developmentManifest.chain.id]: developmentManifest
} as Readonly<Record<number, SliceWalletChainManifest>>)

/**
 * The authorization chain's contracts, Slice ID's revocation registry and
 * delegation verifier, deployed beside the wallet's at one address on every
 * chain. No wallet manifest lists them; they are the wallet's own all the
 * same, and no app call or grant's call rule may reach them.
 */
export const sliceWalletAuthorizationContractAddresses = Object.freeze(${JSON.stringify(authorizationContractAddresses, null, 2)} as const)

export const sliceWalletSupportedChainIds = Object.freeze(
  deployments
    .filter((deployment) => deployment.admitted)
    .map((deployment) => deployment.chain.id)
)

export const sliceWalletDevelopmentChainIds = Object.freeze(
  [developmentManifest.chain.id]
)

export const getSliceWalletChainManifest = (chainId: number) => {
  const manifest = sliceWalletChainManifests[chainId]
  if (manifest === undefined || !manifest.admitted) {
    throw new Error(\`Slice Wallet chain \${chainId} is not provisioned.\`)
  }
  return manifest
}

/**
 * Slice ID's paymaster on a chain where it sponsors operations (its manifest
 * lists sponsored ones), so any app using Slice ID can ask for sponsorship
 * without a paymaster of its own. None on a development chain, whose
 * manifest carries production transports, or where Slice ID sponsors nothing.
 */
export const getSliceWalletPaymasterUrl = (chainId: number) => {
  const manifest = sliceWalletChainManifests[chainId]
  if (
    manifest === undefined ||
    sliceWalletDevelopmentChainIds.some((id) => id === chainId) ||
    manifest.funding.sponsoredSecurityOperations.length === 0
  )
    return undefined
  return manifest.defaultTransports.paymasterUrl
}

export const getSliceWalletChainPolicy = (chainId: number) => {
  const manifest = sliceWalletChainManifests[chainId]
  if (manifest === undefined) {
    throw new Error(\`Slice Wallet chain \${chainId} is unsupported.\`)
  }
  return manifest
}

export const assertSliceWalletAuthorityDeployment = ({
  authority,
  chainId
}: {
  authority: keyof SliceWalletChainManifest["authorityAdmission"]
  chainId: number
}) => {
  const manifest = getSliceWalletChainManifest(chainId)
  if (!manifest.authorityAdmission[authority]) {
    throw new Error(
      \`Slice Wallet \${authority} authority is not verified on chain \${chainId}.\`
    )
  }
  return manifest
}
`

const formatResult = spawnSync(
  "bunx",
  ["biome", "format", "--stdin-file-path", outputPath],
  {
    cwd: resolve(import.meta.dir, "../../.."),
    encoding: "utf8",
    input: generated
  }
)
if (formatResult.status !== 0) {
  throw new Error(
    `Could not format the generated chain manifest:\n${formatResult.stderr}`
  )
}
const formatted = formatResult.stdout

if (checkOnly) {
  const current = readFileSync(outputPath, "utf8")
  if (current !== formatted) {
    throw new Error(
      "Generated Slice wallet chain manifest is stale. Run bun run generate:chains."
    )
  }
} else {
  writeFileSync(outputPath, formatted)
}
