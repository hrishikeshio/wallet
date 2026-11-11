// Auto-generated from contracts deployment facts and wallet chain policy.
// Run: bun run generate:chains

import type { Hex } from "viem"
import type {
  SliceWalletChainManifest,
  SliceWalletContractDeployments
} from "./types/chains"

const parseBigIntFields = (
  manifest: Omit<SliceWalletChainManifest, "executionSafety"> & {
    executionSafety: {
      readonly [Key in keyof SliceWalletChainManifest["executionSafety"]]: string
    }
  }
): SliceWalletChainManifest => ({
  ...manifest,
  executionSafety: Object.freeze({
    maxCallGasLimit: BigInt(manifest.executionSafety.maxCallGasLimit),
    maxFeePerGas: BigInt(manifest.executionSafety.maxFeePerGas),
    maxNativeCostWei: BigInt(manifest.executionSafety.maxNativeCostWei),
    maxPaymasterPostOpGasLimit: BigInt(
      manifest.executionSafety.maxPaymasterPostOpGasLimit
    ),
    maxPaymasterVerificationGasLimit: BigInt(
      manifest.executionSafety.maxPaymasterVerificationGasLimit
    ),
    maxPrefundWei: BigInt(manifest.executionSafety.maxPrefundWei),
    maxPreVerificationGas: BigInt(
      manifest.executionSafety.maxPreVerificationGas
    ),
    maxPriorityFeePerGas: BigInt(manifest.executionSafety.maxPriorityFeePerGas),
    maxVerificationGasLimit: BigInt(
      manifest.executionSafety.maxVerificationGasLimit
    )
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

const canonicalContracts = {
  entryPoint: {
    address: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
    version: "0.9"
  },
  sliceStaker: {
    owner: "0x49c037287Ee60231Ca049651c147c9eC5BAEc47F",
    address: "0x6A050D4D492735F8CDec62fdB118FDbeA59daAff",
    initCodeHash:
      "0x485ffaea1dcc864f553d3f562d3ce82fa19c39399595cb0d80ec749bccdc02a9"
  },
  kernelImplementation: {
    address: "0x6250926dd0309d9DeAaEb4a2c413dA5F3C4de37a",
    initCodeHash:
      "0xc05362c7ed211851196215c2f61a5448d34669ae6153ca52994cfd3a7efb89d5",
    version: "0.4.0"
  },
  kernelImmutableEcdsa: {
    address: "0x03E2b3C7aab4080935f1E396337a19E0e5f3389a",
    initCodeHash:
      "0x8ee46ecea199c5212e894a4a259dbafad6296f1e696b8364b012381eac48b6af"
  },
  kernelFactory: {
    address: "0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d",
    initCodeHash:
      "0x0aded6c617c56c2613afd7361d232d74dc937d78662f38c14e1848d891437070"
  },
  webAuthnRootValidator: {
    address: "0xBe35d48B4656e2B708BfaA81A9fd39FEe9652e03"
  },
  webAuthnSigner: {
    address: "0x7829d99a4aB98f61d2170f69d386A1f452141fc1"
  },
  erc6492BootstrapFactory: {
    address: "0x2A0937A0b159B78E0c28944d98a96685882E9c40"
  },
  callPolicy: {
    address: "0x365266C4Df59dFe384b076192489E82c47A6422b",
    version: "0.0.4"
  },
  timestampPolicy: {
    address: "0xCac601D9A33447a687dF4277EE453609BFcBD0Be"
  },
  rateLimitPolicy: {
    address: "0xe923B824FD97450D593b6c9e44AaBefFbe4fe17F"
  },
  denySignaturePolicy: {
    address: "0xEea907FdFC9e7155117993F8ff6494dC4eFb91e7"
  },
  sudoPolicy: {
    address: "0xb58fB922198a436c0C8f1119129B477FC4Bddb1D"
  },
  p256Verifier: {
    address: "0xc2b78104907F722DABAc4C69f826a522B2754De4"
  },
  soladyP256Verifier: {
    address: "0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a"
  },
  weightedP256Signer: {
    address: "0x963B1377e87701a94357b924c9C1cF2d9263FB06",
    version: "1"
  },
  weightedEcdsaSigner: {
    address: "0x092edb7a5cb65725e3e78452c1C79B13d7B4f32a"
  },
  timelockPolicy: {
    address: "0xF1294269053831D58c7e6384B8f598Fa35900D4f"
  },
  slicerRegistryPolicy: {
    address: "0x20Cc5bF73f9276Bc520395958E45a3D41B299420"
  }
} as const
const deployments = [
  {
    admitted: false,
    authorityAdmission: {
      checkout: false,
      generic: false,
      management: false
    },
    chain: {
      contracts: {
        multicall3: {
          address: "0xca11bde05977b3631167028862be2a173976ca11",
          blockCreated: 14353601
        }
      },
      blockExplorers: {
        default: {
          name: "Ethereum Explorer",
          url: "https://etherscan.io"
        }
      },
      id: 1,
      name: "Ethereum",
      nativeCurrency: {
        decimals: 18,
        name: "Ether",
        symbol: "ETH"
      },
      rpcUrls: {
        default: {
          http: ["https://eth.merkle.io"]
        }
      }
    },
    defaultTransports: {
      bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/1/bundler",
      paymasterUrl: "https://id-registry.slice.so/v1/wallet-rpc/1/paymaster",
      rpcUrl: "https://eth.merkle.io"
    },
    deploymentBlocks: {
      timelockPolicy: null
    },
    executionSafety: {
      maxCallGasLimit: "3000000",
      maxFeePerGas: "100000000000",
      maxNativeCostWei: "50000000000000000",
      maxPaymasterPostOpGasLimit: "500000",
      maxPaymasterVerificationGasLimit: "1000000",
      maxPrefundWei: "100000000000000000",
      maxPreVerificationGas: "500000",
      maxPriorityFeePerGas: "5000000000",
      maxVerificationGasLimit: "5000000"
    },
    funding: {
      defaultPath: "self-funded-or-request-paymaster",
      sliceSponsorshipForExternalOrigins: false,
      sponsoredSecurityOperations: []
    },
    rip7212Available: true,
    runtimeCodeHashes: {
      entryPoint:
        "0x14ee3fe0191de027aecf20ffd7dbd985f5023b898fa429485d2dfe2286b42750",
      sliceStaker: null,
      kernelImplementation: null,
      kernelImmutableEcdsa: null,
      kernelFactory: null,
      webAuthnRootValidator: null,
      webAuthnSigner: null,
      erc6492BootstrapFactory: null,
      callPolicy: null,
      timestampPolicy: null,
      rateLimitPolicy: null,
      denySignaturePolicy: null,
      sudoPolicy: null,
      p256Verifier:
        "0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc",
      soladyP256Verifier:
        "0x9933b3f70809361dcfebe1f731b129890454cc29af5b32840dcae92400a8826b",
      weightedP256Signer: null,
      weightedEcdsaSigner: null,
      timelockPolicy: null,
      slicerRegistryPolicy: null
    }
  },
  {
    admitted: false,
    authorityAdmission: {
      checkout: false,
      generic: false,
      management: false
    },
    chain: {
      contracts: {
        multicall3: {
          address: "0xca11bde05977b3631167028862be2a173976ca11",
          blockCreated: 4286263
        }
      },
      blockExplorers: {
        default: {
          name: "OP Mainnet Explorer",
          url: "https://optimistic.etherscan.io"
        }
      },
      id: 10,
      name: "OP Mainnet",
      nativeCurrency: {
        decimals: 18,
        name: "Ether",
        symbol: "ETH"
      },
      rpcUrls: {
        default: {
          http: ["https://mainnet.optimism.io"]
        }
      }
    },
    defaultTransports: {
      bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/10/bundler",
      paymasterUrl: "https://id-registry.slice.so/v1/wallet-rpc/10/paymaster",
      rpcUrl: "https://mainnet.optimism.io"
    },
    deploymentBlocks: {
      timelockPolicy: null
    },
    executionSafety: {
      maxCallGasLimit: "3000000",
      maxFeePerGas: "20000000000",
      maxNativeCostWei: "10000000000000000",
      maxPaymasterPostOpGasLimit: "500000",
      maxPaymasterVerificationGasLimit: "1000000",
      maxPrefundWei: "20000000000000000",
      maxPreVerificationGas: "500000",
      maxPriorityFeePerGas: "2000000000",
      maxVerificationGasLimit: "5000000"
    },
    funding: {
      defaultPath: "self-funded-or-request-paymaster",
      sliceSponsorshipForExternalOrigins: false,
      sponsoredSecurityOperations: []
    },
    rip7212Available: true,
    runtimeCodeHashes: {
      entryPoint:
        "0x8500fa816e3e71f78b1ad6e164b455c900b0b7f835e77916f8c43974a24050c2",
      sliceStaker: null,
      kernelImplementation: null,
      kernelImmutableEcdsa: null,
      kernelFactory: null,
      webAuthnRootValidator: null,
      webAuthnSigner: null,
      erc6492BootstrapFactory: null,
      callPolicy: null,
      timestampPolicy: null,
      rateLimitPolicy: null,
      denySignaturePolicy: null,
      sudoPolicy: null,
      p256Verifier:
        "0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc",
      soladyP256Verifier:
        "0x9933b3f70809361dcfebe1f731b129890454cc29af5b32840dcae92400a8826b",
      weightedP256Signer: null,
      weightedEcdsaSigner: null,
      timelockPolicy: null,
      slicerRegistryPolicy: null
    }
  },
  {
    admitted: false,
    authorityAdmission: {
      checkout: false,
      generic: false,
      management: false
    },
    chain: {
      contracts: {
        multicall3: {
          address: "0xca11bde05977b3631167028862be2a173976ca11",
          blockCreated: 5022
        }
      },
      blockExplorers: {
        default: {
          name: "Base Explorer",
          url: "https://basescan.org"
        }
      },
      id: 8453,
      name: "Base",
      nativeCurrency: {
        decimals: 18,
        name: "Ether",
        symbol: "ETH"
      },
      rpcUrls: {
        default: {
          http: ["https://mainnet.base.org"]
        }
      }
    },
    defaultTransports: {
      bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/8453/bundler",
      paymasterUrl: "https://id-registry.slice.so/v1/wallet-rpc/8453/paymaster",
      rpcUrl: "https://mainnet.base.org"
    },
    deploymentBlocks: {
      timelockPolicy: null
    },
    executionSafety: {
      maxCallGasLimit: "3000000",
      maxFeePerGas: "20000000000",
      maxNativeCostWei: "10000000000000000",
      maxPaymasterPostOpGasLimit: "500000",
      maxPaymasterVerificationGasLimit: "1000000",
      maxPrefundWei: "20000000000000000",
      maxPreVerificationGas: "500000",
      maxPriorityFeePerGas: "2000000000",
      maxVerificationGasLimit: "5000000"
    },
    funding: {
      defaultPath: "self-funded-or-request-paymaster",
      sliceSponsorshipForExternalOrigins: false,
      sponsoredSecurityOperations: [
        "device-add",
        "device-remove",
        "recovery-cancel",
        "session-install"
      ]
    },
    rip7212Available: true,
    runtimeCodeHashes: {
      entryPoint:
        "0x826b7ec542db9f3345234a25c2a6330a61f99483dedb6e6709928cc97e4e4d5d",
      sliceStaker: null,
      kernelImplementation: null,
      kernelImmutableEcdsa: null,
      kernelFactory: null,
      webAuthnRootValidator: null,
      webAuthnSigner: null,
      erc6492BootstrapFactory: null,
      callPolicy: null,
      timestampPolicy: null,
      rateLimitPolicy: null,
      denySignaturePolicy: null,
      sudoPolicy: null,
      p256Verifier:
        "0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc",
      soladyP256Verifier:
        "0x9933b3f70809361dcfebe1f731b129890454cc29af5b32840dcae92400a8826b",
      weightedP256Signer: null,
      weightedEcdsaSigner: null,
      timelockPolicy: null,
      slicerRegistryPolicy: null
    }
  },
  {
    admitted: false,
    authorityAdmission: {
      checkout: false,
      generic: false,
      management: false
    },
    chain: {
      contracts: {
        multicall3: {
          address: "0xca11bde05977b3631167028862be2a173976ca11",
          blockCreated: 7654707
        }
      },
      blockExplorers: {
        default: {
          name: "Arbitrum One Explorer",
          url: "https://arbiscan.io"
        }
      },
      id: 42161,
      name: "Arbitrum One",
      nativeCurrency: {
        decimals: 18,
        name: "Ether",
        symbol: "ETH"
      },
      rpcUrls: {
        default: {
          http: ["https://arb1.arbitrum.io/rpc"]
        }
      }
    },
    defaultTransports: {
      bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/42161/bundler",
      paymasterUrl:
        "https://id-registry.slice.so/v1/wallet-rpc/42161/paymaster",
      rpcUrl: "https://arb1.arbitrum.io/rpc"
    },
    deploymentBlocks: {
      timelockPolicy: null
    },
    executionSafety: {
      maxCallGasLimit: "3000000",
      maxFeePerGas: "20000000000",
      maxNativeCostWei: "10000000000000000",
      maxPaymasterPostOpGasLimit: "500000",
      maxPaymasterVerificationGasLimit: "1000000",
      maxPrefundWei: "20000000000000000",
      maxPreVerificationGas: "500000",
      maxPriorityFeePerGas: "2000000000",
      maxVerificationGasLimit: "5000000"
    },
    funding: {
      defaultPath: "self-funded-or-request-paymaster",
      sliceSponsorshipForExternalOrigins: false,
      sponsoredSecurityOperations: []
    },
    rip7212Available: true,
    runtimeCodeHashes: {
      entryPoint:
        "0x366bdda453c3f5701b236ddf48347220c1ea6404a7f01861d79a30d25bb6eb74",
      sliceStaker: null,
      kernelImplementation: null,
      kernelImmutableEcdsa: null,
      kernelFactory: null,
      webAuthnRootValidator: null,
      webAuthnSigner: null,
      erc6492BootstrapFactory: null,
      callPolicy: null,
      timestampPolicy: null,
      rateLimitPolicy: null,
      denySignaturePolicy: null,
      sudoPolicy: null,
      p256Verifier:
        "0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc",
      soladyP256Verifier:
        "0x9933b3f70809361dcfebe1f731b129890454cc29af5b32840dcae92400a8826b",
      weightedP256Signer: null,
      weightedEcdsaSigner: null,
      timelockPolicy: null,
      slicerRegistryPolicy: null
    }
  }
] as const

const buildContracts = (
  runtimeCodeHashes: Readonly<
    Record<keyof typeof canonicalContracts, Hex | null>
  >,
  deploymentBlocks: { readonly timelockPolicy: number | null }
) =>
  ({
    entryPoint: {
      ...canonicalContracts.entryPoint,
      runtimeCodeHash: runtimeCodeHashes.entryPoint ?? null
    },
    sliceStaker: {
      ...canonicalContracts.sliceStaker,
      runtimeCodeHash: runtimeCodeHashes.sliceStaker ?? null
    },
    kernelImplementation: {
      ...canonicalContracts.kernelImplementation,
      runtimeCodeHash: runtimeCodeHashes.kernelImplementation ?? null
    },
    kernelImmutableEcdsa: {
      ...canonicalContracts.kernelImmutableEcdsa,
      runtimeCodeHash: runtimeCodeHashes.kernelImmutableEcdsa ?? null
    },
    kernelFactory: {
      ...canonicalContracts.kernelFactory,
      runtimeCodeHash: runtimeCodeHashes.kernelFactory ?? null
    },
    webAuthnRootValidator: {
      ...canonicalContracts.webAuthnRootValidator,
      runtimeCodeHash: runtimeCodeHashes.webAuthnRootValidator ?? null
    },
    webAuthnSigner: {
      ...canonicalContracts.webAuthnSigner,
      runtimeCodeHash: runtimeCodeHashes.webAuthnSigner ?? null
    },
    erc6492BootstrapFactory: {
      ...canonicalContracts.erc6492BootstrapFactory,
      runtimeCodeHash: runtimeCodeHashes.erc6492BootstrapFactory ?? null
    },
    callPolicy: {
      ...canonicalContracts.callPolicy,
      runtimeCodeHash: runtimeCodeHashes.callPolicy ?? null
    },
    timestampPolicy: {
      ...canonicalContracts.timestampPolicy,
      runtimeCodeHash: runtimeCodeHashes.timestampPolicy ?? null
    },
    rateLimitPolicy: {
      ...canonicalContracts.rateLimitPolicy,
      runtimeCodeHash: runtimeCodeHashes.rateLimitPolicy ?? null
    },
    denySignaturePolicy: {
      ...canonicalContracts.denySignaturePolicy,
      runtimeCodeHash: runtimeCodeHashes.denySignaturePolicy ?? null
    },
    sudoPolicy: {
      ...canonicalContracts.sudoPolicy,
      runtimeCodeHash: runtimeCodeHashes.sudoPolicy ?? null
    },
    p256Verifier: {
      ...canonicalContracts.p256Verifier,
      runtimeCodeHash: runtimeCodeHashes.p256Verifier ?? null
    },
    soladyP256Verifier: {
      ...canonicalContracts.soladyP256Verifier,
      runtimeCodeHash: runtimeCodeHashes.soladyP256Verifier ?? null
    },
    weightedP256Signer: {
      ...canonicalContracts.weightedP256Signer,
      runtimeCodeHash: runtimeCodeHashes.weightedP256Signer ?? null
    },
    weightedEcdsaSigner: {
      ...canonicalContracts.weightedEcdsaSigner,
      runtimeCodeHash: runtimeCodeHashes.weightedEcdsaSigner ?? null
    },
    timelockPolicy: {
      ...canonicalContracts.timelockPolicy,
      runtimeCodeHash: runtimeCodeHashes.timelockPolicy ?? null,
      deploymentBlock: deploymentBlocks.timelockPolicy
    },
    slicerRegistryPolicy: {
      ...canonicalContracts.slicerRegistryPolicy,
      runtimeCodeHash: runtimeCodeHashes.slicerRegistryPolicy ?? null
    }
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

const developmentManifest = freezeManifest({
  ...canonicalDevelopmentManifest,
  admitted: true,
  authorityAdmission: { checkout: true, generic: true, management: true },
  chain: {
    id: 31337,
    name: "Anvil",
    nativeCurrency: {
      decimals: 18,
      name: "Ether",
      symbol: "ETH"
    },
    rpcUrls: {
      default: {
        http: ["http://127.0.0.1:8545"]
      }
    },
    blockExplorers: {
      default: {
        name: "Anvil RPC",
        url: "http://127.0.0.1:8545"
      }
    },
    contracts: {
      multicall3: {
        address: "0xca11bde05977b3631167028862be2a173976ca11",
        blockCreated: 0
      }
    }
  },
  contracts: Object.fromEntries(
    Object.entries(canonicalDevelopmentManifest.contracts).map(
      ([name, contract]) => [
        name,
        name === "sliceStaker"
          ? // Anvil's Staker is owned by Anvil's first account, which seeds it.
            {
              owner: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
              address: "0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929",
              initCodeHash:
                "0x7b9879e21027005e86f379d1bf207de161e6ca7a01286a920e1eb4ae55b56cc5",
              runtimeCodeHash: null
            }
          : {
              ...contract,
              runtimeCodeHash:
                name === "weightedP256Signer" ? null : contract.runtimeCodeHash,
              // Anvil's wallet contracts are read from its genesis.
              ...(name === "timelockPolicy" ? { deploymentBlock: 0 } : {})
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

export const sliceWalletSupportedChainIds = Object.freeze(
  deployments
    .filter((deployment) => deployment.admitted)
    .map((deployment) => deployment.chain.id)
)

export const sliceWalletDevelopmentChainIds = Object.freeze([
  developmentManifest.chain.id
])

export const getSliceWalletChainManifest = (chainId: number) => {
  const manifest = sliceWalletChainManifests[chainId]
  if (manifest === undefined || !manifest.admitted) {
    throw new Error(`Slice Wallet chain ${chainId} is not provisioned.`)
  }
  return manifest
}

export const getSliceWalletChainPolicy = (chainId: number) => {
  const manifest = sliceWalletChainManifests[chainId]
  if (manifest === undefined) {
    throw new Error(`Slice Wallet chain ${chainId} is unsupported.`)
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
      `Slice Wallet ${authority} authority is not verified on chain ${chainId}.`
    )
  }
  return manifest
}
