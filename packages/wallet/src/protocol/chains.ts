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
  webAuthnSigner: {
    address: "0xfAaC6eB30Dc3f6A12AE24486F99EA4fEa82A886e"
  },
  erc6492BootstrapFactory: {
    address: "0x2A0937A0b159B78E0c28944d98a96685882E9c40"
  },
  timestampPolicy: {
    address: "0xB9f8f524bE6EcD8C945b1b87f9ae5C192FdCE20F"
  },
  rateLimitPolicy: {
    address: "0xf63d4139B25c836334edD76641356c6b74C86873"
  },
  denySignaturePolicy: {
    address: "0xEea907FdFC9e7155117993F8ff6494dC4eFb91e7"
  },
  p256Verifier: {
    address: "0xc2b78104907F722DABAc4C69f826a522B2754De4"
  },
  soladyP256Verifier: {
    address: "0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a"
  },
  timelockPolicy: {
    address: "0xe0a3Da23878746eD230A9189674690baA75aBfd7"
  },
  slicerRegistryHook: {
    address: "0xaf2D796b4F8FC40d1c7B3F725904CF480E1D2e16"
  },
  weightedValidator: {
    address: "0x8f53fB085104a67311e2B70C42B193107fb7c34a"
  },
  weightedSigner: {
    address: "0x09dD919844A360F59D6e3d386261C72a7f40F94E"
  },
  domainSignaturePolicy: {
    address: "0x015f01B7944C936Da3b5a6b34Cf33769C129652a"
  },
  spendingLimitHook: {
    address: "0x661dBE51e5b0b769fc422D2feDdF78e1de5a6798"
  },
  parentExecutor: {
    address: "0x8EcdfA0A6381469372E7fCA40257fc337C4FfAD6"
  },
  scopedCallPolicy: {
    address: "0xddDcbF4e7F844a60fB29441d073dc7fD39DF8b58"
  },
  gasPolicy: {
    address: "0xc8E0bB5206110135Ab46C62485b111936da4235d"
  },
  cosignedCheckoutSigner: {
    address: "0x2021C303F70aEf8f24AfcA62E62649bc4fD4e3dd"
  },
  grantSignaturePolicy: {
    address: "0xa2FF6eAeBC7d9A148041d28522868D3543e9e37B"
  },
  devicePolicy: {
    address: "0x7d4cC5f77a17cC3efD5BEefD798465820638295f"
  }
} as const
const deployments = [
  {
    admitted: true,
    authorityAdmission: {
      checkout: false,
      generic: true,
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
      blockTime: 12000,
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
      timelockPolicy: 26445924,
      weightedValidator: 26445925,
      weightedSigner: 26445926,
      devicePolicy: 26445937,
      scopedCallPolicy: 26445932,
      domainSignaturePolicy: 26445927,
      grantSignaturePolicy: 26445936,
      spendingLimitHook: 26445928,
      parentExecutor: 26445930,
      gasPolicy: 26445933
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
        "0x14ee3fe0191de027aecf20ffd7dbd985f5023b898fa429485d2dfe2286b42750",
      sliceStaker:
        "0xe21613c42bf614cbd507e6d3b777d260a4ccad5ea457e763dee790797bb1ac43",
      kernelImplementation:
        "0xf44970873402d1ffe6d2ef4875ee46361513ad5c29cc97f5030020c7feb0f974",
      kernelImmutableEcdsa:
        "0x842045424bbc4896fd1c50b7273a263129426624333c0e7d001adfc1f3c0c647",
      kernelFactory:
        "0xc962dc5e7447a3188a1ec4827e668fee7adbcd426d1440dc8b1f8669697c9770",
      webAuthnSigner:
        "0x8193a72faf611507479c5d0c7cfd8d13ae4cc7c786b759f6c1bc46e31165fa50",
      erc6492BootstrapFactory:
        "0xc9c3bce11fa5012a9267ef573765a700c6be3e8e167b62be3e6f83f5b6c14f2f",
      timestampPolicy:
        "0x1e7146c888fec3f757e9ed5473b766cdb8a782e1e10c39f65cbc68f4ab83c4d2",
      rateLimitPolicy:
        "0xb4fffdb494637e8e5bfc15d6500202c252392b498e518668f896dc6da0221183",
      denySignaturePolicy:
        "0x59bd2a7bcf409ca2c375e064f2e25f994db074facfcab0349b697cb50653e9c8",
      p256Verifier:
        "0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc",
      soladyP256Verifier:
        "0x9933b3f70809361dcfebe1f731b129890454cc29af5b32840dcae92400a8826b",
      timelockPolicy:
        "0x843ff5601ac0706a72d38a7ed9a3606e2c2ec98cf266ed93be45ac43a4ced16c",
      slicerRegistryHook: null,
      weightedValidator:
        "0xb46ba4fa37e1d7d19123754920e19af1e4dcbfcde4ed64b14f006302176b51a4",
      weightedSigner:
        "0xafdf49c55800964a868845ecf0dd8be4a0b96d91fa2b6ef3a2e65d02a86d22cf",
      domainSignaturePolicy:
        "0x60dc0c756698a440ae841dbfcf1ec34d8fb96816e4abda720e6597a98abc8d86",
      spendingLimitHook:
        "0x1bbbc350d8ba740b7f090e8481b967f8a22e55a42a231a8aec9edb18e51799e4",
      parentExecutor:
        "0xb5c3ff8e141f91b7005496b9e3822636bd6c70bc31aedc5fd5afd8c538ed7fab",
      scopedCallPolicy:
        "0x96e999ce34c9117c121d81f56f438ecd2c529027fdeebcc3d09c1abe7ddeba53",
      gasPolicy:
        "0x27dd6aa1330b294edf2f60708ce0cf5cf7bcdb9f88b20779f5dff5d55f5cbd68",
      cosignedCheckoutSigner: null,
      grantSignaturePolicy:
        "0x838fb2015ba09542f4e292824720b58c77a1b4114154533a60f85ce928cd455b",
      devicePolicy:
        "0x7f15603ea63f6ae358419d4804e788b17cfe1cfc0877bd3d8d1d40be475b1589"
    }
  },
  {
    admitted: true,
    authorityAdmission: {
      checkout: false,
      generic: true,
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
      blockTime: 2000,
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
      timelockPolicy: 159727194,
      weightedValidator: 159727195,
      weightedSigner: 159727196,
      devicePolicy: 159727203,
      scopedCallPolicy: 159727200,
      domainSignaturePolicy: 159727197,
      grantSignaturePolicy: 159727202,
      spendingLimitHook: 159727198,
      parentExecutor: 159727199,
      gasPolicy: 159727201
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
        "0x8500fa816e3e71f78b1ad6e164b455c900b0b7f835e77916f8c43974a24050c2",
      sliceStaker:
        "0xe21613c42bf614cbd507e6d3b777d260a4ccad5ea457e763dee790797bb1ac43",
      kernelImplementation:
        "0xcac2c6dc0daff405c18f5fbc720f8e6074b1b242b6e16f5814454e3246caea38",
      kernelImmutableEcdsa:
        "0x0833b4dd42194405aca44429947d06e796db630362e3fa12936e8bf20ccf8f97",
      kernelFactory:
        "0xc962dc5e7447a3188a1ec4827e668fee7adbcd426d1440dc8b1f8669697c9770",
      webAuthnSigner:
        "0x8193a72faf611507479c5d0c7cfd8d13ae4cc7c786b759f6c1bc46e31165fa50",
      erc6492BootstrapFactory:
        "0xc9c3bce11fa5012a9267ef573765a700c6be3e8e167b62be3e6f83f5b6c14f2f",
      timestampPolicy:
        "0x1e7146c888fec3f757e9ed5473b766cdb8a782e1e10c39f65cbc68f4ab83c4d2",
      rateLimitPolicy:
        "0xb4fffdb494637e8e5bfc15d6500202c252392b498e518668f896dc6da0221183",
      denySignaturePolicy:
        "0x59bd2a7bcf409ca2c375e064f2e25f994db074facfcab0349b697cb50653e9c8",
      p256Verifier:
        "0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc",
      soladyP256Verifier:
        "0x9933b3f70809361dcfebe1f731b129890454cc29af5b32840dcae92400a8826b",
      timelockPolicy:
        "0x843ff5601ac0706a72d38a7ed9a3606e2c2ec98cf266ed93be45ac43a4ced16c",
      slicerRegistryHook: null,
      weightedValidator:
        "0x3835b7676d744ee683d79c1bbd2bfcea20b7a17682b13d1e1a6914e819814a4f",
      weightedSigner:
        "0x15b43c3e84b4133a14f98e3461ef09554437945e499287b88687e69abf1d966a",
      domainSignaturePolicy:
        "0x60dc0c756698a440ae841dbfcf1ec34d8fb96816e4abda720e6597a98abc8d86",
      spendingLimitHook:
        "0x1bbbc350d8ba740b7f090e8481b967f8a22e55a42a231a8aec9edb18e51799e4",
      parentExecutor:
        "0xb5c3ff8e141f91b7005496b9e3822636bd6c70bc31aedc5fd5afd8c538ed7fab",
      scopedCallPolicy:
        "0x96e999ce34c9117c121d81f56f438ecd2c529027fdeebcc3d09c1abe7ddeba53",
      gasPolicy:
        "0x27dd6aa1330b294edf2f60708ce0cf5cf7bcdb9f88b20779f5dff5d55f5cbd68",
      cosignedCheckoutSigner: null,
      grantSignaturePolicy:
        "0x838fb2015ba09542f4e292824720b58c77a1b4114154533a60f85ce928cd455b",
      devicePolicy:
        "0x7f15603ea63f6ae358419d4804e788b17cfe1cfc0877bd3d8d1d40be475b1589"
    }
  },
  {
    admitted: true,
    authorityAdmission: {
      checkout: true,
      generic: true,
      management: true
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
      blockTime: 200,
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
      timelockPolicy: 59314172,
      weightedValidator: 59314178,
      weightedSigner: 59314190,
      devicePolicy: 59314263,
      scopedCallPolicy: 59314228,
      domainSignaturePolicy: 59314201,
      grantSignaturePolicy: 59314256,
      spendingLimitHook: 59314209,
      parentExecutor: 59314221,
      gasPolicy: 59314236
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
      sliceStaker:
        "0xe21613c42bf614cbd507e6d3b777d260a4ccad5ea457e763dee790797bb1ac43",
      kernelImplementation:
        "0xf8dd3e6bdb034eb9357a8ed1553de7eec56d0687a925f945cbc18037ee44ca05",
      kernelImmutableEcdsa:
        "0x6720b0b30c3e4e51b14f49332cf78c8521a4e57abcd037b6868665f2c1a09c9e",
      kernelFactory:
        "0xc962dc5e7447a3188a1ec4827e668fee7adbcd426d1440dc8b1f8669697c9770",
      webAuthnSigner:
        "0x8193a72faf611507479c5d0c7cfd8d13ae4cc7c786b759f6c1bc46e31165fa50",
      erc6492BootstrapFactory:
        "0xc9c3bce11fa5012a9267ef573765a700c6be3e8e167b62be3e6f83f5b6c14f2f",
      timestampPolicy:
        "0x1e7146c888fec3f757e9ed5473b766cdb8a782e1e10c39f65cbc68f4ab83c4d2",
      rateLimitPolicy:
        "0xb4fffdb494637e8e5bfc15d6500202c252392b498e518668f896dc6da0221183",
      denySignaturePolicy:
        "0x59bd2a7bcf409ca2c375e064f2e25f994db074facfcab0349b697cb50653e9c8",
      p256Verifier:
        "0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc",
      soladyP256Verifier:
        "0x9933b3f70809361dcfebe1f731b129890454cc29af5b32840dcae92400a8826b",
      timelockPolicy:
        "0x843ff5601ac0706a72d38a7ed9a3606e2c2ec98cf266ed93be45ac43a4ced16c",
      slicerRegistryHook:
        "0x818d1d754e2505d283042c81a5b8dd7698ba12c9a957667ec53767b8163e4758",
      weightedValidator:
        "0xfe47d0c8a376209f4f3fa273ca8335ccc85281b4b4417fcceb1d242489947404",
      weightedSigner:
        "0x90f9f55576bb5deb50cda4c8182692459ac5f38610d5e85e7d50a4d4190f147b",
      domainSignaturePolicy:
        "0x60dc0c756698a440ae841dbfcf1ec34d8fb96816e4abda720e6597a98abc8d86",
      spendingLimitHook:
        "0x1bbbc350d8ba740b7f090e8481b967f8a22e55a42a231a8aec9edb18e51799e4",
      parentExecutor:
        "0xb5c3ff8e141f91b7005496b9e3822636bd6c70bc31aedc5fd5afd8c538ed7fab",
      scopedCallPolicy:
        "0x96e999ce34c9117c121d81f56f438ecd2c529027fdeebcc3d09c1abe7ddeba53",
      gasPolicy:
        "0x27dd6aa1330b294edf2f60708ce0cf5cf7bcdb9f88b20779f5dff5d55f5cbd68",
      cosignedCheckoutSigner:
        "0xa20d7932ce7ce72ca51ea3fb354cccc38c0288b99b0507d2a358673d95ffa955",
      grantSignaturePolicy:
        "0x838fb2015ba09542f4e292824720b58c77a1b4114154533a60f85ce928cd455b",
      devicePolicy:
        "0x7f15603ea63f6ae358419d4804e788b17cfe1cfc0877bd3d8d1d40be475b1589"
    }
  },
  {
    admitted: true,
    authorityAdmission: {
      checkout: false,
      generic: true,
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
      blockTime: 250,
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
      timelockPolicy: 525487131,
      weightedValidator: 525487134,
      weightedSigner: 525487143,
      devicePolicy: 525487158,
      scopedCallPolicy: 525487151,
      domainSignaturePolicy: 525487146,
      grantSignaturePolicy: 525487156,
      spendingLimitHook: 525487147,
      parentExecutor: 525487149,
      gasPolicy: 525487153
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
        "0x366bdda453c3f5701b236ddf48347220c1ea6404a7f01861d79a30d25bb6eb74",
      sliceStaker:
        "0xe21613c42bf614cbd507e6d3b777d260a4ccad5ea457e763dee790797bb1ac43",
      kernelImplementation:
        "0xb9f12a225a92f41140f8aa7e834215e34d56aa7829c598c047e388bd916e864c",
      kernelImmutableEcdsa:
        "0x20b13c014b8d30fc38e9d169a6c1fdbc1ef7bacb486fdcbb544d09885ed4e614",
      kernelFactory:
        "0xc962dc5e7447a3188a1ec4827e668fee7adbcd426d1440dc8b1f8669697c9770",
      webAuthnSigner:
        "0x8193a72faf611507479c5d0c7cfd8d13ae4cc7c786b759f6c1bc46e31165fa50",
      erc6492BootstrapFactory:
        "0xc9c3bce11fa5012a9267ef573765a700c6be3e8e167b62be3e6f83f5b6c14f2f",
      timestampPolicy:
        "0x1e7146c888fec3f757e9ed5473b766cdb8a782e1e10c39f65cbc68f4ab83c4d2",
      rateLimitPolicy:
        "0xb4fffdb494637e8e5bfc15d6500202c252392b498e518668f896dc6da0221183",
      denySignaturePolicy:
        "0x59bd2a7bcf409ca2c375e064f2e25f994db074facfcab0349b697cb50653e9c8",
      p256Verifier:
        "0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc",
      soladyP256Verifier:
        "0x9933b3f70809361dcfebe1f731b129890454cc29af5b32840dcae92400a8826b",
      timelockPolicy:
        "0x843ff5601ac0706a72d38a7ed9a3606e2c2ec98cf266ed93be45ac43a4ced16c",
      slicerRegistryHook: null,
      weightedValidator:
        "0x9c488aa846da160242ccce3522de395d997124d067cf2c1315701ae4eec818c9",
      weightedSigner:
        "0x62d13da1012797aceafa8250352b0291dbe86976610876a5acfbe245a83b3634",
      domainSignaturePolicy:
        "0x60dc0c756698a440ae841dbfcf1ec34d8fb96816e4abda720e6597a98abc8d86",
      spendingLimitHook:
        "0x1bbbc350d8ba740b7f090e8481b967f8a22e55a42a231a8aec9edb18e51799e4",
      parentExecutor:
        "0xb5c3ff8e141f91b7005496b9e3822636bd6c70bc31aedc5fd5afd8c538ed7fab",
      scopedCallPolicy:
        "0x96e999ce34c9117c121d81f56f438ecd2c529027fdeebcc3d09c1abe7ddeba53",
      gasPolicy:
        "0x27dd6aa1330b294edf2f60708ce0cf5cf7bcdb9f88b20779f5dff5d55f5cbd68",
      cosignedCheckoutSigner: null,
      grantSignaturePolicy:
        "0x838fb2015ba09542f4e292824720b58c77a1b4114154533a60f85ce928cd455b",
      devicePolicy:
        "0x7f15603ea63f6ae358419d4804e788b17cfe1cfc0877bd3d8d1d40be475b1589"
    }
  }
] as const

const buildContracts = (
  runtimeCodeHashes: Readonly<
    Record<keyof typeof canonicalContracts, Hex | null>
  >,
  deploymentBlocks: Readonly<
    Record<
      | "timelockPolicy"
      | "weightedValidator"
      | "weightedSigner"
      | "devicePolicy"
      | "scopedCallPolicy"
      | "domainSignaturePolicy"
      | "grantSignaturePolicy"
      | "spendingLimitHook"
      | "parentExecutor"
      | "gasPolicy",
      number | null
    >
  >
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
    webAuthnSigner: {
      ...canonicalContracts.webAuthnSigner,
      runtimeCodeHash: runtimeCodeHashes.webAuthnSigner ?? null
    },
    erc6492BootstrapFactory: {
      ...canonicalContracts.erc6492BootstrapFactory,
      runtimeCodeHash: runtimeCodeHashes.erc6492BootstrapFactory ?? null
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
    p256Verifier: {
      ...canonicalContracts.p256Verifier,
      runtimeCodeHash: runtimeCodeHashes.p256Verifier ?? null
    },
    soladyP256Verifier: {
      ...canonicalContracts.soladyP256Verifier,
      runtimeCodeHash: runtimeCodeHashes.soladyP256Verifier ?? null
    },
    timelockPolicy: {
      ...canonicalContracts.timelockPolicy,
      runtimeCodeHash: runtimeCodeHashes.timelockPolicy ?? null,
      deploymentBlock: deploymentBlocks.timelockPolicy
    },
    slicerRegistryHook: {
      ...canonicalContracts.slicerRegistryHook,
      runtimeCodeHash: runtimeCodeHashes.slicerRegistryHook ?? null
    },
    weightedValidator: {
      ...canonicalContracts.weightedValidator,
      runtimeCodeHash: runtimeCodeHashes.weightedValidator ?? null,
      deploymentBlock: deploymentBlocks.weightedValidator
    },
    weightedSigner: {
      ...canonicalContracts.weightedSigner,
      runtimeCodeHash: runtimeCodeHashes.weightedSigner ?? null,
      deploymentBlock: deploymentBlocks.weightedSigner
    },
    domainSignaturePolicy: {
      ...canonicalContracts.domainSignaturePolicy,
      runtimeCodeHash: runtimeCodeHashes.domainSignaturePolicy ?? null,
      deploymentBlock: deploymentBlocks.domainSignaturePolicy
    },
    spendingLimitHook: {
      ...canonicalContracts.spendingLimitHook,
      runtimeCodeHash: runtimeCodeHashes.spendingLimitHook ?? null,
      deploymentBlock: deploymentBlocks.spendingLimitHook
    },
    parentExecutor: {
      ...canonicalContracts.parentExecutor,
      runtimeCodeHash: runtimeCodeHashes.parentExecutor ?? null,
      deploymentBlock: deploymentBlocks.parentExecutor
    },
    scopedCallPolicy: {
      ...canonicalContracts.scopedCallPolicy,
      runtimeCodeHash: runtimeCodeHashes.scopedCallPolicy ?? null,
      deploymentBlock: deploymentBlocks.scopedCallPolicy
    },
    gasPolicy: {
      ...canonicalContracts.gasPolicy,
      runtimeCodeHash: runtimeCodeHashes.gasPolicy ?? null,
      deploymentBlock: deploymentBlocks.gasPolicy
    },
    cosignedCheckoutSigner: {
      ...canonicalContracts.cosignedCheckoutSigner,
      runtimeCodeHash: runtimeCodeHashes.cosignedCheckoutSigner ?? null
    },
    grantSignaturePolicy: {
      ...canonicalContracts.grantSignaturePolicy,
      runtimeCodeHash: runtimeCodeHashes.grantSignaturePolicy ?? null,
      deploymentBlock: deploymentBlocks.grantSignaturePolicy
    },
    devicePolicy: {
      ...canonicalContracts.devicePolicy,
      runtimeCodeHash: runtimeCodeHashes.devicePolicy ?? null,
      deploymentBlock: deploymentBlocks.devicePolicy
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

// Their runtimes hold the chain each was created on, so Base's hashes don't
// describe a local chain's copies.
const chainBoundContractNames = new Set<string>([
  "entryPoint",
  "kernelImplementation",
  "kernelImmutableEcdsa",
  "weightedValidator",
  "weightedSigner",
  "cosignedCheckoutSigner"
])
// The indexer reads these from their deployment block.
const indexedContractNames = new Set<string>([
  "timelockPolicy",
  "weightedValidator",
  "weightedSigner",
  "devicePolicy",
  "scopedCallPolicy",
  "domainSignaturePolicy",
  "grantSignaturePolicy",
  "spendingLimitHook",
  "parentExecutor",
  "gasPolicy"
])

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
    blockTime: 1000,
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
export const sliceWalletAuthorizationContractAddresses = Object.freeze({
  authorizationRevocationRegistry: "0xB2A9330825D6AabBf7Cc7004Bc0916291C3322AD",
  delegationVerifier: "0x1414dC8A04a403aa24794e515d9b5F25ed83b44e"
} as const)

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
