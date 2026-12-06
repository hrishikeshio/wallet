// Auto-generated from contracts deployment facts and wallet chain policy.
// Run: bun run generate:chains

import type { Hex } from "viem"
import type {
  SliceWalletChainManifest,
  SliceWalletContractDeployments
} from "./types/chains"

const parseBigIntFields = (
  manifest: Omit<
    SliceWalletChainManifest,
    "appPermissions" | "executionSafety"
  > & {
    appPermissions: { readonly defaultFeeLimitWei: string }
    executionSafety: {
      readonly [Key in keyof SliceWalletChainManifest["executionSafety"]]: string
    }
  }
): SliceWalletChainManifest => ({
  ...manifest,
  appPermissions: Object.freeze({
    defaultFeeLimitWei: BigInt(manifest.appPermissions.defaultFeeLimitWei)
  }),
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
    address: "0xC73f4209424B0c9D0b0BA9e6B8cd82c48818af07",
    initCodeHash:
      "0x34b29c267b63e68341f6e4522096da694cc999b751f9143c3f1d40662b3e0021",
    version: "0.4.0"
  },
  kernelImmutableEcdsa: {
    address: "0xb81bed869C07076b59528D40c08C804239955DD5",
    initCodeHash:
      "0xe226477008b2691fc1344bb134781be3efc7a9d445bf908803ef11b0c431d157"
  },
  kernelFactory: {
    address: "0x0b114d517D58D47085D74F78B7F47c862a06D53b",
    initCodeHash:
      "0x42a714d4c998ccc423ac73dc7b465857c60cb68e0bce21f4109259316296c559"
  },
  webAuthnSigner: {
    address: "0xfAaC6eB30Dc3f6A12AE24486F99EA4fEa82A886e"
  },
  erc6492BootstrapFactory: {
    address: "0x44c4910510C26E84670478d3538eCc1a810C3B7b"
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
    address: "0x83c81ad23A7dA2B73Cb81bd14A2D4CeEE3631866"
  },
  weightedSigner: {
    address: "0xD026c00C33c06a32b770d68e490cb295583e05Fb"
  },
  domainSignaturePolicy: {
    address: "0x015f01B7944C936Da3b5a6b34Cf33769C129652a"
  },
  spendingLimitHook: {
    address: "0xFdD9646783A7713EE672048D5132494Db276bc36"
  },
  parentExecutor: {
    address: "0x8EcdfA0A6381469372E7fCA40257fc337C4FfAD6"
  },
  scopedCallPolicy: {
    address: "0xddDcbF4e7F844a60fB29441d073dc7fD39DF8b58"
  },
  gasPolicy: {
    address: "0xD7D40810CD4AB04349eFC235b5513010EFF3F2d8"
  },
  cosignedSessionSigner: {
    address: "0xc1b090731D952F8a457A630d209011dF95496bA1"
  },
  grantSignaturePolicy: {
    address: "0xa2FF6eAeBC7d9A148041d28522868D3543e9e37B"
  },
  p256KeyVerifier: {
    address: "0x9081FB14d46a9502Dc06705524dA1881080eD6fb"
  },
  leanSphincsVerifier: {
    address: "0x911A26244ad217f5992b6540c8171560f86c878b"
  },
  compositeKeyVerifier: {
    address: "0xDFe90F3f030a9DD289DfdbE4a7431B7b56313E3E"
  }
} as const
const deployments = [
  {
    admitted: false,
    appPermissions: {
      defaultFeeLimitWei: "5000000000000000"
    },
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
      weightedValidator: 26567320,
      weightedSigner: 26567321,
      scopedCallPolicy: 26445932,
      domainSignaturePolicy: 26445927,
      grantSignaturePolicy: 26445936,
      spendingLimitHook: 26491738,
      parentExecutor: 26445930,
      gasPolicy: 26493775
    },
    executionSafety: {
      maxCallGasLimit: "3000000",
      maxFeePerGas: "100000000000",
      maxNativeCostWei: "50000000000000000",
      maxPaymasterPostOpGasLimit: "500000",
      maxPaymasterVerificationGasLimit: "1000000",
      maxPrefundWei: "100000000000000000",
      maxPreVerificationGas: "5000000",
      maxPriorityFeePerGas: "5000000000",
      maxVerificationGasLimit: "5000000"
    },
    funding: {
      defaultPath: "self-funded-or-request-paymaster",
      sliceSponsorshipForExternalOrigins: false,
      sponsoredSecurityOperations: [
        "passkey-add",
        "passkey-remove",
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
        "0xce3a4fa2f7ee8318be377f1d3b0c2315342e4d2c9dd2e77bf5038965a3eef9ba",
      kernelImmutableEcdsa:
        "0x98b43d6a9fc5d6fa1c4d3890e2042a80c1e9a5224f48f515e6c81322bae9af50",
      kernelFactory:
        "0xf697c838b76dd0bbcef3aedea443ca2a2e172dfb5f9d7cfbdffee8bec7c3d860",
      webAuthnSigner:
        "0x8193a72faf611507479c5d0c7cfd8d13ae4cc7c786b759f6c1bc46e31165fa50",
      erc6492BootstrapFactory:
        "0x4905c7e564164e541c88e8ffc20ba46052f4eb9e594d73eda2e254c7be4ace00",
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
        "0xa7e669299271abba6015e662ddbb280d7d28fea577d63f62ae63c4aff4eaa339",
      weightedSigner:
        "0x2609682ac9a1b04883f820b60a5442d64ee58f0421ccc980fbc1f01e056896ff",
      domainSignaturePolicy:
        "0x60dc0c756698a440ae841dbfcf1ec34d8fb96816e4abda720e6597a98abc8d86",
      spendingLimitHook:
        "0x543fd73a23c9ee51e303d0f740b8d985e363bea43c07a2c0bb06327658f83e5e",
      parentExecutor:
        "0xb5c3ff8e141f91b7005496b9e3822636bd6c70bc31aedc5fd5afd8c538ed7fab",
      scopedCallPolicy:
        "0x96e999ce34c9117c121d81f56f438ecd2c529027fdeebcc3d09c1abe7ddeba53",
      gasPolicy:
        "0xcb70e32892c227a4f48e9056ffa1433f8197e1b55f80f0a6a664c9ff6c67ab93",
      cosignedSessionSigner: null,
      grantSignaturePolicy:
        "0x838fb2015ba09542f4e292824720b58c77a1b4114154533a60f85ce928cd455b",
      p256KeyVerifier:
        "0x8fbf2a15f491b36270cd29510f1cefb0af87452b08b17c42f71b19f9be4e5518",
      leanSphincsVerifier: null,
      compositeKeyVerifier:
        "0x1193ae65577d74b8a3ed51b451e89fa2b524027440630d483b79ea142cac7985"
    }
  },
  {
    admitted: false,
    appPermissions: {
      defaultFeeLimitWei: "1000000000000000"
    },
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
      weightedValidator: 160457626,
      weightedSigner: 160457627,
      scopedCallPolicy: 159727200,
      domainSignaturePolicy: 159727197,
      grantSignaturePolicy: 159727202,
      spendingLimitHook: 160002712,
      parentExecutor: 159727199,
      gasPolicy: 160014982
    },
    executionSafety: {
      maxCallGasLimit: "3000000",
      maxFeePerGas: "20000000000",
      maxNativeCostWei: "10000000000000000",
      maxPaymasterPostOpGasLimit: "500000",
      maxPaymasterVerificationGasLimit: "1000000",
      maxPrefundWei: "20000000000000000",
      maxPreVerificationGas: "5000000",
      maxPriorityFeePerGas: "2000000000",
      maxVerificationGasLimit: "5000000"
    },
    funding: {
      defaultPath: "self-funded-or-request-paymaster",
      sliceSponsorshipForExternalOrigins: false,
      sponsoredSecurityOperations: [
        "passkey-add",
        "passkey-remove",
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
        "0xe7786ab2aace7a4f36e2ddbeabafdd4ac97620d87ccf1b0ff93c91834cd89805",
      kernelImmutableEcdsa:
        "0x3e4ba9f4cf585a443bfbbac8b25a9d028626fe36b626aeb504b6aa494d3f6c38",
      kernelFactory:
        "0xf697c838b76dd0bbcef3aedea443ca2a2e172dfb5f9d7cfbdffee8bec7c3d860",
      webAuthnSigner:
        "0x8193a72faf611507479c5d0c7cfd8d13ae4cc7c786b759f6c1bc46e31165fa50",
      erc6492BootstrapFactory:
        "0x4905c7e564164e541c88e8ffc20ba46052f4eb9e594d73eda2e254c7be4ace00",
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
        "0xdfb1331222b3148552a81d8de9bf16f107654d0f56eb1add529d39d2af5ea584",
      weightedSigner:
        "0xf68e1c879d92cf8c973a1be6b3dfa5c468ab45aa29dab064c5e7d17184504c46",
      domainSignaturePolicy:
        "0x60dc0c756698a440ae841dbfcf1ec34d8fb96816e4abda720e6597a98abc8d86",
      spendingLimitHook:
        "0x543fd73a23c9ee51e303d0f740b8d985e363bea43c07a2c0bb06327658f83e5e",
      parentExecutor:
        "0xb5c3ff8e141f91b7005496b9e3822636bd6c70bc31aedc5fd5afd8c538ed7fab",
      scopedCallPolicy:
        "0x96e999ce34c9117c121d81f56f438ecd2c529027fdeebcc3d09c1abe7ddeba53",
      gasPolicy:
        "0xcb70e32892c227a4f48e9056ffa1433f8197e1b55f80f0a6a664c9ff6c67ab93",
      cosignedSessionSigner: null,
      grantSignaturePolicy:
        "0x838fb2015ba09542f4e292824720b58c77a1b4114154533a60f85ce928cd455b",
      p256KeyVerifier:
        "0x8fbf2a15f491b36270cd29510f1cefb0af87452b08b17c42f71b19f9be4e5518",
      leanSphincsVerifier: null,
      compositeKeyVerifier:
        "0x1193ae65577d74b8a3ed51b451e89fa2b524027440630d483b79ea142cac7985"
    }
  },
  {
    admitted: false,
    appPermissions: {
      defaultFeeLimitWei: "1000000000000000"
    },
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
      weightedValidator: 66618499,
      weightedSigner: 66618510,
      scopedCallPolicy: 59314228,
      domainSignaturePolicy: 59314201,
      grantSignaturePolicy: 59314256,
      spendingLimitHook: 62069241,
      parentExecutor: 59314221,
      gasPolicy: 62191954
    },
    executionSafety: {
      maxCallGasLimit: "3000000",
      maxFeePerGas: "20000000000",
      maxNativeCostWei: "10000000000000000",
      maxPaymasterPostOpGasLimit: "500000",
      maxPaymasterVerificationGasLimit: "1000000",
      maxPrefundWei: "20000000000000000",
      maxPreVerificationGas: "5000000",
      maxPriorityFeePerGas: "2000000000",
      maxVerificationGasLimit: "5000000"
    },
    funding: {
      defaultPath: "self-funded-or-request-paymaster",
      sliceSponsorshipForExternalOrigins: false,
      sponsoredSecurityOperations: [
        "passkey-add",
        "passkey-remove",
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
        "0x075a2402dbc18c449622bcf8263c16dda3db8677ed388ded909a8ebe7288ec99",
      kernelImmutableEcdsa:
        "0x252617828fe0473d2e5bf9ad2bf6f90c08637488371002cc3352a3eb296eb470",
      kernelFactory:
        "0xf697c838b76dd0bbcef3aedea443ca2a2e172dfb5f9d7cfbdffee8bec7c3d860",
      webAuthnSigner:
        "0x8193a72faf611507479c5d0c7cfd8d13ae4cc7c786b759f6c1bc46e31165fa50",
      erc6492BootstrapFactory:
        "0x4905c7e564164e541c88e8ffc20ba46052f4eb9e594d73eda2e254c7be4ace00",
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
        "0xc5fbf919338990d58d9508c9ddbd281374abaaa5560361a3ebd1c94f8e8fdb78",
      weightedSigner:
        "0x85a6436000db10515e28b5dbe48fbe19c00f053f593342e8002dd6d0e3cba3d7",
      domainSignaturePolicy:
        "0x60dc0c756698a440ae841dbfcf1ec34d8fb96816e4abda720e6597a98abc8d86",
      spendingLimitHook:
        "0x543fd73a23c9ee51e303d0f740b8d985e363bea43c07a2c0bb06327658f83e5e",
      parentExecutor:
        "0xb5c3ff8e141f91b7005496b9e3822636bd6c70bc31aedc5fd5afd8c538ed7fab",
      scopedCallPolicy:
        "0x96e999ce34c9117c121d81f56f438ecd2c529027fdeebcc3d09c1abe7ddeba53",
      gasPolicy:
        "0xcb70e32892c227a4f48e9056ffa1433f8197e1b55f80f0a6a664c9ff6c67ab93",
      cosignedSessionSigner:
        "0xfd28a34ee0fcc1913c66ba27b4bbaf0fa9e1c825c2312f4037b516b32f62e7ed",
      grantSignaturePolicy:
        "0x838fb2015ba09542f4e292824720b58c77a1b4114154533a60f85ce928cd455b",
      p256KeyVerifier:
        "0x8fbf2a15f491b36270cd29510f1cefb0af87452b08b17c42f71b19f9be4e5518",
      leanSphincsVerifier: null,
      compositeKeyVerifier:
        "0x1193ae65577d74b8a3ed51b451e89fa2b524027440630d483b79ea142cac7985"
    }
  },
  {
    admitted: false,
    appPermissions: {
      defaultFeeLimitWei: "1000000000000000"
    },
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
      weightedValidator: 530601922,
      weightedSigner: 530601925,
      scopedCallPolicy: 525487151,
      domainSignaturePolicy: 525487146,
      grantSignaturePolicy: 525487156,
      spendingLimitHook: 527401081,
      parentExecutor: 525487149,
      gasPolicy: 527494509
    },
    executionSafety: {
      maxCallGasLimit: "3000000",
      maxFeePerGas: "20000000000",
      maxNativeCostWei: "10000000000000000",
      maxPaymasterPostOpGasLimit: "500000",
      maxPaymasterVerificationGasLimit: "1000000",
      maxPrefundWei: "20000000000000000",
      maxPreVerificationGas: "5000000",
      maxPriorityFeePerGas: "2000000000",
      maxVerificationGasLimit: "5000000"
    },
    funding: {
      defaultPath: "self-funded-or-request-paymaster",
      sliceSponsorshipForExternalOrigins: false,
      sponsoredSecurityOperations: [
        "passkey-add",
        "passkey-remove",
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
        "0xd4e993d595eaee0c7c107b08d2086b1c5b6222a99763f6fc14f4c197288deebf",
      kernelImmutableEcdsa:
        "0x1fd14edaf85cabf14d2797479c0f4d0381803e835452008718f9d623dbca93e9",
      kernelFactory:
        "0xf697c838b76dd0bbcef3aedea443ca2a2e172dfb5f9d7cfbdffee8bec7c3d860",
      webAuthnSigner:
        "0x8193a72faf611507479c5d0c7cfd8d13ae4cc7c786b759f6c1bc46e31165fa50",
      erc6492BootstrapFactory:
        "0x4905c7e564164e541c88e8ffc20ba46052f4eb9e594d73eda2e254c7be4ace00",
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
        "0x3b3375c2271015dcff59bec86b7883850c3b0103097e7cdb0f12288449427ab2",
      weightedSigner:
        "0x90982d765e58038df3c74a75a6eeee43c311d038b93ca793c1420c4bd95e14f7",
      domainSignaturePolicy:
        "0x60dc0c756698a440ae841dbfcf1ec34d8fb96816e4abda720e6597a98abc8d86",
      spendingLimitHook:
        "0x543fd73a23c9ee51e303d0f740b8d985e363bea43c07a2c0bb06327658f83e5e",
      parentExecutor:
        "0xb5c3ff8e141f91b7005496b9e3822636bd6c70bc31aedc5fd5afd8c538ed7fab",
      scopedCallPolicy:
        "0x96e999ce34c9117c121d81f56f438ecd2c529027fdeebcc3d09c1abe7ddeba53",
      gasPolicy:
        "0xcb70e32892c227a4f48e9056ffa1433f8197e1b55f80f0a6a664c9ff6c67ab93",
      cosignedSessionSigner: null,
      grantSignaturePolicy:
        "0x838fb2015ba09542f4e292824720b58c77a1b4114154533a60f85ce928cd455b",
      p256KeyVerifier:
        "0x8fbf2a15f491b36270cd29510f1cefb0af87452b08b17c42f71b19f9be4e5518",
      leanSphincsVerifier: null,
      compositeKeyVerifier:
        "0x1193ae65577d74b8a3ed51b451e89fa2b524027440630d483b79ea142cac7985"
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
    cosignedSessionSigner: {
      ...canonicalContracts.cosignedSessionSigner,
      runtimeCodeHash: runtimeCodeHashes.cosignedSessionSigner ?? null
    },
    grantSignaturePolicy: {
      ...canonicalContracts.grantSignaturePolicy,
      runtimeCodeHash: runtimeCodeHashes.grantSignaturePolicy ?? null,
      deploymentBlock: deploymentBlocks.grantSignaturePolicy
    },
    p256KeyVerifier: {
      ...canonicalContracts.p256KeyVerifier,
      runtimeCodeHash: runtimeCodeHashes.p256KeyVerifier ?? null
    },
    leanSphincsVerifier: {
      ...canonicalContracts.leanSphincsVerifier,
      runtimeCodeHash: runtimeCodeHashes.leanSphincsVerifier ?? null
    },
    compositeKeyVerifier: {
      ...canonicalContracts.compositeKeyVerifier,
      runtimeCodeHash: runtimeCodeHashes.compositeKeyVerifier ?? null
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
  "cosignedSessionSigner"
])
// The indexer reads these from their deployment block.
const indexedContractNames = new Set<string>([
  "timelockPolicy",
  "weightedValidator",
  "weightedSigner",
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
