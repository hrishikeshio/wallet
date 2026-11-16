export const kernelInstallAbiParameter = {
  components: [
    { name: "moduleType", type: "uint256" },
    { name: "module", type: "address" },
    { name: "moduleData", type: "bytes" },
    { name: "internalData", type: "bytes" }
  ],
  name: "packages",
  type: "tuple[]"
} as const

/** The permissions a ScopedCallPolicy install configures, after the permission id. */
export const kernelCallPolicyPermissionsAbiParameter = {
  components: [
    { name: "callType", type: "bytes1" },
    { name: "target", type: "address" },
    { name: "selector", type: "bytes4" },
    { name: "valueLimit", type: "uint256" },
    {
      components: [
        { name: "condition", type: "uint8" },
        { name: "offset", type: "uint64" },
        { name: "params", type: "bytes32[]" }
      ],
      name: "rules",
      type: "tuple[]"
    }
  ],
  name: "permissions",
  type: "tuple[]"
} as const

export const kernelFactoryAbi = [
  {
    inputs: [kernelInstallAbiParameter, { name: "nonce", type: "uint256" }],
    name: "deploy",
    outputs: [{ name: "account", type: "address" }],
    stateMutability: "payable",
    type: "function"
  },
  {
    inputs: [kernelInstallAbiParameter, { name: "nonce", type: "uint256" }],
    name: "getAddress",
    outputs: [{ name: "account", type: "address" }],
    stateMutability: "view",
    type: "function"
  }
] as const

/**
 * Slice's Erc6492BootstrapFactory: an account's creation through
 * KernelFactory, then one call to the account. It is called with its
 * calldata compressed, in an ERC-6492 signature's preparation.
 */
export const kernelErc6492BootstrapFactoryAbi = [
  {
    inputs: [
      kernelInstallAbiParameter,
      { name: "nonce", type: "uint256" },
      { name: "data", type: "bytes" }
    ],
    name: "deployAndCall",
    outputs: [{ name: "account", type: "address" }],
    stateMutability: "nonpayable",
    type: "function"
  }
] as const

/**
 * Kernel v4's install by the root's approval (c960b42): `signature` is the
 * root's over `InstallPackages(nonce, packages)`, under a domain without the
 * chain id when `replayable`. It checks no caller.
 */
export const kernelInstallByApprovalAbi = [
  {
    inputs: [
      { name: "replayable", type: "bool" },
      { name: "nonce", type: "uint256" },
      kernelInstallAbiParameter,
      { name: "signature", type: "bytes" }
    ],
    name: "installModule",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  }
] as const

/** Upstream Kernel's Staker (c960b42), which Slice deploys with its own owner. */
export const kernelStakerAbi = [
  {
    inputs: [
      { name: "factory", type: "address" },
      { name: "createData", type: "bytes" }
    ],
    name: "deployWithFactory",
    outputs: [{ name: "", type: "address" }],
    stateMutability: "payable",
    type: "function"
  },
  {
    inputs: [{ name: "factory", type: "address" }],
    name: "approved",
    outputs: [{ name: "", type: "bool" }],
    stateMutability: "view",
    type: "function"
  },
  {
    inputs: [],
    name: "owner",
    outputs: [{ name: "result", type: "address" }],
    stateMutability: "view",
    type: "function"
  }
] as const

export const kernelValidationManagementAbi = [
  {
    inputs: [kernelInstallAbiParameter],
    name: "installModule",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  },
  {
    inputs: [
      { name: "moduleType", type: "uint256" },
      { name: "module", type: "address" },
      { name: "deInitData", type: "bytes" }
    ],
    name: "uninstallModule",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  },
  {
    inputs: [
      { name: "nonceKey", type: "uint192" },
      { name: "seq", type: "uint64" }
    ],
    name: "setNonce",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  }
] as const

export const kernelAccountAbi = [
  {
    inputs: [
      { name: "mode", type: "bytes32" },
      { name: "executionData", type: "bytes" }
    ],
    name: "execute",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  },
  kernelValidationManagementAbi[0],
  {
    inputs: [
      { name: "moduleType", type: "uint256" },
      { name: "module", type: "address" },
      { name: "initData", type: "bytes" }
    ],
    name: "installModule",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  },
  kernelValidationManagementAbi[1],
  {
    inputs: [
      { name: "moduleType", type: "uint256" },
      { name: "module", type: "address" },
      { name: "additionalContext", type: "bytes" }
    ],
    name: "isModuleInstalled",
    outputs: [{ name: "installed", type: "bool" }],
    stateMutability: "view",
    type: "function"
  },
  {
    inputs: [{ name: "key", type: "uint192" }],
    name: "nonce",
    outputs: [{ name: "value", type: "uint256" }],
    stateMutability: "view",
    type: "function"
  },
  kernelValidationManagementAbi[2]
] as const

/** Kernel v4's root validation (c960b42 `ValidationManager.root()`). */
export const kernelRootAbi = [
  {
    inputs: [],
    name: "root",
    outputs: [{ name: "", type: "bytes21" }],
    stateMutability: "view",
    type: "function"
  }
] as const

export const kernelValidationInfoAbi = [
  {
    inputs: [{ name: "vId", type: "bytes21" }],
    name: "validationInfo",
    outputs: [
      {
        components: [
          { name: "nonce", type: "uint32" },
          { name: "installed", type: "bool" },
          { name: "scopedExecutionHook", type: "address" },
          { name: "signer", type: "address" },
          { name: "policies", type: "address[]" }
        ],
        name: "info",
        type: "tuple"
      }
    ],
    stateMutability: "view",
    type: "function"
  }
] as const

export const kernelWebAuthnValidatorLifecycleAbi = [
  {
    inputs: [{ name: "data", type: "bytes" }],
    name: "onInstall",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  },
  {
    inputs: [{ name: "data", type: "bytes" }],
    name: "onUninstall",
    outputs: [],
    stateMutability: "payable",
    type: "function"
  }
] as const

export const kernelEntryPointNonceAbi = [
  {
    inputs: [
      { name: "sender", type: "address" },
      { name: "key", type: "uint192" }
    ],
    name: "getNonce",
    outputs: [{ name: "nonce", type: "uint256" }],
    stateMutability: "view",
    type: "function"
  }
] as const
