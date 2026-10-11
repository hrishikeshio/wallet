export const sliceWalletTimelockPolicyAbi = [
  {
    inputs: [
      { name: "id", type: "bytes32" },
      { name: "proposalCallData", type: "bytes" },
      { name: "proposalNonce", type: "uint256" }
    ],
    name: "createProposal",
    outputs: [],
    stateMutability: "nonpayable",
    type: "function"
  },
  {
    inputs: [
      { name: "id", type: "bytes32" },
      { name: "account", type: "address" },
      { name: "callData", type: "bytes" },
      { name: "nonce", type: "uint256" }
    ],
    name: "cancelProposal",
    outputs: [],
    stateMutability: "nonpayable",
    type: "function"
  },
  {
    inputs: [
      { name: "account", type: "address" },
      { name: "callData", type: "bytes" },
      { name: "nonce", type: "uint256" },
      { name: "id", type: "bytes32" },
      { name: "wallet", type: "address" }
    ],
    name: "getProposal",
    outputs: [
      { name: "status", type: "uint8" },
      { name: "validAfter", type: "uint256" },
      { name: "validUntil", type: "uint256" }
    ],
    stateMutability: "view",
    type: "function"
  }
] as const

export const sliceWalletTimelockPolicyConfigAbi = [
  {
    inputs: [
      { name: "", type: "bytes32" },
      { name: "", type: "address" }
    ],
    name: "timelockConfig",
    outputs: [
      { name: "delay", type: "uint48" },
      { name: "expirationPeriod", type: "uint48" },
      { name: "guardian", type: "address" },
      { name: "initialized", type: "bool" }
    ],
    stateMutability: "view",
    type: "function"
  }
] as const

/** ZeroDev's CallPolicy: whether it ever installed a permission id. */
export const sliceWalletCallPolicyStatusAbi = [
  {
    inputs: [
      { name: "id", type: "bytes32" },
      { name: "wallet", type: "address" }
    ],
    name: "status",
    outputs: [{ name: "", type: "uint8" }],
    stateMutability: "view",
    type: "function"
  }
] as const

export const sliceWalletRecoveryProposalStatuses = [
  "none",
  "pending",
  "executed",
  "cancelled"
] as const
