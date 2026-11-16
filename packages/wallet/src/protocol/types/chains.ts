import type { Address, Chain, Hex } from "viem"

export type SliceWalletContractDeployment = {
  readonly address: Address
  readonly initCodeHash?: Hex
  readonly runtimeCodeHash: Hex | null
  readonly version?: string
}

/**
 * Slice's Kernel Staker: upstream's Staker constructed with Slice's owner, so
 * its address depends on the owner. Null until the owner exists; local Anvil
 * uses Anvil's first account.
 */
export type SliceWalletStakerDeployment = {
  readonly address: Address | null
  readonly initCodeHash: Hex | null
  readonly owner: Address | null
  readonly runtimeCodeHash: Hex | null
}

export type SliceWalletContractDeployments = {
  readonly callPolicy: SliceWalletContractDeployment
  readonly cosignedCheckoutSigner: SliceWalletContractDeployment
  readonly domainSignaturePolicy: SliceWalletContractDeployment
  readonly erc6492BootstrapFactory: SliceWalletContractDeployment
  readonly entryPoint: SliceWalletContractDeployment & {
    readonly version: "0.9"
  }
  readonly kernelFactory: SliceWalletContractDeployment
  readonly kernelImmutableEcdsa: SliceWalletContractDeployment
  readonly kernelImplementation: SliceWalletContractDeployment & {
    readonly version: "0.4.0"
  }
  readonly gasPolicy: SliceWalletContractDeployment
  readonly grantSignaturePolicy: SliceWalletContractDeployment
  readonly p256Verifier: SliceWalletContractDeployment
  readonly parentExecutor: SliceWalletContractDeployment
  readonly rateLimitPolicy: SliceWalletContractDeployment
  readonly scopedCallPolicy: SliceWalletContractDeployment
  readonly denySignaturePolicy: SliceWalletContractDeployment
  readonly slicerRegistryPolicy: SliceWalletContractDeployment
  readonly sliceStaker: SliceWalletStakerDeployment
  readonly soladyP256Verifier: SliceWalletContractDeployment
  readonly spendingLimitHook: SliceWalletContractDeployment
  readonly sudoPolicy: SliceWalletContractDeployment
  readonly timelockPolicy: SliceWalletContractDeployment & {
    /**
     * The block it was deployed at, where wallet recovery is indexed from;
     * null on a chain where it isn't deployed.
     */
    readonly deploymentBlock: number | null
  }
  readonly timestampPolicy: SliceWalletContractDeployment
  readonly webAuthnRootValidator: SliceWalletContractDeployment
  readonly webAuthnSigner: SliceWalletContractDeployment
  readonly weightedEcdsaSigner: SliceWalletContractDeployment
  readonly weightedP256Signer: SliceWalletContractDeployment & {
    readonly version: "1"
  }
  readonly weightedSigner: SliceWalletContractDeployment
  readonly weightedValidator: SliceWalletContractDeployment
}

export type SliceWalletExecutionSafetyEnvelope = {
  readonly maxCallGasLimit: bigint
  readonly maxFeePerGas: bigint
  readonly maxNativeCostWei: bigint
  readonly maxPaymasterPostOpGasLimit: bigint
  readonly maxPaymasterVerificationGasLimit: bigint
  readonly maxPrefundWei: bigint
  readonly maxPreVerificationGas: bigint
  readonly maxPriorityFeePerGas: bigint
  readonly maxVerificationGasLimit: bigint
}

export type SliceWalletFundingPolicy = {
  readonly defaultPath: "self-funded-or-request-paymaster"
  readonly sliceSponsorshipForExternalOrigins: false
  readonly sponsoredSecurityOperations: readonly (
    | "device-add"
    | "device-remove"
    | "recovery-cancel"
    | "session-install"
  )[]
}

export type SliceWalletChainManifest = {
  readonly admitted: boolean
  readonly authorityAdmission: {
    readonly checkout: boolean
    readonly generic: boolean
    readonly management: boolean
  }
  readonly chain: Chain
  readonly contracts: SliceWalletContractDeployments
  readonly defaultTransports: {
    readonly bundlerUrl: string
    readonly paymasterUrl: string
    readonly rpcUrl: string
  }
  readonly executionSafety: SliceWalletExecutionSafetyEnvelope
  readonly funding: SliceWalletFundingPolicy
  readonly rip7212Available: boolean
}
