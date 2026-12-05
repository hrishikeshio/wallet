import type {
  Abi,
  Address,
  Chain,
  Client,
  Hex,
  JsonRpcAccount,
  LocalAccount,
  SignableMessage,
  Transport,
  TypedDataDefinition
} from "viem"
import type {
  SmartAccount,
  SmartAccountImplementation,
  UserOperation
} from "viem/account-abstraction"

export type SliceKernelClient = Client<
  Transport,
  Chain | undefined,
  JsonRpcAccount | LocalAccount | undefined
>

export type SliceKernelCall = { data?: Hex; to: Address; value?: bigint }

export type SliceKernelInstall = {
  internalData: Hex
  module: Address
  moduleData: Hex
  moduleType: bigint
}

export type SliceWalletKernelTypedDataValue =
  | bigint
  | boolean
  | null
  | number
  | string
  | readonly SliceWalletKernelTypedDataValue[]
  | { readonly [key: string]: SliceWalletKernelTypedDataValue }

export type SliceWalletKernelTypedData = {
  domain: {
    chainId?: number
    name?: string
    salt?: Hex
    verifyingContract?: Address
    version?: string
  }
  message: { readonly [key: string]: SliceWalletKernelTypedDataValue }
  primaryType: string
  types: Readonly<
    Record<string, readonly { readonly name: string; readonly type: string }[]>
  >
}

export type SliceKernelSignatureContext =
  | {
      message: SignableMessage
      purpose: "message"
      typedData: SliceWalletKernelTypedData
    }
  | {
      purpose: "typed_data"
      source: TypedDataDefinition
      typedData: SliceWalletKernelTypedData
    }
  | {
      purpose: "user_operation"
      userOperation: UserOperation<"0.9">
    }

export type SliceKernelValidator = {
  address: Address
  getEnableData: () => Promise<Hex>
  getStubSignature: () => Promise<Hex>
  /**
   * The verification gas its signature takes, where an estimate with the stub
   * one falls short: with the account's creation, or null once deployed.
   */
  getVerificationGas?: (
    creation: readonly { module: Address; moduleData: Hex }[] | null
  ) => bigint
  signHash: (hash: Hex, context: SliceKernelSignatureContext) => Promise<Hex>
}

export type SliceKernelModularSignerData = {
  address: Address
  data: Hex
}

export type SliceKernelModularSigner = SliceKernelModularSignerData & {
  account: LocalAccount
  stubSignature: Hex
}

export type SliceKernelPolicy = {
  address: Address
  data: Hex
  kind:
    | "call"
    | "deny-signature"
    | "gas"
    | "rate-limit"
    | "timelock"
    | "timestamp"
}

export type SliceKernelPermissionData = {
  id: Hex
  policies: readonly SliceKernelPolicy[]
  signer: SliceKernelModularSignerData
  /**
   * A hook Kernel runs around each of the permission's executions, and the
   * data it is installed with after its id. A permission with one executes
   * only through `executeUserOp`.
   */
  hook?: { address: Address; data: Hex }
}

export type SliceKernelPermission = Omit<
  SliceKernelPermissionData,
  "signer"
> & {
  signer: SliceKernelModularSigner
}

/** A factory call that creates an account; empty once it is deployed. */
export type SliceKernelFactoryArgs = {
  factory?: Address | undefined
  factoryData?: Hex | undefined
}

export type SliceKernelAccount = SmartAccount<
  SmartAccountImplementation<
    Abi,
    "0.9",
    {
      /**
       * The KernelFactory call that creates the account, which ERC-6492
       * signatures and counterfactual proofs carry. `getFactoryArgs` is the
       * UserOperation's deployment, through Slice's Staker.
       */
      getCounterfactualFactoryArgs: () => Promise<SliceKernelFactoryArgs>
      initialPackages: readonly SliceKernelInstall[]
      permission?: SliceKernelPermission
      rootValidator: SliceKernelValidator
    }
  >
>

export type SliceKernelInstallTypedData = {
  domain: {
    /** Absent from an approval every chain accepts. */
    chainId?: number
    name: "Kernel"
    verifyingContract: Address
    version: "0.4.0"
  }
  message: {
    nonce: bigint
    packages: readonly SliceKernelInstall[]
  }
  primaryType: "InstallPackages"
  types: {
    Install: readonly [
      { name: "moduleType"; type: "uint256" },
      { name: "module"; type: "address" },
      { name: "moduleData"; type: "bytes" },
      { name: "internalData"; type: "bytes" }
    ]
    InstallPackages: readonly [
      { name: "nonce"; type: "uint256" },
      { name: "packages"; type: "Install[]" }
    ]
  }
}

export type SliceKernelSignUserOperation = (
  userOperation: UserOperation<"0.9"> & { chainId?: number }
) => Promise<Hex>
