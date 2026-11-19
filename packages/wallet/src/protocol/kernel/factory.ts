import { stakerAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  concatHex,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  getContractAddress,
  type Hex,
  isAddressEqual,
  keccak256,
  pad,
  toHex
} from "viem"
import type { SliceKernelInstall } from "../types/kernel"
import { kernelFactoryAbi, kernelInstallAbiParameter } from "./abi"

const kernelErc1967ProxyPrefix = "0x603d3d8160223d3973" as const
/**
 * A deployed Kernel account's code: the ERC-1967 proxy the factory creates,
 * which delegates to the implementation its slot holds.
 */
export const kernelErc1967ProxyRuntimeCode =
  "0x363d3d373d3d363d7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc545af43d6000803e6038573d6000fd5b3d6000f3" as const
const kernelErc1967ProxySuffix = concatHex([
  "0x60095155f3",
  kernelErc1967ProxyRuntimeCode
])

export const encodeKernelInstall = (install: SliceKernelInstall) =>
  encodeAbiParameters(
    [{ ...kernelInstallAbiParameter, name: "install", type: "tuple" }],
    [install]
  )

export const decodeKernelInstall = (encoded: Hex): SliceKernelInstall => {
  const [install] = decodeAbiParameters(
    [{ ...kernelInstallAbiParameter, name: "install", type: "tuple" }],
    encoded
  )
  return {
    internalData: install.internalData,
    module: install.module,
    moduleData: install.moduleData,
    moduleType: install.moduleType
  }
}

export const getKernelProxyInitCode = (implementation: Address) =>
  concatHex([
    kernelErc1967ProxyPrefix,
    implementation,
    kernelErc1967ProxySuffix
  ])

export const getKernelProxyInitCodeHash = (implementation: Address) =>
  keccak256(getKernelProxyInitCode(implementation))

export const getKernelDeploymentSalt = (
  packages: readonly SliceKernelInstall[],
  nonce: bigint
) => {
  const packageHashes = packages.map((install) =>
    keccak256(
      concat([
        toHex(install.moduleType, { size: 32 }),
        pad(install.module, { size: 32 }),
        keccak256(install.moduleData),
        keccak256(install.internalData)
      ])
    )
  )
  return keccak256(concat([toHex(nonce, { size: 32 }), ...packageHashes]))
}

export const predictKernelAddress = ({
  factory,
  implementation,
  nonce,
  packages
}: {
  factory: Address
  implementation: Address
  nonce: bigint
  packages: readonly SliceKernelInstall[]
}) =>
  getContractAddress({
    bytecodeHash: getKernelProxyInitCodeHash(implementation),
    from: factory,
    opcode: "CREATE2",
    salt: getKernelDeploymentSalt(packages, nonce)
  })

/**
 * The KernelFactory call that creates the account. ERC-6492 signatures and
 * proofs of a counterfactual account carry it, and operations their signer
 * submits to EntryPoint itself deploy with it: it needs no stake or approval.
 */
export const getKernelFactoryArgs = ({
  factory,
  nonce,
  packages
}: {
  factory: Address
  nonce: bigint
  packages: readonly SliceKernelInstall[]
}) => ({
  factory,
  factoryData: encodeFunctionData({
    abi: kernelFactoryAbi,
    args: [packages, nonce],
    functionName: "deploy"
  })
})

/**
 * The deployment a UserOperation names: the KernelFactory call routed through
 * Slice's staked Staker, which bundlers require of a factory whose account
 * touches its validator's storage while being created (ERC-7562). KernelFactory
 * derives the same address either way.
 */
export const getKernelStakerFactoryArgs = ({
  factory,
  factoryData,
  staker
}: {
  factory: Address
  factoryData: Hex
  staker: Address
}) => ({
  factory: staker,
  factoryData: encodeFunctionData({
    abi: stakerAbi,
    args: [factory, factoryData],
    functionName: "deployWithFactory"
  })
})

/**
 * The KernelFactory call inside `staker`'s `deployWithFactory`, or null when
 * the data is anything else.
 */
export const decodeKernelStakerFactoryArgs = ({
  factory,
  factoryData,
  staker
}: {
  factory: Address
  factoryData: Hex
  staker: Address
}) => {
  if (!isAddressEqual(factory, staker)) return null
  try {
    const call = decodeFunctionData({ abi: stakerAbi, data: factoryData })
    if (call.functionName !== "deployWithFactory") return null
    const [kernelFactory, createData] = call.args
    return { factory: kernelFactory, factoryData: createData }
  } catch {
    return null
  }
}
