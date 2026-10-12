import {
  type Address,
  type Hex,
  isAddressEqual,
  serializeErc6492Signature
} from "viem"
import { compressKernelErc6492BootstrapCalldata } from "../protocol/kernel/calldataCompression"

/**
 * Wraps a counterfactual account's signature in its ERC-6492 deployment: the
 * KernelFactory call, compressed through Slice's bootstrap factory where it is
 * deployed. Verifiers simulate it without any stake or approval.
 */
export const serializeKernelErc6492Signature = ({
  bootstrapFactory,
  factory,
  factoryData,
  kernelFactory,
  signature
}: {
  bootstrapFactory?: Address
  factory: Address
  factoryData: Hex
  kernelFactory: Address
  signature: Hex
}): Hex =>
  serializeErc6492Signature(
    bootstrapFactory !== undefined && isAddressEqual(factory, kernelFactory)
      ? {
          address: bootstrapFactory,
          data: compressKernelErc6492BootstrapCalldata(factoryData),
          signature
        }
      : { address: factory, data: factoryData, signature }
  )
