import type { Address } from "viem"
import type {
  SliceKernelInstall,
  SliceKernelInstallTypedData
} from "../types/kernel"
import { kernelVersion } from "./constants"

const kernelInstallTypes = {
  Install: [
    { name: "moduleType", type: "uint256" },
    { name: "module", type: "address" },
    { name: "moduleData", type: "bytes" },
    { name: "internalData", type: "bytes" }
  ],
  InstallPackages: [
    { name: "nonce", type: "uint256" },
    { name: "packages", type: "Install[]" }
  ]
} as const

/**
 * The account's EIP-712 domain. Without `chainId` it is the domain Kernel
 * hashes for a signature every chain accepts
 * (`EIP712Domain(string name,string version,address verifyingContract)`,
 * Solady's `_hashTypedDataSansChainId`).
 */
export const getKernelDomain = ({
  account,
  chainId
}: {
  account: Address
  chainId?: number
}) => ({
  ...(chainId === undefined ? {} : { chainId }),
  name: "Kernel" as const,
  verifyingContract: account,
  version: kernelVersion
})

/**
 * What the root signs to approve `packages` at one of the account's install
 * nonces (Kernel's `InstallPackages`). With `chainId` the approval is that
 * chain's, checked in enable mode 0x08; without it, every chain's, checked in
 * mode 0x0c (`enableReplayable`). Neither passes for the other.
 */
export const buildKernelInstallTypedData = ({
  account,
  chainId,
  nonce,
  packages
}: {
  account: Address
  chainId?: number
  nonce: bigint
  packages: readonly SliceKernelInstall[]
}): SliceKernelInstallTypedData => ({
  domain: getKernelDomain({
    account,
    ...(chainId === undefined ? {} : { chainId })
  }),
  message: { nonce, packages },
  primaryType: "InstallPackages",
  types: kernelInstallTypes
})

export const kernelInstallTypedDataTypes = kernelInstallTypes
