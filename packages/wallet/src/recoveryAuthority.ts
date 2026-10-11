import {
  type Address,
  type ContractFunctionReturnType,
  isAddressEqual
} from "viem"
import {
  type kernelValidationInfoAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"

/** Module storage can survive removal; Kernel must still admit this signer. */
export const isSliceWalletRecoveryAuthorityActive = ({
  chainId,
  factoryVersion,
  signerModule,
  validation
}: {
  chainId: number
  factoryVersion?: string
  signerModule: Address
  validation: ContractFunctionReturnType<
    typeof kernelValidationInfoAbi,
    "view",
    "validationInfo"
  >
}) => {
  const { contracts } = resolveSliceWalletDeployment({
    chainId,
    factoryVersion
  }).manifest
  const policies = [
    contracts.callPolicy.address,
    contracts.timelockPolicy.address
  ]
  return (
    validation.installed &&
    isAddressEqual(validation.signer, signerModule) &&
    validation.policies.length === policies.length &&
    policies.every((address, index) => {
      const actual = validation.policies[index]
      return actual !== undefined && isAddressEqual(actual, address)
    })
  )
}
