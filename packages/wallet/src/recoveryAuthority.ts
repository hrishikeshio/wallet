import {
  type Address,
  type ContractFunctionReturnType,
  isAddressEqual
} from "viem"
import {
  type kernelValidationInfoAbi,
  resolveSliceWalletDeployment
} from "./protocol/kernel"

/**
 * What a recovery permission is, for everything that reads one: Kernel
 * holds it with the guardians' signer and exactly ScopedCallPolicy then
 * TimelockPolicy as its policies. Module storage can survive removal, so
 * only Kernel's own record says the permission is live.
 */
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
    contracts.scopedCallPolicy.address,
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
