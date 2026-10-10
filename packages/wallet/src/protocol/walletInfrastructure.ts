import {
  type Address,
  type Hex,
  isAddressEqual,
  toFunctionSelector
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { sliceWalletChainManifests } from "./chains"
import { sliceWalletKernelAddresses } from "./constants"

/**
 * Every function of the wallet's own contracts, as `forge inspect
 * <contract> methodIdentifiers` lists them: Kernel's account, factory,
 * immutable ECDSA account and Staker (zerodevapp/kernel c960b42), and every
 * module and the account change log in packages/contracts/wallet. EntryPoint
 * v0.9's come from viem's ABI.
 */
const walletContractFunctionSignatures = [
  "DEFAULT_ENTRYPOINT_V09()",
  "IMMUTABLE_ECDSA()",
  "KERNEL_FACTORY()",
  "UUPS()",
  "accountId()",
  "allowedCaller(bytes32,address,address)",
  "approveFactory(address,bool)",
  "approveFactoryWithSignature(address,bool,bytes)",
  "approved(address)",
  "cancelOwnershipHandover()",
  "cancelProposal(bytes32,address,bytes,uint256)",
  "checkSignature(bytes32,address,bytes32,bytes)",
  "checkSignaturePolicy(bytes32,address,bytes32,bytes)",
  "checkUserOpPolicy(bytes32,(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))",
  "checkUserOpSignature(bytes32,(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)",
  "completeOwnershipHandover(address)",
  "computeUserOpKey(address,bytes,uint256)",
  "configurationEpoch(bytes32,address)",
  "configuredEntryPoint(bytes32,address)",
  "createProposal(bytes32,bytes,uint256)",
  "currentEpoch(bytes32,address)",
  "deploy((uint256,address,bytes,bytes)[],uint256)",
  "deployECDSA(address,(uint256,address,bytes,bytes)[],uint256)",
  "deployWithFactory(address,bytes)",
  "eip712Domain()",
  "encodedPermissions(bytes32,bytes32,address)",
  "execute(bytes32,bytes)",
  "executeFromExecutor(bytes32,bytes)",
  "executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)",
  "executorConfig(address)",
  "getAddress((uint256,address,bytes,bytes)[],uint256)",
  "getECDSAAddress(address,(uint256,address,bytes,bytes)[],uint256)",
  "getEntryPointUserOpHash(bytes32,address,(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))",
  "getProposal(address,bytes,uint256,bytes32,address)",
  "getProposalCreationCallData(bytes32,bytes,uint256)",
  "grantAccess(bytes21,bytes)",
  "guardian(address,bytes32,address)",
  "initialize((uint256,address,bytes,bytes)[])",
  "initialized(bytes32,address)",
  "installModule((uint256,address,bytes,bytes)[])",
  "installModule(bool,uint256,(uint256,address,bytes,bytes)[],bytes)",
  "installModule(uint256,address,bytes)",
  "isInitialized(address)",
  "isModuleInstalled(uint256,address,bytes)",
  "isModuleType(uint256)",
  "isProposalCreationAuthorized(address,bytes)",
  "isValidSignature(bytes32,bytes)",
  "isValidSignatureWithSender(address,bytes32,bytes)",
  "nonce(uint192)",
  "nonces(address)",
  "onInstall(bytes)",
  "onUninstall(bytes)",
  "owner()",
  "ownershipHandoverExpiresAt(address)",
  "proposalCommitments(bytes32,bytes32,bytes32,address)",
  "proposals(bytes32,bytes32,address)",
  "proxiableUUID()",
  "rateLimitConfigs(bytes32,address)",
  "record(uint256)",
  "registry()",
  "renounceOwnership()",
  "requestOwnershipHandover()",
  "root()",
  "selectorConfig(bytes4)",
  "setNonce(uint192,uint64)",
  "setRoot((uint256,address,bytes,bytes)[],bool,bytes)",
  "setRoot(bytes21)",
  "setValidNonceFrom(uint64)",
  "stake(address,uint32)",
  "status(bytes32,address)",
  "supportsExecutionMode(bytes32)",
  "supportsModule(uint256)",
  "timelockConfig(bytes32,address)",
  "timestampPolicyConfig(bytes32,address)",
  "transferOwnership(address)",
  "uninstallModule(uint256,address,bytes)",
  "unlockStake(address)",
  "upgradeToAndCall(address,bytes)",
  "usedIds(address)",
  "validNonceFrom()",
  "validateSignatureWithData(bytes32,bytes,bytes)",
  "validateSignatureWithDataWithSender(address,bytes32,bytes,bytes)",
  "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)",
  "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)",
  "validationInfo(bytes21)",
  "webAuthnSignerStorage(bytes32,address)",
  "webAuthnValidatorStorage(address)",
  "weightedP256Storage(bytes32,address)",
  "weightedStorage(bytes32,address)",
  "withdrawStake(address,address)"
] as const

/**
 * The wallet's own contracts: every contract in every chain manifest (the
 * local one included), so Kernel, EntryPoint, the Staker, every module and
 * the account change log.
 */
export const sliceWalletInfrastructureAddresses: readonly Address[] = [
  ...new Map(
    [
      ...Object.values(sliceWalletChainManifests).flatMap((manifest) =>
        Object.values(manifest.contracts).flatMap(({ address }) =>
          address === null ? [] : [address]
        )
      ),
      ...Object.values(sliceWalletKernelAddresses)
    ].map((address) => [address.toLowerCase(), address])
  ).values()
]

/** The selectors those contracts answer to. */
export const sliceWalletInfrastructureSelectors: ReadonlySet<Hex> = new Set(
  [
    ...walletContractFunctionSignatures.map((signature) =>
      toFunctionSelector(signature)
    ),
    ...entryPoint09Abi
      .filter((item) => item.type === "function")
      .map((item) => toFunctionSelector(item))
  ].map((selector) => selector.toLowerCase() as Hex)
)

/**
 * Whether a call rule could reach the wallet itself: a target that is the
 * account or one of its contracts, or any target (`wildcard`) with a
 * selector those contracts answer to. A permission that may call a module
 * could change another permission's module state, which Kernel does not bind
 * to the permission that installed it; one that may call the account change
 * log could write changes the account never made.
 */
export const isSliceWalletInfrastructureCall = ({
  account,
  selector,
  target,
  wildcard
}: {
  account: Address
  selector: Hex
  target: Address
  wildcard: Address
}) =>
  isAddressEqual(target, wildcard)
    ? sliceWalletInfrastructureSelectors.has(selector.toLowerCase() as Hex)
    : isAddressEqual(target, account) ||
      sliceWalletInfrastructureAddresses.some((address) =>
        isAddressEqual(address, target)
      )
