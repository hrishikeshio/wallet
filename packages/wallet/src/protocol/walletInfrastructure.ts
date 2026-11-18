import {
  type Address,
  type Hex,
  isAddressEqual,
  toFunctionSelector
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import {
  sliceWalletAuthorizationContractAddresses,
  sliceWalletChainManifests
} from "./chains"
import { sliceWalletKernelAddresses } from "./constants"

/**
 * Every function of the wallet's own contracts, as `forge inspect
 * <contract> methodIdentifiers` lists them: Kernel's account, factory,
 * immutable ECDSA account and Staker (zerodevapp/kernel c960b42), ZeroDev's
 * modules in the manifest, and every contract in packages/contracts/wallet.
 * EntryPoint v0.9's come from viem's ABI.
 */
const walletContractFunctionSignatures = [
  "AUDIENCE_SCOPE_TYPEHASH()",
  "DEFAULT_ENTRYPOINT_V09()",
  "DELEGATION_TYPEHASH()",
  "DELEGATION_VERIFIER()",
  "IMMUTABLE_ECDSA()",
  "KERNEL_FACTORY()",
  "REVOKE_TYPEHASH()",
  "UUPS()",
  "accountId()",
  "advanceEpoch()",
  "allowedAudience(bytes32,bytes32,address)",
  "allowedScope(bytes32,bytes32,address)",
  "approveFactory(address,bool)",
  "approveFactoryWithSignature(address,bool,bytes)",
  "approved(address)",
  "cancelOwnershipHandover()",
  "cancelProposal(bytes32,address,bytes,uint256)",
  "checkCounterfactual(address,bytes32,bytes)",
  "checkSignature(bytes32,address,bytes32,bytes)",
  "checkSignaturePolicy(bytes32,address,bytes32,bytes)",
  "checkUserOpPolicy(bytes32,(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))",
  "checkUserOpSignature(bytes32,(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)",
  "completeOwnershipHandover(address)",
  "computeUserOpKey(address,bytes,uint256)",
  "configuration(bytes32,address)",
  "configurationHash(address)",
  "configurationHash(bytes32,address)",
  "configurationEpoch(bytes32,address)",
  "configuredEntryPoint(bytes32,address)",
  "createProposal(bytes32,bytes,uint256)",
  "currentEpoch(address)",
  "currentEpoch(bytes32,address)",
  "deploy((uint256,address,bytes,bytes)[],uint256)",
  "deployAndCall((uint256,address,bytes,bytes)[],uint256,bytes)",
  "deployECDSA(address,(uint256,address,bytes,bytes)[],uint256)",
  "deployWithFactory(address,bytes)",
  "domainSeparator()",
  "domains(uint256,bytes32,address)",
  "eip712Domain()",
  "encodedPermissions(bytes32,bytes32,address)",
  "execute(address,bytes32,bytes)",
  "execute(bytes32,bytes)",
  "executeFromExecutor(bytes32,bytes)",
  "executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)",
  "executorConfig(address)",
  "gasPolicyConfig(bytes32,address)",
  "generation(address)",
  "getAddress((uint256,address,bytes,bytes)[],uint256)",
  "getECDSAAddress(address,(uint256,address,bytes,bytes)[],uint256)",
  "getEntryPointUserOpHash(bytes32,address,(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))",
  "getProposal(address,bytes,uint256,bytes32,address)",
  "getProposalCreationCallData(bytes32,bytes,uint256)",
  "grantAccess(bytes21,bytes)",
  "guardian(address,bytes32,address)",
  "hashGrant((string,string,(string,string[])[],bytes32,uint64,uint64,uint64,uint32,uint32,string,string[],bytes32))",
  "hashGrantStruct((string,string,(string,string[])[],bytes32,uint64,uint64,uint64,uint32,uint32,string,string[],bytes32))",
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
  "limits(bytes32,address)",
  "listLength(bytes32,address)",
  "nonce(uint192)",
  "nonces(address)",
  "onInstall(bytes)",
  "onUninstall(bytes)",
  "owner()",
  "owners(address,address)",
  "ownershipHandoverExpiresAt(address)",
  "parent(address)",
  "postCheck(bytes32,bytes)",
  "preCheck(bytes32,address,uint256,bytes)",
  "proofMessage((string,string,(string,string[])[],bytes32,uint64,uint64,uint64,uint32,uint32,string,string[],bytes32))",
  "proposalCommitments(bytes32,bytes32,bytes32,address)",
  "proposals(bytes32,bytes32,address)",
  "proxiableUUID()",
  "rateLimitConfigs(bytes32,address)",
  "registry()",
  "renounceOwnership()",
  "requestOwnershipHandover()",
  "revoke(bytes32)",
  "revokeBySig(address,bytes32,bytes)",
  "revoked(address,bytes32)",
  "root()",
  "selectorConfig(bytes4)",
  "setNonce(uint192,uint64)",
  "setRoot((uint256,address,bytes,bytes)[],bool,bytes)",
  "setRoot(bytes21)",
  "setValidNonceFrom(uint64)",
  "signers(address,bytes32,address)",
  "simulateCounterfactual(address,bytes32,bytes)",
  "soleOwner(address)",
  "spendingLimit(uint256,bytes32,address)",
  "stake(address,uint32)",
  "status(address,bytes32)",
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
  "verifyEthereumGrant((string,string,(string,string[])[],bytes32,uint64,uint64,uint64,uint32,uint32,string,string[],bytes32),address,bytes,bool)",
  "verifyP256Grant((string,string,(string,string[])[],bytes32,uint64,uint64,uint64,uint32,uint32,string,string[],bytes32),bytes32,bytes32,bytes)",
  "webAuthnSignerStorage(bytes32,address)",
  "weightedStorage(address)",
  "weightedStorage(bytes32,address)",
  "withdrawStake(address,address)"
] as const

/**
 * The wallet's own contracts: every contract in every chain manifest (the
 * local one included), so Kernel, EntryPoint, the Staker and every module,
 * and the authorization chain's revocation registry and delegation verifier,
 * at one address on every chain.
 */
export const sliceWalletInfrastructureAddresses: readonly Address[] = [
  ...new Map(
    [
      ...Object.values(sliceWalletChainManifests).flatMap((manifest) =>
        Object.values(manifest.contracts).flatMap(({ address }) =>
          address === null ? [] : [address]
        )
      ),
      ...Object.values(sliceWalletKernelAddresses),
      ...Object.values(sliceWalletAuthorizationContractAddresses)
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

/** Whether `target` is the account or one of the wallet's contracts. */
export const isSliceWalletInfrastructureTarget = ({
  account,
  target
}: {
  account: Address
  target: Address
}) =>
  isAddressEqual(target, account) ||
  sliceWalletInfrastructureAddresses.some((address) =>
    isAddressEqual(address, target)
  )

/**
 * Whether a call rule could reach the wallet itself: a target that is the
 * account or one of its contracts, or any target (`wildcard`) with a
 * selector those contracts answer to. A permission that may call a module
 * could change another permission's module state, which Kernel does not bind
 * to the permission that installed it.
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
    : isSliceWalletInfrastructureTarget({ account, target })
