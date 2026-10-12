import {
  type Address,
  concat,
  type Hex,
  isAddressEqual,
  numberToHex,
  type SignableMessage,
  type TypedDataDefinition
} from "viem"
import {
  readSliceWalletDeviceState,
  resolveSliceWalletDeviceAction
} from "./deviceApproval"
import { buildSliceWalletDeviceSignInProof } from "./deviceSignInProof"
import { createSliceWalletDeviceValidator } from "./deviceValidator"
import { assertSliceWalletExecutionSafety } from "./executionSafety"
import { createKernelV4Account } from "./kernel/account"
import {
  signKernelPermissionMessage,
  signKernelPermissionTypedData
} from "./kernel/signatures"
import { getSliceWalletDeviceInstallNonceKey } from "./protocol/devicePermission"
import {
  decodeKernelNonce,
  encodeKernelEnableSignature,
  encodeKernelPermissionSignature,
  getKernelFactoryArgs,
  getKernelPermissionInstalls,
  isKernelEnableValidationMode,
  kernelValidationMode,
  kernelValidationType,
  predictKernelAddress,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import { createSliceWalletRootValidator } from "./rootValidator"
import type {
  CreateSliceWalletDeviceKernelAccountParameters,
  SliceWalletDeviceAction
} from "./types/device"

/**
 * This passkey cannot sign for the account on this chain: the account does
 * not hold it as a device there, and it has no approval that would install
 * it (`reason`, as `resolveSliceWalletDeviceAction` gives it). Nothing was
 * signed or sent; the chain needs another of the account's passkeys first.
 */
export class SliceWalletDeviceUnavailableError extends Error {
  readonly code = "device_unavailable"
  readonly account: Address
  readonly chainId: number
  readonly permissionId: Hex
  readonly reason: Extract<
    SliceWalletDeviceAction,
    { mode: "unavailable" }
  >["reason"]

  constructor({
    account,
    chainId,
    permissionId,
    reason
  }: {
    account: Address
    chainId: number
    permissionId: Hex
    reason: SliceWalletDeviceUnavailableError["reason"]
  }) {
    super(
      `Device passkey ${permissionId} cannot sign for ${account} on chain ${chainId}: ${reason} (device_unavailable).`
    )
    this.name = "SliceWalletDeviceUnavailableError"
    this.account = account
    this.chainId = chainId
    this.permissionId = permissionId
    this.reason = reason
  }
}

/**
 * A device passkey's account on one chain. Each operation starts from one
 * state read (`readSliceWalletDeviceState`), which its nonce records:
 *
 * - Where the account holds the device, a plain operation.
 * - Where it does not, and `approval` is unused there and signed by the
 *   chain's root, an enabling operation (nonce mode 0x0c): the signature
 *   wraps the device's own in Kernel's enable envelope with the approval, and
 *   Kernel installs the device while it validates the operation. Where the
 *   account has no code the same operation deploys it, through Slice's
 *   Staker, from `rootCredential`, `accountIndex` and `initConfig`. The
 *   device signs EntryPoint's hash for this chain, so a paymaster may pay as
 *   for any operation.
 * - Otherwise `getNonce` rejects with `SliceWalletDeviceUnavailableError`,
 *   before anything is signed.
 *
 * After the install the same account sends plain operations: the next state
 * read finds the device. That is also what happens when someone else handed
 * the approval to the account first, which anyone holding it can do.
 *
 * Between an enabling operation's state read and its inclusion the approval
 * can still be handed in, or burned. Kernel then reverts the operation's
 * validation (`isSliceWalletDeviceApprovalSpentRejection`), at the bundler's
 * estimate when it happened before, at submission or inclusion otherwise.
 * The operation is dead, nothing ran and nothing was charged. Prepare the
 * operation again with this account: its new state read answers with a
 * plain operation if the device was installed, or rejects if the approval
 * was burned. The device signs again; the approval is not asked for twice.
 *
 * A message or typed data (`sign`, `signMessage`, `signTypedData`) starts
 * from the same one state read:
 *
 * - Where the account holds the device, the device's own signature.
 * - Where it does not, and `approval` is usable there, that signature in a
 *   sign-in proof (`buildSliceWalletDeviceSignInProof`), which sends
 *   nothing: with the account's creation, through Slice's bootstrap factory,
 *   when `rootCredential`, `accountIndex` and `initConfig` create this
 *   account and the chain has that factory; else to the account itself,
 *   where it has code. Where neither can be built it throws.
 * - Otherwise it rejects with `SliceWalletDeviceUnavailableError`.
 *
 * In every case it throws before the passkey is asked.
 */
export const createSliceWalletDeviceKernelAccount = async ({
  account,
  accountIndex,
  approval,
  chainId,
  client,
  factoryVersion,
  initConfig,
  rootCredential,
  ...parameters
}: CreateSliceWalletDeviceKernelAccountParameters) => {
  if (client.chain !== undefined && client.chain.id !== chainId) {
    throw new Error("The device account's client is on another chain.")
  }
  const deployment = resolveSliceWalletDeployment({ chainId, factoryVersion })
  const permission = await createSliceWalletDeviceValidator({
    chainId,
    client,
    factoryVersion: deployment.profile.id,
    ...parameters
  })
  const deviceAccount = await createKernelV4Account({
    address: account,
    client,
    entryPoint: deployment.entryPoint,
    ...(deployment.erc6492BootstrapFactory === undefined
      ? {}
      : {
          erc6492BootstrapFactory: deployment.erc6492BootstrapFactory
        }),
    factory: deployment.factory,
    implementation: deployment.implementation,
    ...(initConfig === undefined ? {} : { initialPackages: initConfig }),
    staker: deployment.staker,
    nonce: accountIndex,
    permission,
    // Each operation's mode is chosen here, from the device's own state read.
    permissionPreinstalled: true,
    rootValidator: createSliceWalletRootValidator({
      chainId,
      credential: rootCredential,
      factoryVersion: deployment.profile.id
    })
  })

  // Whether what was given creates this account: only then can this passkey
  // deploy it, or name its creation in a sign-in proof.
  const createsAccount = isAddressEqual(
    predictKernelAddress({
      factory: deployment.factory,
      implementation: deployment.implementation,
      nonce: accountIndex,
      packages: deviceAccount.initialPackages
    }),
    account
  )

  const getFactoryArgs: typeof deviceAccount.getFactoryArgs = async () => {
    const factoryArgs = await deviceAccount.getFactoryArgs()
    if (factoryArgs.factory !== undefined && !createsAccount) {
      throw new Error(
        "The root, index and initial packages given do not create this account, so this passkey cannot deploy it."
      )
    }
    return factoryArgs
  }

  /** One state read, and what the device can do from it; throws if nothing. */
  const readAction = async () => {
    const state = await readSliceWalletDeviceState({
      account,
      approvalIndex: approval?.index ?? 0,
      client,
      credential: parameters.credential
    })
    const action = resolveSliceWalletDeviceAction({
      approval,
      creationRoot: rootCredential,
      state
    })
    if (action.mode === "unavailable") {
      throw new SliceWalletDeviceUnavailableError({
        account,
        chainId,
        permissionId: permission.id,
        reason: action.reason
      })
    }
    return { action, state }
  }

  const getNonce: typeof deviceAccount.getNonce = async (nonceParameters) => {
    if (nonceParameters?.key !== undefined && nonceParameters.key !== 0n)
      return deviceAccount.getNonce(nonceParameters)
    const { action, state } = await readAction()
    return action.mode === "enable"
      ? state.entryPointNonce.enabling
      : state.entryPointNonce.plain
  }

  /**
   * The device's signature for the account, from one state read: its own
   * where the account holds it, and inside a sign-in proof where its approval
   * would install it. The layout is settled before the passkey is asked.
   */
  const signFromState = async (signOwn: () => Promise<Hex>) => {
    const { action, state } = await readAction()
    if (action.mode === "plain") return signOwn()
    const throughBootstrapFactory =
      createsAccount && deployment.erc6492BootstrapFactory !== undefined
    if (!throughBootstrapFactory && !state.deployed) {
      throw new Error(
        createsAccount
          ? `No Slice bootstrap factory is provisioned on chain ${chainId}, so this passkey cannot sign for an account that has no code there.`
          : "The root, index and initial packages given do not create this account, so this passkey cannot sign for it where it has no code."
      )
    }
    const prove = (signature: Hex) =>
      buildSliceWalletDeviceSignInProof({
        account,
        approval: action.approval,
        chainId,
        ...(throughBootstrapFactory
          ? {
              creation: {
                account,
                ...getKernelFactoryArgs({
                  factory: deployment.factory,
                  nonce: accountIndex,
                  packages: deviceAccount.initialPackages
                })
              }
            }
          : {}),
        credential: parameters.credential,
        factoryVersion: deployment.profile.id,
        signature
      })
    // Built once around an empty signature of the device's permission: what
    // the proof would refuse of the approval or the creation, it refuses now.
    prove(
      concat([
        numberToHex(kernelValidationType.permission, { size: 1 }),
        permission.id
      ])
    )
    return prove(await signOwn())
  }
  const sign = ({ hash }: { hash: Hex }) =>
    signFromState(() =>
      signKernelPermissionMessage({
        account,
        chainId,
        message: { raw: hash },
        permission
      })
    )
  const signMessage = ({ message }: { message: SignableMessage }) =>
    signFromState(() =>
      signKernelPermissionMessage({ account, chainId, message, permission })
    )
  const signTypedData: typeof deviceAccount.signTypedData = (typedData) =>
    signFromState(() =>
      signKernelPermissionTypedData({
        account,
        chainId,
        permission,
        source: typedData as TypedDataDefinition
      })
    )

  /**
   * How the operation's nonce asks for its signature: the permission's own,
   * or in an enabling operation that signature inside Kernel's enable
   * envelope, after the device's packages and the root's approval of them.
   * It throws before the passkey is asked for anything it could not send.
   */
  const getSignatureEnvelope = (nonce: bigint) => {
    const { validationMode } = decodeKernelNonce(nonce)
    if (!isKernelEnableValidationMode(validationMode))
      return (signature: Hex) => signature
    if (
      validationMode !== kernelValidationMode.enableReplayable ||
      approval === undefined
    ) {
      throw new Error(
        "A device passkey enables itself only in mode 0x0c, with its approval."
      )
    }
    const installNonce =
      getSliceWalletDeviceInstallNonceKey({
        approvalIndex: approval.index,
        permissionId: permission.id
      }) << 64n
    return (signature: Hex) =>
      encodeKernelEnableSignature({
        enableSignature: approval.signature,
        installNonce,
        packages: getKernelPermissionInstalls(permission),
        userOperationSignature: signature
      })
  }

  const getStubSignature: typeof deviceAccount.getStubSignature = async (
    userOperation
  ) =>
    getSignatureEnvelope(userOperation?.nonce ?? (await getNonce()))(
      encodeKernelPermissionSignature({
        policySignatures: permission.policies.map(() => "0x"),
        signerSignature: permission.signer.stubSignature
      })
    )

  const signUserOperation: typeof deviceAccount.signUserOperation = async (
    userOperation
  ) => {
    const effectiveChainId = userOperation.chainId ?? chainId
    if (effectiveChainId !== chainId) {
      throw new Error("Device operation chain does not match the wallet chain.")
    }
    assertSliceWalletExecutionSafety({
      chainId,
      userOperation: {
        ...userOperation,
        sender: userOperation.sender ?? account
      }
    })
    const envelope = getSignatureEnvelope(userOperation.nonce)
    return envelope(await deviceAccount.signUserOperation(userOperation))
  }

  return {
    ...deviceAccount,
    getFactoryArgs,
    getNonce,
    getStubSignature,
    sign,
    signMessage,
    signTypedData,
    signUserOperation
  }
}
