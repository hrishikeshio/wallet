import { concat, type Hex, isHex, slice, zeroAddress } from "viem"
import type { UserOperation } from "viem/account-abstraction"
import { SliceWalletExecutionKeyRemovedError } from "./execution/utils/slicePermissionErrors"
import { createKernelV4Account } from "./kernel/account"
import {
  toCosignedCheckoutSigner,
  toSliceWalletWebAuthnSessionSigner
} from "./permissionSigners"
import type {
  SliceKernelPermission,
  SliceWalletExecutionKeyState,
  SliceWalletFrameSession,
  SliceWalletFrameSessionKey
} from "./protocol/index"
import {
  encodeKernelEnableSignature,
  encodeKernelPermissionSignature,
  getKernelEntryPointNonce,
  getKernelPermissionInstalls,
  getKernelPermissionKeyState,
  getKernelPermissionNonceKey,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import {
  getWalletPermissionId,
  toWalletPermissionHook,
  toWalletPermissionPolicies
} from "./protocol/policy"
import {
  createSliceWalletRootValidator,
  toSliceWalletUnsignedUserOperation
} from "./rootValidator"
import { signSliceWalletScopedUserOperation } from "./scopedSigning"
import type { CreateSliceWalletPermissionAccountParameters } from "./types/permission"

const assertSessionMode = (
  session: SliceWalletFrameSession,
  mode: "checkout" | "generic" | "management"
) => {
  if (session.grantKind !== mode) {
    throw new Error("Wallet session kind does not match the permission mode.")
  }
  if (mode === "checkout" && session.checkout === undefined) {
    throw new Error("Checkout wallet session is missing co-signer metadata.")
  }
}

const createPermission = ({
  mode,
  session
}: Pick<
  CreateSliceWalletPermissionAccountParameters,
  "mode" | "session"
>): SliceKernelPermission => {
  assertSessionMode(session, mode)
  const signer =
    mode === "checkout"
      ? toCosignedCheckoutSigner({
          coSignerAddress: session.checkout?.coSignerAddress ?? zeroAddress,
          publicKey: session.publicKey,
          signerId: session.signerId
        })
      : toSliceWalletWebAuthnSessionSigner({
          publicKey: session.publicKey,
          signerId: session.signerId
        })
  const hook = toWalletPermissionHook(session.policy)
  return {
    id: getWalletPermissionId(session.policy, session.signerId),
    policies: toWalletPermissionPolicies(session.policy),
    signer,
    ...(hook === undefined ? {} : { hook })
  }
}

const getFrameSignatureResult = (
  result: Awaited<
    ReturnType<
      NonNullable<
        CreateSliceWalletPermissionAccountParameters["frameClient"]
      >["request"]
    >
  >
) => {
  if (
    typeof result !== "object" ||
    result === null ||
    !("signature" in result) ||
    !("proposalHash" in result) ||
    !isHex(result.signature) ||
    !isHex(result.proposalHash)
  ) {
    throw new Error("Slice wallet signer returned an invalid signature result.")
  }
  return result
}

export const createSliceWalletPermissionAccount = async (
  parameters: CreateSliceWalletPermissionAccountParameters
) => {
  const {
    address,
    enableNonce,
    enableSignature,
    frameClient,
    getCounterfactualFactoryArgs,
    mode,
    onExecutionKeyRemoved,
    session
  } = parameters
  const permission = createPermission({ mode, session })
  const deployment = resolveSliceWalletDeployment({
    chainId: session.chainId,
    factoryVersion: parameters.factoryVersion
  })
  const rootValidator = createSliceWalletRootValidator({
    chainId: session.chainId,
    credential: parameters.credential,
    factoryVersion: deployment.profile.id,
    ...(parameters.rootSigner === undefined
      ? {}
      : { rootSigner: parameters.rootSigner })
  })
  const account = await createKernelV4Account({
    address,
    client: parameters.client,
    entryPoint: deployment.entryPoint,
    ...(deployment.erc6492BootstrapFactory === undefined
      ? {}
      : {
          erc6492BootstrapFactory: deployment.erc6492BootstrapFactory
        }),
    factory: deployment.factory,
    ...(getCounterfactualFactoryArgs === undefined
      ? {}
      : { getCounterfactualFactoryArgs }),
    implementation: deployment.implementation,
    staker: deployment.staker,
    nonce: parameters.accountIndex,
    permission,
    rootValidator
  })
  const frameSessionKey = {
    account: session.account,
    chainId: session.chainId,
    grantKind: session.grantKind
  } satisfies SliceWalletFrameSessionKey

  // The key's state at the latest operation nonce: one read serves the
  // operation's nonce, its stub and its signature.
  let latest: { nonce: bigint; state: SliceWalletExecutionKeyState } | null =
    null
  let removal: Promise<void> | null = null
  const readKeyState = () =>
    getKernelPermissionKeyState({
      account: address,
      client: parameters.client,
      ...(enableNonce === undefined ? {} : { enableNonce }),
      permission
    })
  /** Retires the key once, however many operations find it removed. */
  const retireKey = (state: SliceWalletExecutionKeyState) => {
    removal ??= Promise.resolve()
      .then(() =>
        onExecutionKeyRemoved?.({ permissionId: permission.id, state })
      )
      // Retiring it locally is best effort: the operation needs the root either way.
      .catch(() => undefined)
  }
  const rejectRemovedKey = async () => {
    await removal
    throw new SliceWalletExecutionKeyRemovedError({
      account: address,
      chainId: session.chainId,
      permissionId: permission.id
    })
  }

  /**
   * How an operation's signature carries the key: as is while installed, with
   * its enable approval while that is unspent. A key the account no longer
   * holds rejects the operation before anything is signed, and every later
   * one without another read.
   */
  const assertUsable = async (nonce: bigint | undefined) => {
    if (removal !== null) return rejectRemovedKey()
    const state =
      nonce !== undefined && latest?.nonce === nonce
        ? latest.state
        : await readKeyState()
    if (nonce !== undefined) latest = { nonce, state }
    if (state.status === "installed") return (signature: Hex) => signature
    if (state.status === "enableable" && enableSignature !== undefined)
      return (signature: Hex) =>
        encodeKernelEnableSignature({
          enableSignature,
          installNonce: state.installNonce,
          packages: getKernelPermissionInstalls(permission),
          userOperationSignature: signature
        })
    retireKey(state)
    return rejectRemovedKey()
  }

  const toPermissionSignature = (signerSignature: Hex) =>
    encodeKernelPermissionSignature({
      policySignatures: permission.policies.map(() => "0x"),
      signerSignature
    })

  const getNonce: typeof account.getNonce = async (nonceParameters) => {
    if (nonceParameters?.key !== undefined && nonceParameters.key !== 0n)
      return account.getNonce(nonceParameters)
    if (removal !== null) return rejectRemovedKey()
    const state = await readKeyState()
    const nonce = await getKernelEntryPointNonce({
      account: address,
      client: parameters.client,
      key: getKernelPermissionNonceKey({
        enable: state.status !== "installed",
        permissionId: permission.id
      })
    })
    latest = { nonce, state }
    return nonce
  }

  const getStubSignature: typeof account.getStubSignature = async (
    userOperation
  ) => {
    const wrapSignature = await assertUsable(userOperation?.nonce)
    if (
      mode !== "checkout" ||
      userOperation?.callData === undefined ||
      userOperation.nonce === undefined
    ) {
      return wrapSignature(
        toPermissionSignature(permission.signer.stubSignature)
      )
    }
    const result =
      parameters.checkoutSigner !== undefined
        ? await parameters.checkoutSigner.signCheckoutProposal({
            callData: userOperation.callData,
            nonce: userOperation.nonce,
            sender: userOperation.sender ?? address,
            session: frameSessionKey,
            validUntil: session.expiresAt
          })
        : getFrameSignatureResult(
            await parameters.frameClient.request({
              method: "signCheckoutProposal",
              params: {
                callData: userOperation.callData,
                nonce: userOperation.nonce,
                sender: userOperation.sender ?? address,
                session: frameSessionKey,
                validUntil: session.expiresAt
              }
            })
          )
    return wrapSignature(
      toPermissionSignature(
        concat([result.signature, slice(permission.signer.stubSignature, 64)])
      )
    )
  }

  const signUserOperation: typeof account.signUserOperation = async (
    userOperation
  ) => {
    if (
      userOperation.chainId !== undefined &&
      userOperation.chainId !== session.chainId
    ) {
      throw new Error("Kernel operation chain does not match the wallet chain.")
    }
    const { chainId: _chainId, ...operation } = userOperation
    const sender = operation.sender ?? address
    const unsigned = toSliceWalletUnsignedUserOperation({
      ...operation,
      sender,
      signature: "0x"
    } as UserOperation<"0.9">)
    const wrapSignature = await assertUsable(operation.nonce)
    if (mode !== "checkout") {
      if (parameters.scopedSigner !== undefined) {
        const signed = await signSliceWalletScopedUserOperation({
          session,
          signHash: parameters.scopedSigner,
          userOperation: unsigned
        })
        return wrapSignature(toPermissionSignature(signed.signature))
      }
      if (frameClient === undefined)
        throw new Error("Wallet scoped signer is unavailable.")
      const result = getFrameSignatureResult(
        await frameClient.request({
          method: "signScopedUserOperation",
          params: { session: frameSessionKey, userOperation: unsigned }
        })
      )
      return wrapSignature(toPermissionSignature(result.signature))
    }

    const challenge = await parameters.checkoutCoSigner.createChallenge(
      parameters.walletPermissionId
    )
    const result =
      parameters.checkoutSigner !== undefined
        ? await parameters.checkoutSigner.signCoSignRequest({
            ...challenge,
            walletPermissionId: parameters.walletPermissionId,
            session: frameSessionKey,
            userOperation: unsigned
          })
        : getFrameSignatureResult(
            await parameters.frameClient.request({
              method: "signCoSignRequest",
              params: {
                ...challenge,
                walletPermissionId: parameters.walletPermissionId,
                session: frameSessionKey,
                userOperation: unsigned
              }
            })
          )
    if (
      !("proofSignature" in result) ||
      !("userOperationHash" in result) ||
      !isHex(result.proofSignature) ||
      !isHex(result.userOperationHash)
    ) {
      throw new Error(
        "Slice wallet signer returned an incomplete co-sign proof."
      )
    }
    const coSigned = await parameters.checkoutCoSigner.coSign({
      ...challenge,
      walletPermissionId: parameters.walletPermissionId,
      proofSignature: result.proofSignature,
      userOperation: unsigned
    })
    if (
      coSigned.proposalHash.toLowerCase() !==
        result.proposalHash.toLowerCase() ||
      coSigned.userOperationHash.toLowerCase() !==
        result.userOperationHash.toLowerCase() ||
      coSigned.validUntil !== challenge.validUntil
    ) {
      throw new Error(
        "Slice co-signer response does not match the signed operation."
      )
    }
    return wrapSignature(
      toPermissionSignature(
        concat([
          result.signature,
          coSigned.coSignature,
          `0x${coSigned.validUntil.toString(16).padStart(12, "0")}` as Hex
        ])
      )
    )
  }

  return { ...account, getNonce, getStubSignature, signUserOperation }
}
