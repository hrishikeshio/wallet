import {
  cosignedSessionSignerAbi,
  webAuthnSignerAbi
} from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  hexToBytes,
  isAddressEqual,
  keccak256,
  numberToHex,
  pad,
  size,
  slice,
  zeroAddress
} from "viem"
import { multicall } from "viem/actions"
import { getAction } from "viem/utils"
import { sliceWalletKernelAddresses } from "./protocol/index"
import {
  getKernelPermissionHookTarget,
  getKernelPermissionValidationId,
  kernelModuleType,
  kernelPermissionExecuteSelector,
  kernelValidationInfoAbi,
  kernelValidationManagementAbi
} from "./protocol/kernel"
import { verifySliceWalletP256 } from "./protocol/p256Server"
import { isSliceWalletInfrastructureTarget } from "./protocol/walletInfrastructure"
import type { SliceWalletPublicClient } from "./types/account"
import type { SliceWalletGrantRevocationProof } from "./types/frame"

/** Why an app's call on the account or a wallet contract is refused. */
export const sliceWalletAppAccountCallRefusal =
  "Apps can't change your account's settings. Nothing was signed."

/**
 * Policies that make a permission something other than an app's grant: a
 * recovery method's (TimelockPolicy).
 */
const nonGrantPolicies = [sliceWalletKernelAddresses.timelockPolicy]

type Uninstall = { module: Address; moduleType: bigint; permissionId: Hex }

const revocationProofTag = "Slice grant revocation"

/**
 * What a grant's session key signs to revoke that grant through the root
 * window: the chain, the account, the permission and the exact call data of
 * the operation. The signature is WebCrypto's ECDSA P-256 over these 32
 * bytes, with SHA-256, in its low-s form (`verifySliceWalletP256`). It binds
 * nothing else, so it can only ever serve that one operation's revocation.
 */
export const getSliceWalletGrantRevocationProofMessage = ({
  account,
  callData,
  chainId,
  permissionId
}: {
  account: Address
  callData: Hex
  chainId: number
  permissionId: Hex
}) =>
  keccak256(
    encodeAbiParameters(
      [
        { type: "string" },
        { type: "uint256" },
        { type: "address" },
        { type: "bytes4" },
        { type: "bytes32" }
      ],
      [
        revocationProofTag,
        BigInt(chainId),
        account,
        permissionId,
        keccak256(callData)
      ]
    )
  )

/**
 * The grants an operation's calls on the account and its wallet contracts
 * revoke, read from the calls alone, or null when any of them is something
 * else: only whole-permission uninstalls (each permission's modules in one
 * block, its signer last). Calls to anything else are not read, but never
 * fall inside a block; with none on the account, the list is empty.
 *
 * What the calls name still has to be checked against the chain and the
 * grants' keys: `assertSliceWalletAppAccountCalls`.
 */
export const readSliceWalletGrantRevocation = ({
  account,
  calls
}: {
  account: Address
  calls: readonly { data?: Hex; to: Address; value?: bigint }[]
}): readonly { id: Hex; uninstalls: readonly Uninstall[] }[] | null => {
  const uninstalls: Uninstall[] = []
  for (const call of calls) {
    if (!isSliceWalletInfrastructureTarget({ account, target: call.to })) {
      // Kernel keeps a permission until its signer goes, and its policy
      // refusing message signatures goes first: nothing runs in between.
      const open = uninstalls.at(-1)
      if (open !== undefined && open.moduleType !== kernelModuleType.signer)
        return null
      continue
    }
    if (!isAddressEqual(call.to, account) || (call.value ?? 0n) !== 0n)
      return null
    let decoded: ReturnType<
      typeof decodeFunctionData<typeof kernelValidationManagementAbi>
    >
    try {
      decoded = decodeFunctionData({
        abi: kernelValidationManagementAbi,
        data: call.data ?? "0x"
      })
    } catch {
      return null
    }
    if (decoded.functionName !== "uninstallModule") return null
    const [moduleType, module, deInitData] = decoded.args
    if (
      moduleType !== kernelModuleType.policy &&
      moduleType !== kernelModuleType.signer &&
      moduleType !== kernelModuleType.hook
    )
      return null
    let installData: Hex
    let internalData: Hex
    try {
      ;[installData, internalData] = decodeAbiParameters(
        [{ type: "bytes" }, { type: "bytes" }],
        deInitData
      )
    } catch {
      return null
    }
    const hook = moduleType === kernelModuleType.hook
    // A scoped hook is keyed by its target, the permission's validation id
    // behind its scope; a policy and a signer by the permission id.
    if (size(installData) < 32 || size(internalData) < (hook ? 22 : 4))
      return null
    const permissionId = slice(internalData, hook ? 2 : 0, hook ? 6 : 4)
    const expectedInternal = hook
      ? getKernelPermissionHookTarget(permissionId)
      : moduleType === kernelModuleType.signer
        ? concat([permissionId, kernelPermissionExecuteSelector])
        : permissionId
    if (
      internalData.toLowerCase() !== expectedInternal.toLowerCase() ||
      slice(installData, 0, 32).toLowerCase() !==
        pad(hook ? expectedInternal : permissionId, {
          dir: "right",
          size: 32
        }).toLowerCase()
    )
      return null
    uninstalls.push({ module, moduleType, permissionId })
  }
  // Each permission's uninstalls form one block that ends with its signer.
  const permissions: { id: Hex; uninstalls: Uninstall[] }[] = []
  for (const uninstall of uninstalls) {
    const last = permissions.at(-1)
    if (
      last !== undefined &&
      last.id.toLowerCase() === uninstall.permissionId.toLowerCase() &&
      last.uninstalls.at(-1)?.moduleType !== kernelModuleType.signer
    ) {
      last.uninstalls.push(uninstall)
      continue
    }
    if (
      permissions.some(
        ({ id }) => id.toLowerCase() === uninstall.permissionId.toLowerCase()
      )
    )
      return null
    permissions.push({ id: uninstall.permissionId, uninstalls: [uninstall] })
  }
  if (
    permissions.some(
      ({ uninstalls: block }) =>
        block.at(-1)?.moduleType !== kernelModuleType.signer
    )
  )
    return null
  return permissions
}

/**
 * Refuses an app's operation that calls the account or a wallet contract,
 * unless those calls only revoke app grants the app itself holds, as the
 * chain has them now:
 *
 * - each uninstalled permission is installed, with an app grant's signer and
 *   none of a recovery method's policies, and the calls uninstall its scoped
 *   hook, where it has one, every one of its policies (last installed first)
 *   and then its signer, so the operation never leaves a grant with fewer
 *   policies or without its hook;
 * - each comes with a proof signed by the grant's own session key, as its
 *   signer keeps it, over `getSliceWalletGrantRevocationProofMessage` for this
 *   operation's call data.
 *
 * An unused grant is never on the chain: deleting its key ends it. A burn of
 * the shared install-nonce key, which would void every app's unused grants,
 * is Slice ID's alone. It reads the chain once, and only for an operation
 * that calls the account.
 */
export const assertSliceWalletAppAccountCalls = async ({
  account,
  callData,
  calls,
  chainId,
  client,
  proofs = []
}: {
  account: Address
  /** The operation's call data, which each proof binds. */
  callData: Hex
  calls: readonly { data?: Hex; to: Address; value?: bigint }[]
  chainId: number
  client: SliceWalletPublicClient
  proofs?: readonly SliceWalletGrantRevocationProof[]
}) => {
  const permissions = readSliceWalletGrantRevocation({ account, calls })
  if (permissions === null) throw new Error(sliceWalletAppAccountCallRefusal)
  if (permissions.length === 0) return
  // One read: each permission's modules and both grant signers' records of
  // its key.
  const reads = await getAction(
    client,
    multicall,
    "multicall"
  )({
    allowFailure: true,
    contracts: permissions.flatMap(({ id }) => {
      const key = pad(id, { dir: "right", size: 32 })
      return [
        {
          abi: kernelValidationInfoAbi,
          address: account,
          args: [getKernelPermissionValidationId(id)],
          functionName: "validationInfo"
        },
        {
          abi: webAuthnSignerAbi,
          address: sliceWalletKernelAddresses.webAuthnSigner,
          args: [key, account],
          functionName: "webAuthnSignerStorage"
        },
        {
          abi: cosignedSessionSignerAbi,
          address: sliceWalletKernelAddresses.cosignedSessionSigner,
          args: [key, account],
          functionName: "configuration"
        }
      ] as const
    })
  })
  for (const [index, { id, uninstalls }] of permissions.entries()) {
    const [validation, webAuthnKey, cosignedKey] = reads.slice(
      index * 3,
      index * 3 + 3
    )
    if (validation?.status !== "success")
      throw new Error(sliceWalletAppAccountCallRefusal)
    const info = validation.result as {
      installed: boolean
      policies: readonly Address[]
      scopedExecutionHook: Address
      signer: Address
    }
    // Kernel removes a permission's hook first, then its policies, last
    // installed first, then its signer.
    const expected = [
      ...(isAddressEqual(info.scopedExecutionHook, zeroAddress)
        ? []
        : [
            {
              module: info.scopedExecutionHook,
              moduleType: kernelModuleType.hook
            }
          ]),
      ...[...info.policies].reverse().map((module) => ({
        module,
        moduleType: kernelModuleType.policy
      })),
      { module: info.signer, moduleType: kernelModuleType.signer }
    ]
    const whole =
      expected.length === uninstalls.length &&
      expected.every(({ module, moduleType }, at) => {
        const uninstall = uninstalls[at]
        return (
          uninstall !== undefined &&
          uninstall.moduleType === moduleType &&
          isAddressEqual(uninstall.module, module)
        )
      })
    const keyRead = isAddressEqual(
      info.signer,
      sliceWalletKernelAddresses.webAuthnSigner
    )
      ? webAuthnKey
      : isAddressEqual(
            info.signer,
            sliceWalletKernelAddresses.cosignedSessionSigner
          )
        ? cosignedKey
        : undefined
    const coordinates =
      keyRead?.status === "success"
        ? (keyRead.result as
            | readonly [bigint, bigint]
            | readonly [bigint, bigint, Address, boolean])
        : null
    const proof = proofs.find(
      ({ permissionId }) => permissionId.toLowerCase() === id.toLowerCase()
    )
    if (
      !info.installed ||
      !whole ||
      info.policies.some((policy) =>
        nonGrantPolicies.some((other) => isAddressEqual(other, policy))
      ) ||
      coordinates === null ||
      proof === undefined ||
      !(await verifySliceWalletP256({
        message: hexToBytes(
          getSliceWalletGrantRevocationProofMessage({
            account,
            callData,
            chainId,
            permissionId: id
          })
        ),
        publicKey: concat([
          "0x04",
          numberToHex(coordinates[0], { size: 32 }),
          numberToHex(coordinates[1], { size: 32 })
        ]),
        signature: proof.signature
      }))
    )
      throw new Error(sliceWalletAppAccountCallRefusal)
  }
}
