import {
  type Address,
  decodeAbiParameters,
  decodeFunctionData,
  decodeFunctionResult,
  encodeAbiParameters,
  encodeFunctionData,
  encodeFunctionResult,
  type Hex,
  hexToBigInt,
  isAddressEqual,
  keccak256,
  multicall3Abi,
  numberToHex,
  pad,
  parseAbi,
  size,
  slice,
  zeroAddress,
  zeroHash
} from "viem"
import { decodeKernelCalls } from "../kernel/execution"
import {
  sliceWalletKernelAddresses,
  sliceWalletSimulationMulticall
} from "../protocol/constants"
import {
  decodeKernelNonce,
  getKernelPermissionValidationId,
  getKernelReplayableRootNonceKey,
  getKernelValidatorValidationId,
  kernelEntryPoint,
  kernelFactoryAbi,
  kernelModuleType,
  kernelValidationManagementAbi,
  splitKernelNonce
} from "../protocol/kernel"
import { sliceWalletWebAuthnSignerAbi } from "../protocol/permission"
import { decodeSliceWalletRecoveryGuardians } from "../protocol/recovery"
import { getSliceWalletRootSoleOwner } from "../protocol/weightedRoot"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountCreation,
  SliceWalletAccountState,
  SliceWalletAccountStateKey,
  SliceWalletAccountStateWithoutDigest,
  SliceWalletRotationEntry
} from "../types/rotation"
import {
  getSliceWalletChangeInstallKeys,
  getSliceWalletCreationInstallKeys
} from "./installs"
import {
  getSliceWalletRotationEntryBurns,
  getSliceWalletRotationNonceKey,
  isSliceWalletChangeCallData
} from "./operation"

/**
 * The views one state read calls: Kernel v4's (c960b42) on the account, and
 * each module's own record of it (WeightedValidator, WeightedECDSASigner,
 * TimelockPolicy and ScopedCallPolicy as Slice deploys them). WebAuthnSigner's
 * is `sliceWalletWebAuthnSignerAbi`.
 */
const stateAbi = parseAbi([
  "function balanceOf(address account) view returns (uint256)",
  "function getEthBalance(address addr) view returns (uint256)",
  "function getNonce(address sender, uint192 key) view returns (uint256)",
  "function nonce(uint192 key) view returns (uint256)",
  "function root() view returns (bytes21)",
  "function validNonceFrom() view returns (uint64)",
  "function validationInfo(bytes21 vId) view returns ((uint32 nonce, bool installed, address scopedExecutionHook, address signer, address[] policies))",
  "function soleOwner(address kernel) view returns (address owner)",
  "function configurationHash(address kernel) view returns (bytes32)",
  "function weightedStorage(bytes32 id, address kernel) view returns (uint24 totalWeight, uint24 threshold, address firstGuardian)",
  "function guardian(address guardian, bytes32 id, address kernel) view returns (uint24 weight, address nextGuardian)",
  "function configurationEpoch(bytes32 id, address kernel) view returns (uint256)",
  "function timelockConfig(bytes32 id, address wallet) view returns (uint48 delay, uint48 expirationPeriod, address guardian, bool initialized)",
  "function currentEpoch(bytes32 id, address wallet) view returns (uint256)",
  "function configuredEntryPoint(bytes32 id, address wallet) view returns (address)",
  "function proposals(bytes32 userOpKey, bytes32 id, address wallet) view returns (uint8 status, uint48 validAfter, uint48 validUntil, uint256 epoch)",
  "function status(bytes32 id, address wallet) view returns (uint8)"
])

/** TimelockPolicy's `ProposalStatus.Pending`. */
const timelockProposalPending = 1

const timelockProposalAbi = parseAbi([
  "function createProposal(bytes32 id, bytes proposalCallData, uint256 proposalNonce)",
  "function cancelProposal(bytes32 id, address account, bytes callData, uint256 nonce)"
])

/**
 * The most views one state read makes. The call and its answer must fit one
 * request, alone and as the last call of a simulation.
 */
const sliceWalletAccountStateReadLimit = 192

/**
 * Raised for a scope one state read can't cover
 * (`sliceWalletAccountStateReadLimit`): it is refused, never read in part.
 */
export class SliceWalletAccountStateScopeError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SliceWalletAccountStateScopeError"
  }
}

/** Raised when a chain's answer to a state read can't be taken whole. */
export class SliceWalletAccountStateError extends Error {
  readonly chainId: number
  constructor(message: string, chainId: number) {
    super(message)
    this.chainId = chainId
    this.name = "SliceWalletAccountStateError"
  }
}

const policyId = (permissionId: Hex) =>
  pad(permissionId, { dir: "right", size: 32 })

const rootValidatorValidationId = getKernelValidatorValidationId(
  sliceWalletKernelAddresses.weightedValidator
)

type InstallPackage = {
  internalData: Hex
  module: Address
  moduleData: Hex
  moduleType: bigint
}

/**
 * What one read of the account's state must cover, from what is known of
 * it: its creation, the signed changes known for it and any permission
 * named besides (the acting passkey's own).
 *
 * - Keys: the root's, every key the creation or a change installs (read
 *   strictly: `getSliceWalletChangeInstallKeys` throws for a change it can't
 *   account for), every change's own, every key one burns and the key of
 *   every proposal read (its recovery request's own).
 * - Permissions: those keys', and any a change removes.
 * - Guardians: each recovery's, as its install names them.
 * - Proposals: those a change proposes, cancels or executes.
 *
 * Without a scan this is all a reader can know: an operation on a key no
 * entry here names goes unseen. Without `creation` (nothing at hand tells
 * how the account was created), that includes what it was created with
 * besides its root: a recovery set then is unread until a change names it.
 */
export const getSliceWalletAccountChangeScope = ({
  account,
  creation,
  entries = [],
  permissionIds = []
}: {
  account: Address
  creation?: SliceWalletAccountCreation
  entries?: readonly Pick<SliceWalletRotationEntry, "callData" | "nonce">[]
  permissionIds?: readonly Hex[]
}): SliceWalletAccountChangeScope => {
  if (creation !== undefined && !isAddressEqual(creation.account, account))
    throw new Error("The creation is another account's.")
  const keys = new Set<bigint>([getKernelReplayableRootNonceKey()])
  /**
   * Each permission and what signs for it, as its installs say: null when
   * none here says, `mixed` when two disagree.
   */
  const permissions = new Map<string, "device" | "mixed" | "recovery" | null>()
  const guardians = new Map<string, { guardian: Address; permissionId: Hex }>()
  const proposals = new Map<
    string,
    { callData: Hex; nonce: bigint; permissionId: Hex }
  >()

  const addPermission = (permissionId: Hex, signer?: "device" | "recovery") => {
    const id = permissionId.toLowerCase() as Hex
    if (size(id) !== 4) return
    const known = permissions.get(id) ?? null
    permissions.set(
      id,
      signer === undefined || known === signer
        ? known
        : known === null
          ? signer
          : "mixed"
    )
    keys.add(
      getSliceWalletRotationNonceKey({ kind: "permission", permissionId: id })
    )
  }
  const addKey = (key: bigint) => {
    keys.add(key)
    const { permissionId } = decodeKernelNonce(key << 64n)
    if (permissionId !== undefined) addPermission(permissionId)
  }
  const addProposal = (proposal: {
    callData: Hex
    nonce: bigint
    permissionId: Hex
  }) => {
    const permissionId = proposal.permissionId.toLowerCase() as Hex
    addPermission(permissionId)
    // The key its execution runs on, a recovery request's own: a proposal
    // counts only while EntryPoint hasn't moved past its nonce there.
    addKey(splitKernelNonce(proposal.nonce).key)
    proposals.set(
      `${permissionId}:${proposal.nonce}:${keccak256(proposal.callData)}`,
      { ...proposal, permissionId }
    )
  }
  const addPackages = (packages: readonly InstallPackage[]) => {
    for (const { internalData, module, moduleData, moduleType } of packages) {
      if (
        (moduleType !== kernelModuleType.signer &&
          moduleType !== kernelModuleType.policy) ||
        size(internalData) < 4
      )
        continue
      const permissionId = slice(internalData, 0, 4)
      const recovery =
        moduleType === kernelModuleType.signer &&
        isAddressEqual(module, sliceWalletKernelAddresses.weightedEcdsaSigner)
      addPermission(
        permissionId,
        moduleType !== kernelModuleType.signer
          ? undefined
          : recovery
            ? "recovery"
            : isAddressEqual(module, sliceWalletKernelAddresses.webAuthnSigner)
              ? "device"
              : undefined
      )
      if (!recovery || size(moduleData) <= 32) continue
      // The guardians its install names. An install that names them in
      // another form still has its total weight, threshold and first
      // guardian read.
      try {
        for (const { address } of decodeSliceWalletRecoveryGuardians(
          slice(moduleData, 32)
        ).guardians)
          guardians.set(
            `${permissionId.toLowerCase()}:${address.toLowerCase()}`,
            {
              guardian: address,
              permissionId: permissionId.toLowerCase() as Hex
            }
          )
      } catch {
        // Not the canonical guardian encoding.
      }
    }
  }

  if (creation !== undefined) {
    for (const key of getSliceWalletCreationInstallKeys(creation)) addKey(key)
    const deploy = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: creation.factoryData
    })
    if (deploy.functionName === "deploy") addPackages(deploy.args[0])
  }
  for (const permissionId of permissionIds) addPermission(permissionId)

  for (const { callData, nonce } of entries) {
    addKey(splitKernelNonce(nonce).key)
    for (const key of getSliceWalletChangeInstallKeys({
      callData,
      sender: account
    }))
      addKey(key)
    for (const key of getSliceWalletRotationEntryBurns({ callData }))
      addKey(key)
    let calls: ReturnType<typeof decodeKernelCalls>
    try {
      calls = decodeKernelCalls(callData)
    } catch {
      continue
    }
    let proposes = false
    for (const call of calls) {
      const data = call.data ?? "0x"
      if (isAddressEqual(call.to, account)) {
        try {
          const decoded = decodeFunctionData({
            abi: kernelValidationManagementAbi,
            data
          })
          if (decoded.functionName === "installModule")
            addPackages(decoded.args[0])
          if (decoded.functionName === "uninstallModule") {
            // What a removal names: the permission's id, as its install did.
            const [, internalData] = decodeAbiParameters(
              [{ type: "bytes" }, { type: "bytes" }],
              decoded.args[2]
            )
            if (size(internalData) >= 4)
              addPermission(slice(internalData, 0, 4))
          }
        } catch {
          // Another call on the account: the strict read above accounts for it.
        }
        continue
      }
      if (!isAddressEqual(call.to, sliceWalletKernelAddresses.timelockPolicy))
        continue
      try {
        const decoded = decodeFunctionData({ abi: timelockProposalAbi, data })
        const [id] = decoded.args
        proposes ||= decoded.functionName === "createProposal"
        addProposal(
          decoded.functionName === "createProposal"
            ? {
                callData: decoded.args[1],
                nonce: decoded.args[2],
                permissionId: slice(id, 0, 4)
              }
            : {
                callData: decoded.args[2],
                nonce: decoded.args[3],
                permissionId: slice(id, 0, 4)
              }
        )
      } catch {
        // Not a proposal's creation or cancellation.
      }
    }
    // A permission's operation that is neither a change nor a proposal is a
    // proposal's execution: the timelock keeps the proposal under its bytes.
    const { permissionId } = decodeKernelNonce(nonce)
    if (
      permissionId !== undefined &&
      !proposes &&
      !isSliceWalletChangeCallData({ callData, nonce })
    )
      addProposal({ callData, nonce, permissionId })
  }

  const signedBy = (signer: "device" | "recovery") =>
    [...permissions.entries()]
      .filter(([, known]) => known === signer)
      .map(([permissionId]) => permissionId)
      .sort() as Hex[]
  const scope: SliceWalletAccountChangeScope = {
    devicePermissionIds: signedBy("device"),
    guardians: [...guardians.entries()]
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(([, guardian]) => guardian),
    keys: [...keys].sort((left, right) =>
      left < right ? -1 : left > right ? 1 : 0
    ),
    permissionIds: [...permissions.keys()].sort() as Hex[],
    proposals: [...proposals.entries()]
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(([, proposal]) => proposal),
    recoveryPermissionIds: signedBy("recovery")
  }
  const reads = planStateRead(account, scope).length
  if (reads > sliceWalletAccountStateReadLimit)
    throw new SliceWalletAccountStateScopeError(
      `The account's state takes ${reads} reads, more than the ${sliceWalletAccountStateReadLimit} one request holds.`
    )
  return scope
}

type StateRead = {
  callData: Hex
  /** What the answer is: where it goes in the state. */
  kind:
    | { type: "nonce"; key: bigint }
    | { type: "installNonce"; key: bigint }
    | { type: "installNonceFloor" }
    | { type: "root" }
    | { type: "rootValidation" }
    | { type: "rootOwner" }
    | { type: "rootConfiguration" }
    | { type: "validation"; permissionId: Hex }
    | { type: "deviceKey"; permissionId: Hex }
    | { type: "timelock"; permissionId: Hex }
    | { type: "timelockEpoch"; permissionId: Hex }
    | { type: "signerEpoch" }
    | { type: "module"; permissionId: Hex }
    | { type: "proposal"; callData: Hex; nonce: bigint; permissionId: Hex }
    | { type: "balance" }
    | { type: "deposit" }
  target: Address
}

const read = (
  target: Address,
  kind: StateRead["kind"],
  call: Parameters<typeof encodeFunctionData<typeof stateAbi>>[0]
): StateRead => ({ callData: encodeFunctionData(call), kind, target })

/** The views a scope takes, in the one order every chain is read in. */
const planStateRead = (
  account: Address,
  scope: SliceWalletAccountChangeScope
): StateRead[] => {
  const {
    scopedCallPolicy,
    timelockPolicy,
    webAuthnSigner,
    weightedEcdsaSigner,
    weightedValidator
  } = sliceWalletKernelAddresses
  const ids = (permissionIds: readonly Hex[]) =>
    new Set(permissionIds.map((permissionId) => permissionId.toLowerCase()))
  const recovery = ids(scope.recoveryPermissionIds)
  const device = ids(scope.devicePermissionIds)
  const installNonceKeys = scope.installNonceKeys ?? []
  return [
    read(account, { type: "root" }, { abi: stateAbi, functionName: "root" }),
    read(
      account,
      { type: "rootValidation" },
      {
        abi: stateAbi,
        args: [rootValidatorValidationId],
        functionName: "validationInfo"
      }
    ),
    read(
      weightedValidator,
      { type: "rootOwner" },
      { abi: stateAbi, args: [account], functionName: "soleOwner" }
    ),
    read(
      weightedValidator,
      { type: "rootConfiguration" },
      { abi: stateAbi, args: [account], functionName: "configurationHash" }
    ),
    ...scope.keys.map((key) =>
      read(
        kernelEntryPoint.address,
        { key, type: "nonce" },
        { abi: stateAbi, args: [account, key], functionName: "getNonce" }
      )
    ),
    ...scope.permissionIds.flatMap((permissionId) => {
      const id = policyId(permissionId)
      const module = (
        target: Address,
        functionName:
          | "configurationEpoch"
          | "configuredEntryPoint"
          | "currentEpoch"
          | "status"
          | "timelockConfig"
          | "weightedStorage",
        kind: StateRead["kind"] = { type: "module", permissionId }
      ) =>
        read(target, kind, {
          abi: stateAbi,
          args: [id, account],
          functionName
        })
      return [
        read(
          account,
          { permissionId, type: "validation" },
          {
            abi: stateAbi,
            args: [getKernelPermissionValidationId(permissionId)],
            functionName: "validationInfo"
          }
        ),
        // What its signer and policies keep. A recovery's signer is the
        // guardians' and keeps no passkey; a device's policy is DevicePolicy,
        // which keeps nothing. A permission no install here tells apart has
        // both read.
        ...(recovery.has(permissionId.toLowerCase())
          ? []
          : [
              {
                callData: encodeFunctionData({
                  abi: sliceWalletWebAuthnSignerAbi,
                  args: [id, account],
                  functionName: "webAuthnSignerStorage"
                }),
                kind: { permissionId, type: "deviceKey" },
                target: webAuthnSigner
              } satisfies StateRead
            ]),
        ...(device.has(permissionId.toLowerCase())
          ? []
          : [
              module(weightedEcdsaSigner, "weightedStorage"),
              module(weightedEcdsaSigner, "configurationEpoch", {
                type: "signerEpoch"
              }),
              module(timelockPolicy, "timelockConfig", {
                permissionId,
                type: "timelock"
              }),
              module(timelockPolicy, "currentEpoch", {
                permissionId,
                type: "timelockEpoch"
              }),
              module(timelockPolicy, "configuredEntryPoint"),
              module(scopedCallPolicy, "status")
            ])
      ]
    }),
    ...scope.guardians.map(({ guardian, permissionId }) =>
      read(
        weightedEcdsaSigner,
        { type: "module", permissionId },
        {
          abi: stateAbi,
          args: [guardian, policyId(permissionId), account],
          functionName: "guardian"
        }
      )
    ),
    ...scope.proposals.map(({ callData, nonce, permissionId }) =>
      read(
        timelockPolicy,
        { callData, nonce, permissionId, type: "proposal" },
        {
          abi: stateAbi,
          args: [
            // TimelockPolicy's key of the operation a proposal names.
            keccak256(
              encodeAbiParameters(
                [{ type: "address" }, { type: "bytes32" }, { type: "uint256" }],
                [account, keccak256(callData), nonce]
              )
            ),
            policyId(permissionId),
            account
          ],
          functionName: "proposals"
        }
      )
    ),
    // Kernel's install nonces, last: a scope without them reads as before.
    ...(installNonceKeys.length === 0
      ? []
      : [
          read(
            account,
            { type: "installNonceFloor" },
            { abi: stateAbi, functionName: "validNonceFrom" }
          ),
          ...installNonceKeys.map((key) =>
            read(
              account,
              { key, type: "installNonce" },
              { abi: stateAbi, args: [key], functionName: "nonce" }
            )
          )
        ]),
    // What the account holds to pay its own operations: never in the digest.
    read(
      sliceWalletSimulationMulticall,
      { type: "balance" },
      { abi: stateAbi, args: [account], functionName: "getEthBalance" }
    ),
    read(
      kernelEntryPoint.address,
      { type: "deposit" },
      { abi: stateAbi, args: [account], functionName: "balanceOf" }
    )
  ]
}

const toKey = (data: Hex): SliceWalletAccountStateKey | null => {
  const [x, y] = decodeAbiParameters(
    [{ type: "uint256" }, { type: "uint256" }],
    data
  )
  return x === 0n && y === 0n ? null : { x, y }
}

/**
 * One account's state read as a single call: Multicall3's `aggregate3` of
 * every view its scope takes, each allowed to fail so one answer never hides
 * the others, and how to read the answer back. The same call serves a chain
 * as it is (`eth_call`) and as a simulation leaves it.
 */
export const encodeSliceWalletAccountStateRead = ({
  account,
  scope
}: {
  account: Address
  scope: SliceWalletAccountChangeScope
}) => {
  const reads = planStateRead(account, scope)
  if (reads.length > sliceWalletAccountStateReadLimit)
    throw new SliceWalletAccountStateScopeError(
      `The account's state takes ${reads.length} reads, more than the ${sliceWalletAccountStateReadLimit} one request holds.`
    )
  const data = encodeFunctionData({
    abi: multicall3Abi,
    args: [
      reads.map(({ callData, target }) => ({
        allowFailure: true,
        callData,
        target
      }))
    ],
    functionName: "aggregate3"
  })
  const layout = keccak256(data)
  return {
    data,
    /**
     * The state an answer holds. Fails closed
     * (`SliceWalletAccountStateError`): every view must have answered, the
     * account's own all with code or all without.
     */
    decode: ({
      chainId,
      returnData
    }: {
      chainId: number
      returnData: Hex
    }): SliceWalletAccountState => {
      const fail = (message: string): never => {
        throw new SliceWalletAccountStateError(message, chainId)
      }
      let results: readonly { returnData: Hex; success: boolean }[]
      try {
        results = decodeFunctionResult({
          abi: multicall3Abi,
          data: returnData,
          functionName: "aggregate3"
        })
      } catch {
        return fail("The chain didn't answer the account's state read.")
      }
      if (results.length !== reads.length)
        return fail("The chain answered another read than the account's.")
      const rootAnswer = results[0]
      const deployed =
        rootAnswer?.success === true && size(rootAnswer.returnData) > 0
      const nonces = new Map<bigint, bigint>()
      const installNonces = new Map<bigint, bigint>()
      const funds = { balance: 0n, deposit: 0n }
      let installNonceFloor: bigint | null = null
      const pendingProposals: SliceWalletAccountState["pendingProposals"][number][] =
        []
      const permissions = new Map<
        string,
        {
          installed: boolean
          policies: readonly Address[]
          publicKey: SliceWalletAccountStateKey | null
          signer: Address
        }
      >()
      const root: SliceWalletAccountState["root"] = {
        configuration: zeroHash,
        owner: null,
        validationId: null
      }
      /** Each permission's timelock, as read: installed, and its epoch. */
      const timelocks = new Map<
        string,
        { epoch?: bigint; installed?: boolean }
      >()
      const timelock = (permissionId: Hex) => {
        const id = permissionId.toLowerCase()
        const known = timelocks.get(id) ?? {}
        timelocks.set(id, known)
        return known
      }
      // The digest compares current managed security configuration. The layout comes first,
      // so states read through different scopes never compare. Then, in the
      // layout's order: the root and its key; each permission's signer and
      // policies and what those modules keep for it; each guardian; and
      // each proposal as a single answer, whether it can still run here
      // (see `proposal` below). Two chains with one digest take the same
      // fresh owner changes next, whatever each went through to get there.
      // Sequences and module epochs are authorization context, not configuration.
      // Reusing signed operations still checks their actual nonce and simulates
      // every signature against the chain's current modules and epochs.
      // Kernel exposes no selector-grant view: exact operation simulation checks
      // selector admission; this digest does not enumerate arbitrary grants.
      const parts: Hex[] = [layout]
      for (const [index, { kind, target }] of reads.entries()) {
        const answer = results[index]
        if (answer === undefined || !answer.success)
          return fail(`A view of the account's state failed (${kind.type}).`)
        const data = answer.returnData
        if (isAddressEqual(target, account)) {
          // An account without code answers nothing, to every view.
          if (deployed !== size(data) > 0)
            return fail("The account answered only some of its views.")
        } else if (size(data) === 0) {
          // EntryPoint is on every chain. A module may be missing where the
          // account is too (a chain Slice's modules aren't on yet): it then
          // keeps nothing of the account, which is what is recorded.
          if (deployed || kind.type === "nonce")
            return fail(`A contract didn't answer (${kind.type}).`)
          parts.push("0x")
          continue
        }
        try {
          switch (kind.type) {
            case "balance":
              funds.balance = hexToBigInt(data)
              continue
            case "deposit":
              funds.deposit = hexToBigInt(data)
              continue
            case "nonce": {
              const { key, sequence } = splitKernelNonce(hexToBigInt(data))
              if (size(data) !== 32 || key !== kind.key)
                return fail("EntryPoint answered another key's nonce.")
              nonces.set(kind.key, sequence)
              // Compared on their own, never through the digest.
              continue
            }
            case "installNonceFloor":
              // An account without code holds no floor and no install nonce.
              installNonceFloor = deployed
                ? decodeFunctionResult({
                    abi: stateAbi,
                    data,
                    functionName: "validNonceFrom"
                  })
                : 0n
              continue
            case "installNonce": {
              if (!deployed) {
                installNonces.set(kind.key, 0n)
                continue
              }
              const { key, sequence } = splitKernelNonce(hexToBigInt(data))
              if (size(data) !== 32 || key !== kind.key)
                return fail("The account answered another key's nonce.")
              // Markers and approvals are read on their own, as nonces are.
              installNonces.set(kind.key, sequence)
              continue
            }
            case "root":
              if (deployed) root.validationId = slice(data, 0, 21)
              break
            case "rootOwner":
              root.owner = getSliceWalletRootSoleOwner(
                decodeFunctionResult({
                  abi: stateAbi,
                  args: [account],
                  data,
                  functionName: "soleOwner"
                })
              )
              break
            case "rootConfiguration":
              // Configuration, not authorization context: chains holding
              // one hash share root approvals, and the digest says so.
              root.configuration = decodeFunctionResult({
                abi: stateAbi,
                args: [account],
                data,
                functionName: "configurationHash"
              })
              break
            case "validation": {
              const info = deployed
                ? decodeFunctionResult({
                    abi: stateAbi,
                    data,
                    functionName: "validationInfo"
                  })
                : null
              permissions.set(kind.permissionId.toLowerCase(), {
                installed: info?.installed ?? false,
                policies: info?.policies ?? [],
                publicKey:
                  permissions.get(kind.permissionId.toLowerCase())?.publicKey ??
                  null,
                signer:
                  info?.signer ?? "0x0000000000000000000000000000000000000000"
              })
              if (info !== null) {
                // A reinstall can restore the same permission with another
                // selector generation. Compare its actual module configuration.
                parts.push(
                  info.installed
                    ? encodeFunctionResult({
                        abi: stateAbi,
                        functionName: "validationInfo",
                        result: { ...info, nonce: 0 }
                      })
                    : "0x"
                )
                continue
              }
              break
            }
            case "rootValidation": {
              if (!deployed) break
              const info = decodeFunctionResult({
                abi: stateAbi,
                data,
                functionName: "validationInfo"
              })
              parts.push(
                encodeFunctionResult({
                  abi: stateAbi,
                  functionName: "validationInfo",
                  result: { ...info, nonce: 0 }
                })
              )
              continue
            }
            case "deviceKey": {
              const permission = permissions.get(
                kind.permissionId.toLowerCase()
              )
              if (permission !== undefined) permission.publicKey = toKey(data)
              break
            }
            case "timelock":
              timelock(kind.permissionId).installed = decodeFunctionResult({
                abi: stateAbi,
                data,
                functionName: "timelockConfig"
              })[3]
              break
            case "timelockEpoch":
              timelock(kind.permissionId).epoch = decodeFunctionResult({
                abi: stateAbi,
                data,
                functionName: "currentEpoch"
              })
              continue
            case "signerEpoch":
              // Decode before omitting it so malformed chain answers still fail.
              decodeFunctionResult({
                abi: stateAbi,
                data,
                functionName: "configurationEpoch"
              })
              continue
            case "proposal": {
              // A proposal counts for one thing: whether its operation can
              // still validate on this chain. TimelockPolicy takes it only
              // while all of these hold, and so does this:
              //
              // - it is pending (not unknown, executed or cancelled);
              // - it was made under the timelock as it is installed now
              //   (its epoch is the current one: a reinstall retires every
              //   earlier proposal, and an uninstalled timelock takes none);
              // - EntryPoint hasn't moved past its nonce (a burn retires
              //   it), when its key is one this read covers.
              //
              // Everything else is one answer, "it can't run": stopped on
              // this chain and never proposed on that one, executed here
              // and burned there. Those chains differ in what happened to
              // the proposal, not in what any operation can still do, so
              // they read the same. A proposal that can run on one chain
              // and not on another is a difference, and reads as one.
              //
              // Left out on purpose:
              // - Its window (validAfter, validUntil). Each chain set it by
              //   its own clock when it ran the proposal, so it is never
              //   the same twice, and a window that ran out is told by a
              //   clock, not by anything an operation changes.
              // - Whether the timelock still keeps a record of a proposal
              //   that can't run. Where it does it refuses that same
              //   proposal again; the same calls under another nonce are
              //   taken on every chain, so neither chain allows more than
              //   the other.
              const [status, , , epoch] = decodeFunctionResult({
                abi: stateAbi,
                data,
                functionName: "proposals"
              })
              // TimelockPolicy cancels a pending proposal for the account
              // while its configuration stands, whatever Kernel holds.
              if (
                status === timelockProposalPending &&
                timelock(kind.permissionId).installed === true
              )
                pendingProposals.push({
                  callData: kind.callData,
                  nonce: kind.nonce,
                  permissionId: kind.permissionId
                })
              if (
                permissions.get(kind.permissionId.toLowerCase())?.installed ===
                false
              ) {
                parts.push("0x")
                continue
              }
              const { epoch: current, installed } = timelock(kind.permissionId)
              if (current === undefined || installed === undefined) {
                // Its timelock wasn't read (a permission every install
                // here gives a passkey): the record as it is.
                parts.push(
                  encodeAbiParameters(
                    [{ type: "uint8" }, { type: "uint256" }],
                    [status, epoch]
                  )
                )
                continue
              }
              const { key, sequence } = splitKernelNonce(kind.nonce)
              const stands = nonces.get(key)
              parts.push(
                status === timelockProposalPending &&
                  installed &&
                  epoch === current &&
                  (stands === undefined || stands <= sequence)
                  ? "0x01"
                  : "0x00"
              )
              continue
            }
            default:
              break
          }
        } catch (error) {
          if (error instanceof SliceWalletAccountStateError) throw error
          return fail(
            `A view of the account's state is unreadable (${kind.type}).`
          )
        }
        // What a module still keeps for a permission Kernel no longer holds
        // gives no authority over the account: Kernel removes the
        // permission before it asks the module to clear its storage, and
        // goes on when that call fails. Two chains without the permission
        // are in the same settings whatever the module kept, so its storage
        // is left out of the digest.
        parts.push(
          "permissionId" in kind &&
            permissions.get(kind.permissionId.toLowerCase())?.installed ===
              false
            ? "0x"
            : (data.toLowerCase() as Hex)
        )
      }
      return {
        chainId,
        deployed,
        digest: keccak256(encodeAbiParameters([{ type: "bytes[]" }], [parts])),
        funds,
        installNonceFloor,
        installNonces,
        nonces,
        pendingProposals,
        permissions,
        root
      }
    },
    to: sliceWalletSimulationMulticall as Address
  }
}

/**
 * What `readSliceWalletAccountState` reads of an account without code,
 * known without a read: nothing installed, no root, every sequence and
 * install nonce of the scope at 0 under no raised floor, and no proposal it
 * can run (a proposal runs only under a timelock the account installed).
 * Its digest is left out: it depends on which of Slice's modules the chain
 * has, which only a read tells.
 */
export const getSliceWalletAccountStateWithoutCode = ({
  chainId,
  scope
}: {
  chainId: number
  scope: SliceWalletAccountChangeScope
}): SliceWalletAccountStateWithoutDigest => {
  const installNonceKeys = scope.installNonceKeys ?? []
  return {
    chainId,
    deployed: false,
    installNonceFloor: installNonceKeys.length === 0 ? null : 0n,
    installNonces: new Map(installNonceKeys.map((key) => [key, 0n])),
    nonces: new Map(scope.keys.map((key) => [key, 0n])),
    pendingProposals: [],
    permissions: new Map(
      scope.permissionIds.map((permissionId) => [
        permissionId.toLowerCase(),
        {
          installed: false,
          policies: [],
          publicKey: null,
          signer: zeroAddress
        }
      ])
    ),
    root: { configuration: zeroHash, owner: null, validationId: null }
  }
}

/**
 * Reads an account's state on one chain with a single `eth_call`, at
 * `blockNumber` when given (a state as a block left it) and the chain's
 * head otherwise: every sequence and the digest from the same block. This
 * is all an account change reads of a chain to tell where it stands; no
 * log is scanned. What it can't tell: an operation on a key outside
 * `scope` (`getSliceWalletAccountChangeScope`).
 */
export const readSliceWalletAccountState = async ({
  account,
  blockNumber,
  chainId,
  client,
  scope
}: {
  account: Address
  blockNumber?: bigint
  chainId: number
  client: SliceWalletPublicClient
  scope: SliceWalletAccountChangeScope
}): Promise<SliceWalletAccountState> => {
  const { data, decode, to } = encodeSliceWalletAccountStateRead({
    account,
    scope
  })
  const returnData = await client.request({
    method: "eth_call",
    params: [
      { data, to },
      blockNumber === undefined ? "latest" : numberToHex(blockNumber)
    ]
  })
  return decode({ chainId, returnData })
}

/**
 * Where a state's sequences stand against a reference's, key by key:
 * `equal`; `behind` when none is past it; `ahead` when none is short of it;
 * `forked` when some are past and some short. With `covers`, over the keys
 * it takes alone.
 */
export const compareSliceWalletAccountNonces = (
  state: Pick<SliceWalletAccountState, "nonces">,
  reference: Pick<SliceWalletAccountState, "nonces">,
  covers: (key: bigint) => boolean = () => true
) => {
  let behind = false
  let ahead = false
  for (const key of new Set([
    ...state.nonces.keys(),
    ...reference.nonces.keys()
  ])) {
    if (!covers(key)) continue
    const own = state.nonces.get(key)
    const other = reference.nonces.get(key)
    // A key only one of them read can't be compared.
    if (own === undefined || other === undefined) return "forked" as const
    if (own < other) behind = true
    if (own > other) ahead = true
  }
  return behind && ahead
    ? ("forked" as const)
    : behind
      ? ("behind" as const)
      : ahead
        ? ("ahead" as const)
        : ("equal" as const)
}

/** Exact snapshot comparison; configuration alignment alone compares digests. */
export const isSameSliceWalletAccountState = (
  left: Pick<SliceWalletAccountState, "digest" | "nonces">,
  right: Pick<SliceWalletAccountState, "digest" | "nonces">
) =>
  left.digest === right.digest &&
  compareSliceWalletAccountNonces(left, right) === "equal"
