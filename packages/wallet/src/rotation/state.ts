import {
  iEntryPointAbi,
  scopedCallPolicyAbi,
  timelockPolicyAbi,
  weightedSignerAbi,
  weightedValidatorAbi
} from "@slicekit/abi/wallet"
import {
  type Abi,
  type Address,
  type ContractFunctionName,
  decodeAbiParameters,
  decodeFunctionData,
  decodeFunctionResult,
  type EncodeFunctionDataParameters,
  encodeAbiParameters,
  encodeFunctionData,
  encodeFunctionResult,
  getAddress,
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
  getKernelPermissionNonceKey,
  getKernelPermissionValidationId,
  getKernelValidatorValidationId,
  kernelEntryPoint,
  kernelFactoryAbi,
  kernelModuleType,
  kernelValidationManagementAbi,
  kernelValidatorLifecycleAbi,
  splitKernelNonce
} from "../protocol/kernel"
import { decodeSliceWalletRecoveryGuardians } from "../protocol/recovery"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import { readSliceWalletRootInstallData } from "../protocol/weightedRoot"
import type { SliceWalletPublicClient } from "../types/account"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountCreation,
  SliceWalletAccountState,
  SliceWalletAccountStateWithoutDigest,
  SliceWalletRotationEntry
} from "../types/rotation"
import {
  getSliceWalletChangeInstallKeys,
  getSliceWalletCreationInstallKeys
} from "./installs"
import {
  getSliceWalletRotationEntryBurns,
  isSliceWalletChangeCallData
} from "./operation"

/**
 * The views one state read calls on the account, Kernel v4's (c960b42). Each
 * module's own record of it (WeightedValidator, WeightedSigner,
 * TimelockPolicy and ScopedCallPolicy as Slice deploys them), EntryPoint's
 * and Multicall3's are read through their own ABIs.
 */
const kernelStateAbi = parseAbi([
  "function nonce(uint192 key) view returns (uint256)",
  "function root() view returns (bytes21)",
  "function validNonceFrom() view returns (uint64)",
  "function validationInfo(bytes21 vId) view returns ((uint32 nonce, bool installed, address scopedExecutionHook, address signer, address[] policies))"
])

/** TimelockPolicy's `ProposalStatus.Pending`. */
const timelockProposalPending = 1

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
 * it: its creation, the signed changes known for it, and any owner or
 * permission named besides (the acting passkey's own).
 *
 * - Keys: both rotation keys, every key the creation or a change installs
 *   (read strictly: `getSliceWalletChangeInstallKeys` throws for a change
 *   it can't account for), every change's own, every key one burns and the
 *   key of every proposal read (its recovery request's own).
 * - Owners: the root's owners the creation installs, and every owner a
 *   change installs, adds or removes.
 * - Permissions: those keys', and any a change removes.
 * - Guardians: each recovery's, as its install names them.
 * - Proposals: those a change proposes, cancels or executes.
 *
 * Without a scan this is all a reader can know: an operation on a key no
 * entry here names goes unseen, and so does an owner nothing here names,
 * though the root's total weight tells that one is held. Without `creation`
 * (nothing at hand tells how the account was created), that includes what
 * it was created with: a recovery set then is unread until a change names
 * it.
 */
export const getSliceWalletAccountChangeScope = ({
  account,
  creation,
  entries = [],
  owners: namedOwners = [],
  permissionIds = []
}: {
  account: Address
  creation?: SliceWalletAccountCreation
  entries?: readonly Pick<SliceWalletRotationEntry, "callData" | "nonce">[]
  /** Owner ids (`getSliceWalletP256SignerId`) to read besides. */
  owners?: readonly Address[]
  permissionIds?: readonly Hex[]
}): SliceWalletAccountChangeScope => {
  if (creation !== undefined && !isAddressEqual(creation.account, account))
    throw new Error("The creation is another account's.")
  const keys = new Set<bigint>([
    sliceWalletChainRotationNonceKey,
    sliceWalletReplayableRotationNonceKey
  ])
  const owners = new Set<string>(
    namedOwners.map((owner) => owner.toLowerCase())
  )
  const permissions = new Set<string>()
  const guardians = new Map<string, { guardian: Address; permissionId: Hex }>()
  const proposals = new Map<
    string,
    { callData: Hex; nonce: bigint; permissionId: Hex }
  >()

  const addPermission = (permissionId: Hex) => {
    const id = permissionId.toLowerCase() as Hex
    if (size(id) !== 4) return
    permissions.add(id)
    keys.add(
      getKernelPermissionNonceKey({ permissionId: id, replayable: true })
    )
  }
  const addKey = (key: bigint) => {
    keys.add(key)
    const { permissionId } = decodeKernelNonce(key << 64n)
    if (permissionId !== undefined) addPermission(permissionId)
  }
  const addRootInstall = (data: Hex) => {
    for (const owner of readSliceWalletRootInstallData(data)?.owners ?? [])
      owners.add(owner.toLowerCase())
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
        moduleType === kernelModuleType.validator &&
        isAddressEqual(module, sliceWalletKernelAddresses.weightedValidator)
      ) {
        addRootInstall(moduleData)
        continue
      }
      if (
        (moduleType !== kernelModuleType.signer &&
          moduleType !== kernelModuleType.policy) ||
        size(internalData) < 4
      )
        continue
      const permissionId = slice(internalData, 0, 4)
      addPermission(permissionId)
      if (
        moduleType !== kernelModuleType.signer ||
        !isAddressEqual(module, sliceWalletKernelAddresses.weightedSigner) ||
        size(moduleData) <= 32
      )
        continue
      // The guardians its install names. An install that names them in
      // another form still has its total weight, threshold and first
      // guardian read.
      try {
        for (const { address } of decodeSliceWalletRecoveryGuardians(
          slice(moduleData, 32)
        ).recoveryGuardians.guardians)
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
  /** The owners a call on the root validator installs, adds or removes. */
  const addRootCall = (data: Hex) => {
    try {
      const owned = decodeFunctionData({ abi: weightedValidatorAbi, data })
      if (
        owned.functionName === "addOwner" ||
        owned.functionName === "removeOwner"
      ) {
        owners.add(owned.args[0].toLowerCase())
        return
      }
    } catch {
      // Not an owner change.
    }
    try {
      const lifecycle = decodeFunctionData({
        abi: kernelValidatorLifecycleAbi,
        data
      })
      if (lifecycle.functionName === "onInstall")
        addRootInstall(lifecycle.args[0])
    } catch {
      // Neither: nothing of the root's owners.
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
      if (
        isAddressEqual(call.to, sliceWalletKernelAddresses.weightedValidator)
      ) {
        addRootCall(data)
        continue
      }
      if (!isAddressEqual(call.to, sliceWalletKernelAddresses.timelockPolicy))
        continue
      try {
        const decoded = decodeFunctionData({ abi: timelockPolicyAbi, data })
        if (decoded.functionName === "createProposal") {
          const [id, callData, nonce] = decoded.args
          proposes = true
          addProposal({ callData, nonce, permissionId: slice(id, 0, 4) })
        } else if (decoded.functionName === "cancelProposal") {
          const [id, , callData, nonce] = decoded.args
          addProposal({ callData, nonce, permissionId: slice(id, 0, 4) })
        }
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

  const scope: SliceWalletAccountChangeScope = {
    guardians: [...guardians.entries()]
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(([, guardian]) => guardian),
    keys: [...keys].sort((left, right) =>
      left < right ? -1 : left > right ? 1 : 0
    ),
    owners: [...owners].sort() as Address[],
    permissionIds: [...permissions].sort() as Hex[],
    proposals: [...proposals.entries()]
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(([, proposal]) => proposal)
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
    | { type: "rootConfiguration" }
    | { type: "rootInstallHash" }
    | { type: "rootStorage" }
    | { type: "rootOwner"; owner: Address }
    | { type: "validation"; permissionId: Hex }
    | { type: "timelock"; permissionId: Hex }
    | { type: "timelockEpoch"; permissionId: Hex }
    | { type: "module"; permissionId: Hex }
    | { type: "proposal"; callData: Hex; nonce: bigint; permissionId: Hex }
    | { type: "balance" }
    | { type: "deposit" }
  target: Address
}

const read = <
  const abi extends Abi,
  functionName extends ContractFunctionName<abi>
>(
  target: Address,
  kind: StateRead["kind"],
  call: EncodeFunctionDataParameters<abi, functionName>
): StateRead => ({
  callData: encodeFunctionData(call as EncodeFunctionDataParameters),
  kind,
  target
})

/** The views a scope takes, in the one order every chain is read in. */
const planStateRead = (
  account: Address,
  scope: SliceWalletAccountChangeScope
): StateRead[] => {
  const {
    scopedCallPolicy,
    timelockPolicy,
    weightedSigner,
    weightedValidator
  } = sliceWalletKernelAddresses
  const installNonceKeys = scope.installNonceKeys ?? []
  return [
    read(
      account,
      { type: "root" },
      { abi: kernelStateAbi, functionName: "root" }
    ),
    read(
      account,
      { type: "rootValidation" },
      {
        abi: kernelStateAbi,
        args: [rootValidatorValidationId],
        functionName: "validationInfo"
      }
    ),
    read(
      weightedValidator,
      { type: "rootConfiguration" },
      {
        abi: weightedValidatorAbi,
        args: [account],
        functionName: "configurationHash"
      }
    ),
    read(
      weightedValidator,
      { type: "rootInstallHash" },
      {
        abi: weightedValidatorAbi,
        args: [account],
        functionName: "installHash"
      }
    ),
    read(
      weightedValidator,
      { type: "rootStorage" },
      {
        abi: weightedValidatorAbi,
        args: [account],
        functionName: "weightedStorage"
      }
    ),
    ...scope.owners.map((owner) =>
      read(
        weightedValidator,
        { owner, type: "rootOwner" },
        {
          abi: weightedValidatorAbi,
          args: [owner, account],
          functionName: "owners"
        }
      )
    ),
    ...scope.keys.map((key) =>
      read(
        kernelEntryPoint.address,
        { key, type: "nonce" },
        { abi: iEntryPointAbi, args: [account, key], functionName: "getNonce" }
      )
    ),
    ...scope.permissionIds.flatMap((permissionId) => {
      const id = policyId(permissionId)
      const args = [id, account] as const
      return [
        read(
          account,
          { permissionId, type: "validation" },
          {
            abi: kernelStateAbi,
            args: [getKernelPermissionValidationId(permissionId)],
            functionName: "validationInfo"
          }
        ),
        // What a recovery's signer and policies keep.
        read(
          weightedSigner,
          { type: "module", permissionId },
          { abi: weightedSignerAbi, args, functionName: "weightedStorage" }
        ),
        read(
          timelockPolicy,
          { permissionId, type: "timelock" },
          { abi: timelockPolicyAbi, args, functionName: "timelockConfig" }
        ),
        read(
          timelockPolicy,
          { permissionId, type: "timelockEpoch" },
          { abi: timelockPolicyAbi, args, functionName: "currentEpoch" }
        ),
        read(
          timelockPolicy,
          { type: "module", permissionId },
          {
            abi: timelockPolicyAbi,
            args,
            functionName: "configuredEntryPoint"
          }
        ),
        read(
          scopedCallPolicy,
          { type: "module", permissionId },
          { abi: scopedCallPolicyAbi, args, functionName: "status" }
        )
      ]
    }),
    ...scope.guardians.map(({ guardian, permissionId }) =>
      read(
        weightedSigner,
        { type: "module", permissionId },
        {
          abi: weightedSignerAbi,
          args: [guardian, policyId(permissionId), account],
          functionName: "signers"
        }
      )
    ),
    ...scope.proposals.map(({ callData, nonce, permissionId }) =>
      read(
        timelockPolicy,
        { callData, nonce, permissionId, type: "proposal" },
        {
          abi: timelockPolicyAbi,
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
            { abi: kernelStateAbi, functionName: "validNonceFrom" }
          ),
          ...installNonceKeys.map((key) =>
            read(
              account,
              { key, type: "installNonce" },
              { abi: kernelStateAbi, args: [key], functionName: "nonce" }
            )
          )
        ]),
    // What the account holds to pay its own operations: never in the digest.
    read(
      sliceWalletSimulationMulticall,
      { type: "balance" },
      { abi: multicall3Abi, args: [account], functionName: "getEthBalance" }
    ),
    read(
      kernelEntryPoint.address,
      { type: "deposit" },
      { abi: iEntryPointAbi, args: [account], functionName: "balanceOf" }
    )
  ]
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
        { installed: boolean; policies: readonly Address[]; signer: Address }
      >()
      const root = {
        configuration: zeroHash as Hex,
        installHash: zeroHash as Hex,
        owners: [] as Address[],
        removed: [] as Address[],
        threshold: 0,
        totalWeight: 0,
        validationId: null as Hex | null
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
                    abi: kernelStateAbi,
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
            case "rootOwner": {
              const [weight, , removed] = decodeFunctionResult({
                abi: weightedValidatorAbi,
                args: [kind.owner, account],
                data,
                functionName: "owners"
              })
              if (weight > 0) root.owners.push(getAddress(kind.owner))
              if (removed) root.removed.push(getAddress(kind.owner))
              break
            }
            case "rootConfiguration":
              // The root's state: chains that applied the same owner changes
              // in the same order hold the same one, and the digest says so.
              root.configuration = decodeFunctionResult({
                abi: weightedValidatorAbi,
                args: [account],
                data,
                functionName: "configurationHash"
              })
              break
            case "rootInstallHash":
              // What every approval binds: chains holding one install hash
              // share root approvals.
              root.installHash = decodeFunctionResult({
                abi: weightedValidatorAbi,
                args: [account],
                data,
                functionName: "installHash"
              })
              break
            case "rootStorage": {
              const [totalWeight, threshold] = decodeFunctionResult({
                abi: weightedValidatorAbi,
                args: [account],
                data,
                functionName: "weightedStorage"
              })
              root.threshold = threshold
              root.totalWeight = totalWeight
              break
            }
            case "validation": {
              const info = deployed
                ? decodeFunctionResult({
                    abi: kernelStateAbi,
                    data,
                    functionName: "validationInfo"
                  })
                : null
              permissions.set(kind.permissionId.toLowerCase(), {
                installed: info?.installed ?? false,
                policies: info?.policies ?? [],
                signer: info?.signer ?? zeroAddress
              })
              if (info !== null) {
                // A reinstall can restore the same permission with another
                // selector generation. Compare its actual module configuration.
                parts.push(
                  info.installed
                    ? encodeFunctionResult({
                        abi: kernelStateAbi,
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
                abi: kernelStateAbi,
                data,
                functionName: "validationInfo"
              })
              parts.push(
                encodeFunctionResult({
                  abi: kernelStateAbi,
                  functionName: "validationInfo",
                  result: { ...info, nonce: 0 }
                })
              )
              continue
            }
            case "timelock":
              timelock(kind.permissionId).installed = decodeFunctionResult({
                abi: timelockPolicyAbi,
                data,
                functionName: "timelockConfig"
              })[3]
              break
            case "timelockEpoch":
              timelock(kind.permissionId).epoch = decodeFunctionResult({
                abi: timelockPolicyAbi,
                data,
                functionName: "currentEpoch"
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
                abi: timelockPolicyAbi,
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
        { installed: false, policies: [], signer: zeroAddress }
      ])
    ),
    root: {
      configuration: zeroHash,
      installHash: zeroHash,
      owners: [],
      removed: [],
      threshold: 0,
      totalWeight: 0,
      validationId: null
    }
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
