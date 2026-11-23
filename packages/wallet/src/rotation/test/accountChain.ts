import {
  iEntryPointAbi,
  scopedCallPolicyAbi,
  timelockPolicyAbi,
  weightedSignerAbi,
  weightedValidatorAbi
} from "@slicekit/abi/wallet"
import {
  type Address,
  concat,
  createPublicClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  getAbiItem,
  type Hex,
  isAddressEqual,
  keccak256,
  multicall3Abi,
  numberToHex,
  pad,
  parseAbi,
  size,
  slice,
  toHex,
  zeroAddress,
  zeroHash
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  getUserOperationHash
} from "viem/account-abstraction"
import { decodeKernelCalls, encodeKernelCalls } from "../../kernel/execution"
import {
  sliceWalletKernelAddresses,
  sliceWalletSimulationMulticall
} from "../../protocol/constants"
import {
  decodeKernelNonce,
  encodeKernelPermissionSignature,
  getKernelChainAgnosticUserOperationHash,
  getKernelPermissionValidationId,
  isKernelReplayableValidationMode,
  kernelEntryPoint,
  kernelFactoryAbi,
  kernelModuleType,
  kernelValidationManagementAbi,
  kernelValidationType,
  kernelValidatorLifecycleAbi,
  splitKernelNonce
} from "../../protocol/kernel"
import { getSliceWalletP256SignerId } from "../../protocol/p256Server"
import type { SliceWalletAccountTargetUserOperation } from "../../protocol/types/accountTarget"
import {
  getSliceWalletRootOperationsApprovalHash,
  getSliceWalletRootOperationsRoot,
  readSliceWalletRootOperationsSignature
} from "../../protocol/weightedOperations"
import {
  getSliceWalletRootOperationApprovalHash,
  getSliceWalletRootProposalHash
} from "../../protocol/weightedRoot"
import { parseJsonRpcPayload } from "../../rpc/readPayload"
import type { SliceWalletPublicClient } from "../../types/account"
import type {
  SliceWalletAccountCreation,
  SliceWalletRotationPayer
} from "../../types/rotation"
import { SliceWalletRotationUnfundedError } from "../errors"
import { getSliceWalletReplayableEntryPointHash } from "../operation"

/**
 * The views a state read calls, and the root's storage, as the contracts
 * declare them: the account's as Kernel v4 (c960b42) does, written apart
 * from the reader's own, and every other from its contract's ABI.
 */
const viewAbi = [
  ...parseAbi([
    "function nonce(uint192 key) view returns (uint256)",
    "function root() view returns (bytes21)",
    "function validNonceFrom() view returns (uint64)",
    "function validationInfo(bytes21 vId) view returns ((uint32 nonce, bool installed, address scopedExecutionHook, address signer, address[] policies))"
  ]),
  getAbiItem({ abi: iEntryPointAbi, name: "balanceOf" }),
  getAbiItem({ abi: multicall3Abi, name: "getEthBalance" }),
  getAbiItem({ abi: iEntryPointAbi, name: "getNonce" }),
  getAbiItem({ abi: weightedValidatorAbi, name: "weightedStorage" }),
  getAbiItem({ abi: weightedValidatorAbi, name: "owners" }),
  getAbiItem({ abi: weightedValidatorAbi, name: "installHash" }),
  getAbiItem({ abi: weightedValidatorAbi, name: "configurationHash" }),
  getAbiItem({ abi: weightedSignerAbi, name: "weightedStorage" }),
  getAbiItem({ abi: weightedSignerAbi, name: "signers" }),
  getAbiItem({ abi: weightedSignerAbi, name: "configurationHash" }),
  getAbiItem({ abi: timelockPolicyAbi, name: "timelockConfig" }),
  getAbiItem({ abi: timelockPolicyAbi, name: "currentEpoch" }),
  getAbiItem({ abi: timelockPolicyAbi, name: "configuredEntryPoint" }),
  getAbiItem({ abi: timelockPolicyAbi, name: "proposals" }),
  getAbiItem({ abi: scopedCallPolicyAbi, name: "status" })
] as const
const timelockAbi = [
  getAbiItem({ abi: timelockPolicyAbi, name: "createProposal" }),
  getAbiItem({ abi: timelockPolicyAbi, name: "cancelProposal" })
] as const

type Key = { x: bigint; y: bigint }
type Validation = {
  installed: boolean
  nonce: number
  policies: Address[]
  signer: Address
}
type Install = {
  internalData: Hex
  module: Address
  moduleData: Hex
  moduleType: bigint
}

/** A passkey's signature in these tests: one per hash and key. */
export const signAccountChange = (hash: Hex, key: Pick<Key, "x">) =>
  keccak256(concat([hash, toHex(key.x, { size: 32 })]))

/**
 * A root owner's approval in these tests of the hash WeightedValidator
 * checks: the passkey's signature and its key, which the model checks is an
 * owner the root holds.
 */
export const signRootAccountChange = (hash: Hex, key: Key) =>
  concat([
    signAccountChange(hash, key),
    toHex(key.x, { size: 32 }),
    toHex(key.y, { size: 32 })
  ])

/** The guardians' signature of a recovery permission's operation. */
export const signGuardianAccountChange = (hash: Hex, permissionId: Hex) =>
  encodeKernelPermissionSignature({
    policySignatures: ["0x", "0x"],
    signerSignature: keccak256(concat([hash, pad(permissionId, { size: 32 })]))
  })

/**
 * The hash WeightedValidator checks for an operation on `chainId`: its
 * final hash under `installHash` (the chain left out when its nonce is
 * replayable).
 */
export const getModelRootLeaf = ({
  chainId,
  installHash,
  userOperation
}: {
  chainId: number
  installHash: Hex
  userOperation: SliceWalletAccountTargetUserOperation
}) => {
  const replayable = isKernelReplayableValidationMode(
    decodeKernelNonce(userOperation.nonce).validationMode
  )
  return getSliceWalletRootOperationApprovalHash({
    chainId,
    installHash,
    replayable,
    userOperationHash: replayable
      ? getKernelChainAgnosticUserOperationHash({
          entryPointAddress: kernelEntryPoint.address,
          userOperation: { ...userOperation, signature: "0x" }
        })
      : getUserOperationHash({
          chainId,
          entryPointAddress: kernelEntryPoint.address,
          entryPointVersion: "0.9",
          userOperation: { ...userOperation, signature: "0x" }
        }),
    validator: sliceWalletKernelAddresses.weightedValidator
  })
}

const id32 = (permissionId: Hex) =>
  pad(permissionId, { dir: "right", size: 32 })
const rootInstallOf = (data: Hex) => {
  const [owners, weights, threshold] = decodeAbiParameters(
    [
      { type: "address[]" },
      { type: "uint24[]" },
      { type: "uint24" },
      { type: "bytes32" }
    ],
    data
  )
  return { owners, threshold, weights }
}
const proposalKey = (account: Address, callData: Hex, nonce: bigint, id: Hex) =>
  `${keccak256(
    encodeAbiParameters(
      [{ type: "address" }, { type: "bytes32" }, { type: "uint256" }],
      [account, keccak256(callData), nonce]
    )
  )}:${id.toLowerCase()}`

class Revert extends Error {}
const revert = (reason: string): never => {
  throw new Revert(reason)
}

/**
 * WeightedValidator's record of the account's root: its owners in list
 * order (the one added last first), their weights, the owners removed for
 * good, the install hash and the configuration hash, which follows every
 * owner change.
 */
type RootRecord = {
  configurationHash: Hex
  installHash: Hex
  owners: { owner: string; weight: number }[]
  removed: Set<string>
  threshold: number
}

/**
 * One account's state on a chain, as Kernel v4 and Slice's modules keep it,
 * and what an operation does to it: enough of EntryPoint, Kernel,
 * WeightedValidator, WeightedSigner, TimelockPolicy and ScopedCallPolicy to
 * run the calls an account change is made of.
 */
const createAccountModel = (account: Address, chainId: number) => {
  let deployed = false
  let root: Hex | null = null
  /** WeightedValidator's record of the account's root, or null for none. */
  let rootRecord: RootRecord | null = null
  /** Owners removed for good: an uninstall keeps the marks. */
  let removedOwners = new Set<string>()
  let nonces = new Map<bigint, bigint>()
  /** Kernel's install nonces, by key, and the floor under all of them. */
  let installNonces = new Map<bigint, bigint>()
  let installFloor = 0n
  let validations = new Map<string, Validation>()
  /** WeightedSigner's storage per permission, with its install data. */
  let weighted = new Map<
    string,
    { data: Hex; firstSigner: Address; threshold: number; totalWeight: number }
  >()
  let signers = new Map<string, { next: Address; weight: number }>()
  let timelocks = new Map<
    string,
    { delay: number; expirationPeriod: number; guardian: Address }
  >()
  let timelockEpochs = new Map<string, bigint>()
  let callPolicies = new Map<string, number>()
  let proposals = new Map<string, { epoch: bigint; status: number }>()
  /** The account's ETH and EntryPoint deposit: none unless a test sets them. */
  let funds = { balance: 0n, deposit: 0n }

  const snapshot = () => ({
    callPolicies: new Map(callPolicies),
    funds: { ...funds },
    deployed,
    removedOwners: new Set(removedOwners),
    signers: new Map(signers),
    installFloor,
    installNonces: new Map(installNonces),
    nonces: new Map(nonces),
    proposals: new Map(
      [...proposals].map(([key, value]) => [key, { ...value }])
    ),
    root,
    rootRecord:
      rootRecord === null
        ? null
        : {
            ...rootRecord,
            owners: rootRecord.owners.map((entry) => ({ ...entry })),
            removed: new Set(rootRecord.removed)
          },
    timelockEpochs: new Map(timelockEpochs),
    timelocks: new Map(timelocks),
    validations: new Map(
      [...validations].map(([key, value]) => [
        key,
        { ...value, policies: [...value.policies] }
      ])
    ),
    weighted: new Map(weighted)
  })
  const restore = (saved: ReturnType<typeof snapshot>) => {
    callPolicies = saved.callPolicies
    funds = saved.funds
    deployed = saved.deployed
    removedOwners = saved.removedOwners
    signers = saved.signers
    installFloor = saved.installFloor
    installNonces = saved.installNonces
    nonces = saved.nonces
    proposals = saved.proposals
    root = saved.root
    rootRecord = saved.rootRecord
    timelockEpochs = saved.timelockEpochs
    timelocks = saved.timelocks
    validations = saved.validations
    weighted = saved.weighted
  }

  const validation = (vId: Hex) => {
    const key = vId.toLowerCase()
    const known = validations.get(key)
    if (known !== undefined) return known
    const fresh: Validation = {
      installed: false,
      nonce: 0,
      policies: [],
      signer: zeroAddress
    }
    validations.set(key, fresh)
    return fresh
  }
  /** WeightedValidator's `onInstall`: its owners first in reverse order. */
  const installRoot = (data: Hex) => {
    if (rootRecord !== null) revert("AlreadyInitialized")
    const { owners, threshold, weights } = rootInstallOf(data)
    if (owners.length === 0) revert("EmptyOwners")
    const listed: RootRecord["owners"] = []
    for (const [index, owner] of owners.entries()) {
      const id = owner.toLowerCase()
      if (removedOwners.has(id)) revert("OwnerWasRemoved")
      if (listed.some((entry) => entry.owner === id))
        revert("OwnerAlreadyEnabled")
      listed.unshift({ owner: id, weight: weights[index] ?? 0 })
    }
    rootRecord = {
      configurationHash: keccak256(data),
      installHash: keccak256(data),
      owners: listed,
      removed: removedOwners,
      threshold
    }
  }
  /** An owner change: the state hashed on with the call that made it. */
  const changedRoot = (record: RootRecord, data: Hex) => {
    record.configurationHash = keccak256(
      encodeAbiParameters(
        [{ type: "bytes32" }, { type: "bytes32" }],
        [record.configurationHash, keccak256(data)]
      )
    )
  }
  const rootCall = (data: Hex) => {
    const owned = (() => {
      try {
        return decodeFunctionData({ abi: weightedValidatorAbi, data })
      } catch {
        return null
      }
    })()
    if (owned?.functionName === "addOwner") {
      const record = rootRecord ?? revert("NotInitialized")
      const [owner, weight] = owned.args
      const id = owner.toLowerCase()
      if (weight === 0) revert("ZeroWeight")
      if (record.owners.some((entry) => entry.owner === id))
        revert("OwnerAlreadyEnabled")
      if (removedOwners.has(id)) revert("OwnerWasRemoved")
      record.owners.unshift({ owner: id, weight })
      changedRoot(record, data)
      return
    }
    if (owned?.functionName === "removeOwner") {
      const record = rootRecord ?? revert("NotInitialized")
      const id = owned.args[0].toLowerCase()
      const at = record.owners.findIndex((entry) => entry.owner === id)
      if (at < 0) revert("NotOwner")
      if (record.owners.length === 1) revert("EmptyOwners")
      record.owners.splice(at, 1)
      removedOwners.add(id)
      changedRoot(record, data)
      return
    }
    const decoded = decodeFunctionData({
      abi: kernelValidatorLifecycleAbi,
      data
    })
    if (decoded.functionName === "onUninstall") rootRecord = null
    else installRoot(decoded.args[0])
  }
  const install = (packages: readonly Install[]) => {
    for (const { internalData, module, moduleData, moduleType } of packages) {
      if (moduleType === kernelModuleType.validator) {
        const info = validation(
          concat([toHex(kernelValidationType.validator, { size: 1 }), module])
        )
        if (info.installed) revert("OccupiedValidationId")
        info.installed = true
        info.nonce += 1
        installRoot(moduleData)
        continue
      }
      const permissionId = slice(internalData, 0, 4).toLowerCase() as Hex
      const info = validation(getKernelPermissionValidationId(permissionId))
      const data = size(moduleData) > 32 ? slice(moduleData, 32) : "0x"
      if (moduleType === kernelModuleType.policy) {
        info.policies.push(module)
        if (isAddressEqual(module, sliceWalletKernelAddresses.timelockPolicy)) {
          if (timelocks.has(permissionId)) revert("AlreadyInitialized")
          const [delay, expirationPeriod, guardian] = decodeAbiParameters(
            [{ type: "uint48" }, { type: "uint48" }, { type: "address" }],
            data
          )
          timelockEpochs.set(
            permissionId,
            (timelockEpochs.get(permissionId) ?? 0n) + 1n
          )
          timelocks.set(permissionId, { delay, expirationPeriod, guardian })
        }
        if (
          isAddressEqual(module, sliceWalletKernelAddresses.scopedCallPolicy)
        ) {
          if (callPolicies.get(permissionId) === 1) revert("AlreadyInitialized")
          callPolicies.set(permissionId, 1)
        }
        continue
      }
      if (moduleType !== kernelModuleType.signer) continue
      if (info.installed) revert("OccupiedValidationId")
      info.signer = module
      info.installed = true
      info.nonce += 1
      if (isAddressEqual(module, sliceWalletKernelAddresses.weightedSigner)) {
        if (weighted.has(permissionId)) revert("AlreadyInitialized")
        const [addresses, weights, threshold] = decodeAbiParameters(
          [
            { type: "address[]" },
            { type: "uint24[]" },
            { type: "uint24" },
            { type: "bytes32" }
          ],
          data
        )
        let firstSigner: Address = account
        let totalWeight = 0
        addresses.forEach((signer, index) => {
          const weight = weights[index] ?? 0
          signers.set(`${permissionId}:${signer.toLowerCase()}`, {
            next: firstSigner,
            weight
          })
          firstSigner = signer
          totalWeight += weight
        })
        weighted.set(permissionId, {
          data,
          firstSigner,
          threshold,
          totalWeight
        })
      }
    }
  }
  const uninstall = (moduleType: bigint, module: Address, deInitData: Hex) => {
    const [, internalData] = decodeAbiParameters(
      [{ type: "bytes" }, { type: "bytes" }],
      deInitData
    )
    const permissionId = slice(internalData, 0, 4).toLowerCase() as Hex
    const info = validation(getKernelPermissionValidationId(permissionId))
    if (moduleType === kernelModuleType.policy) {
      const last = info.policies.at(-1)
      if (last === undefined || !isAddressEqual(last, module))
        revert("InvalidPermissionUninstallOrder")
      info.policies.pop()
      if (isAddressEqual(module, sliceWalletKernelAddresses.timelockPolicy)) {
        if (!timelocks.delete(permissionId)) revert("NotInitialized")
      }
      if (isAddressEqual(module, sliceWalletKernelAddresses.scopedCallPolicy))
        callPolicies.set(permissionId, 0)
      return
    }
    if (info.policies.length > 0) revert("InvalidPermissionUninstallOrder")
    if (!isAddressEqual(info.signer, module)) revert("InvalidPermissionId")
    info.signer = zeroAddress
    info.installed = false
    if (isAddressEqual(module, sliceWalletKernelAddresses.weightedSigner)) {
      if (!weighted.delete(permissionId)) revert("NotInitialized")
      for (const key of [...signers.keys()])
        if (key.startsWith(`${permissionId}:`)) signers.delete(key)
    }
  }
  /** What the account's execution of `callData` does, whole or not at all. */
  const execute = (callData: Hex) => {
    for (const call of decodeKernelCalls(callData)) {
      const data = call.data ?? "0x"
      if (isAddressEqual(call.to, account)) {
        const decoded = decodeFunctionData({
          abi: kernelValidationManagementAbi,
          data
        })
        if (decoded.functionName === "installModule") install(decoded.args[0])
        if (decoded.functionName === "uninstallModule")
          uninstall(...decoded.args)
        if (decoded.functionName === "setNonce") {
          // Kernel moves a key forward only, past the floor.
          const [key, sequence] = decoded.args
          const stands = installNonces.get(key) ?? 0n
          if (sequence <= (stands > installFloor ? stands : installFloor))
            revert("InvalidNonce")
          installNonces.set(key, sequence)
        }
        continue
      }
      if (
        isAddressEqual(call.to, sliceWalletKernelAddresses.weightedValidator)
      ) {
        rootCall(data)
        continue
      }
      if (isAddressEqual(call.to, entryPoint09Address)) {
        const decoded = decodeFunctionData({ abi: entryPoint09Abi, data })
        if (decoded.functionName === "incrementNonce") {
          const [key] = decoded.args
          nonces.set(key, (nonces.get(key) ?? 0n) + 1n)
        }
        continue
      }
      if (isAddressEqual(call.to, sliceWalletKernelAddresses.timelockPolicy)) {
        const decoded = decodeFunctionData({ abi: timelockAbi, data })
        const permissionId = slice(decoded.args[0], 0, 4).toLowerCase() as Hex
        if (!timelocks.has(permissionId)) revert("NotInitialized")
        if (decoded.functionName === "createProposal") {
          const key = proposalKey(
            account,
            decoded.args[1],
            decoded.args[2],
            decoded.args[0]
          )
          if (proposals.has(key)) revert("ProposalNotPending")
          proposals.set(key, {
            epoch: timelockEpochs.get(permissionId) ?? 0n,
            status: 1
          })
          continue
        }
        const proposal = proposals.get(
          proposalKey(
            account,
            decoded.args[2],
            decoded.args[3],
            decoded.args[0]
          )
        )
        if (proposal?.status !== 1) revert("ProposalNotPending")
        if (proposal !== undefined) proposal.status = 3
      }
      // Any other call keeps no state an account change reads.
    }
  }

  /**
   * Whether a root approval in these tests' form (`signRootAccountChange`)
   * of `hash` is an owner's.
   */
  const ownersApproval = (hash: Hex, approval: Hex) => {
    if (size(approval) !== 96 || rootRecord === null) return false
    const key = {
      x: BigInt(slice(approval, 32, 64)),
      y: BigInt(slice(approval, 64, 96))
    }
    const id = getSliceWalletP256SignerId(
      concat(["0x04", slice(approval, 32, 64), slice(approval, 64, 96)])
    ).toLowerCase()
    return (
      rootRecord.owners.some(
        (entry) =>
          entry.owner === id && entry.weight >= (rootRecord?.threshold ?? 1)
      ) && approval === signRootAccountChange(hash, key)
    )
  }

  /** Kernel's validation of an operation, and the timelock's of a recovery's. */
  const validate = (operation: SliceWalletAccountTargetUserOperation) => {
    const { permissionId, validationType } = decodeKernelNonce(operation.nonce)
    if (!deployed) revert("AA20 account not deployed")
    if (validationType === kernelValidationType.root) {
      if (root === null || rootRecord === null) return revert("InvalidVid")
      const leaf = getModelRootLeaf({
        chainId,
        installHash: rootRecord.installHash,
        userOperation: operation
      })
      const several = readSliceWalletRootOperationsSignature(
        operation.signature
      )
      // As WeightedValidator: each branch's proof leads from the
      // operation's own hash, its final one and its proposal one, to the
      // root it names, whatever the number of approvals.
      const proposalLeaf = getSliceWalletRootProposalHash({
        chainId,
        installHash: rootRecord.installHash,
        replayable: isKernelReplayableValidationMode(
          decodeKernelNonce(operation.nonce).validationMode
        ),
        userOperation: operation,
        validator: sliceWalletKernelAddresses.weightedValidator
      })
      const valid =
        several === null
          ? ownersApproval(leaf, operation.signature)
          : getSliceWalletRootOperationsRoot({ leaf, proof: several.proof }) ===
              several.root.toLowerCase() &&
            getSliceWalletRootOperationsRoot({
              leaf: proposalLeaf,
              proof: several.proposal.proof
            }) === several.proposal.root.toLowerCase() &&
            ownersApproval(
              getSliceWalletRootOperationsApprovalHash({
                root: several.root,
                validator: sliceWalletKernelAddresses.weightedValidator
              }),
              several.approvals
            )
      if (!valid) revert("AA24 signature error")
      return
    }
    if (permissionId === undefined) return revert("InvalidVid")
    const id = permissionId.toLowerCase() as Hex
    const info = validation(getKernelPermissionValidationId(id))
    if (!info.installed) revert("InvalidVid")
    const hash = getKernelChainAgnosticUserOperationHash({
      entryPointAddress: kernelEntryPoint.address,
      userOperation: { ...operation, signature: "0x" }
    })
    if (operation.signature !== signGuardianAccountChange(hash, id))
      revert("AA24 signature error")
    // The timelock: a proposal's creation charges the account nothing; any
    // other operation must be a pending proposal's.
    const [call] = decodeKernelCalls(operation.callData)
    let creates = false
    try {
      creates =
        call !== undefined &&
        decodeFunctionData({ abi: timelockAbi, data: call.data ?? "0x" })
          .functionName === "createProposal"
    } catch {
      // An execution.
    }
    if (creates) {
      if (operation.maxFeePerGas !== 0n) revert("AA24 signature error")
      return
    }
    const proposal = proposals.get(
      proposalKey(account, operation.callData, operation.nonce, id32(id))
    )
    if (
      proposal?.status !== 1 ||
      proposal.epoch !== (timelockEpochs.get(id) ?? 0n)
    )
      revert("AA24 signature error")
    if (proposal !== undefined) proposal.status = 2
  }

  /** The chain's own clock: a proposal's timestamps are never the same twice. */
  let clock = 1_000
  const encodeView = (data: Hex): Hex => {
    const decoded = decodeFunctionData({ abi: viewAbi, data })
    const id = (word: Hex) => slice(word, 0, 4).toLowerCase() as Hex
    switch (decoded.functionName) {
      // The account's ETH and EntryPoint deposit: none unless a test sets
      // them, as its payer pays.
      case "balanceOf":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "balanceOf",
          result: funds.deposit
        })
      case "getEthBalance":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "getEthBalance",
          result: funds.balance
        })
      case "getNonce": {
        const [, key] = decoded.args
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "getNonce",
          result: (key << 64n) | (nonces.get(key) ?? 0n)
        })
      }
      case "nonce": {
        if (!deployed) return "0x"
        const [key] = decoded.args
        const stands = installNonces.get(key) ?? 0n
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "nonce",
          result: (key << 64n) | (stands > installFloor ? stands : installFloor)
        })
      }
      case "validNonceFrom":
        return deployed
          ? encodeFunctionResult({
              abi: viewAbi,
              functionName: "validNonceFrom",
              result: installFloor
            })
          : "0x"
      case "root":
        return deployed ? pad(root ?? "0x", { dir: "right", size: 32 }) : "0x"
      case "validationInfo": {
        if (!deployed) return "0x"
        const info = validation(decoded.args[0])
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "validationInfo",
          result: {
            installed: info.installed,
            nonce: info.nonce,
            policies: info.policies,
            scopedExecutionHook: zeroAddress,
            signer: info.signer
          }
        })
      }
      case "configurationHash": {
        // The root's, by the account alone; a permission's, by its id too.
        if (decoded.args.length === 1)
          return encodeFunctionResult({
            abi: viewAbi,
            functionName: "configurationHash",
            result: rootRecord?.configurationHash ?? zeroHash
          })
        const data = weighted.get(id(decoded.args[0] as Hex))?.data
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "configurationHash",
          result: data === undefined ? zeroHash : keccak256(data)
        })
      }
      case "installHash":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "installHash",
          result: rootRecord?.installHash ?? zeroHash
        })
      case "owners": {
        const owner = decoded.args[0].toLowerCase()
        const at = rootRecord?.owners.findIndex(
          (entry) => entry.owner === owner
        )
        const held =
          rootRecord === null || at === undefined || at < 0
            ? null
            : rootRecord.owners[at]
        const next =
          rootRecord === null || at === undefined || at < 0
            ? zeroAddress
            : ((rootRecord.owners[at + 1]?.owner as Address | undefined) ??
              account)
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "owners",
          result: [held?.weight ?? 0, next, removedOwners.has(owner)]
        })
      }
      case "weightedStorage": {
        // The root's, by the account alone; a permission's, by its id too.
        if (decoded.args.length === 1)
          return encodeFunctionResult({
            abi: viewAbi,
            functionName: "weightedStorage",
            result:
              rootRecord === null
                ? [0, 0, zeroAddress, 0]
                : [
                    rootRecord.owners.reduce(
                      (total, { weight }) => total + weight,
                      0
                    ),
                    rootRecord.threshold,
                    (rootRecord.owners[0]?.owner as Address | undefined) ??
                      account,
                    rootRecord.owners.length
                  ]
          })
        const stored = weighted.get(id(decoded.args[0] as Hex))
        return encodeFunctionResult({
          // WeightedSigner's own, which shares the root's name.
          abi: [
            getAbiItem({ abi: weightedSignerAbi, name: "weightedStorage" })
          ],
          functionName: "weightedStorage",
          result: [
            stored?.totalWeight ?? 0,
            stored?.threshold ?? 0,
            stored?.firstSigner ?? zeroAddress
          ]
        })
      }
      case "signers": {
        const stored = signers.get(
          `${id(decoded.args[1])}:${decoded.args[0].toLowerCase()}`
        )
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "signers",
          result: [stored?.weight ?? 0, stored?.next ?? zeroAddress]
        })
      }
      case "timelockConfig": {
        const config = timelocks.get(id(decoded.args[0]))
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "timelockConfig",
          result: [
            config?.delay ?? 0,
            config?.expirationPeriod ?? 0,
            config?.guardian ?? zeroAddress,
            config !== undefined
          ]
        })
      }
      case "currentEpoch":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "currentEpoch",
          result: timelockEpochs.get(id(decoded.args[0])) ?? 0n
        })
      case "configuredEntryPoint":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "configuredEntryPoint",
          result: timelocks.has(id(decoded.args[0]))
            ? entryPoint09Address
            : zeroAddress
        })
      case "proposals": {
        const proposal = proposals.get(
          `${decoded.args[0].toLowerCase()}:${decoded.args[1].toLowerCase()}`
        )
        clock += 7
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "proposals",
          result: [
            proposal?.status ?? 0,
            proposal === undefined ? 0 : clock,
            proposal === undefined ? 0 : clock + 1,
            proposal?.epoch ?? 0n
          ]
        })
      }
      case "status":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "status",
          result: callPolicies.get(id(decoded.args[0])) ?? 0
        })
    }
  }

  /** The account's creation: its root and what it was created with. */
  const deployCreation = (creation: SliceWalletAccountCreation) => {
    if (deployed) return
    const { args } = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: creation.factoryData
    })
    const [packages] = args
    const [first] = packages
    if (first === undefined) return revert("InvalidInitialization")
    deployed = true
    install(packages)
    root = concat([
      toHex(kernelValidationType.validator, { size: 1 }),
      first.module
    ])
  }

  return {
    deploy: deployCreation,
    /**
     * The account's own batch outside EntryPoint's replayable keys (a
     * chain-bound operation's): its calls run whole or not at all, and no
     * key a change uses moves. Answers whether they ran.
     */
    call: (callData: Hex) => {
      const saved = snapshot()
      try {
        execute(callData)
        return true
      } catch (error) {
        if (!(error instanceof Revert)) throw error
        restore(saved)
        return false
      }
    },
    /** A state the model doesn't reach by itself, for a test. */
    mutate: (
      change: (state: {
        installNonces: Map<bigint, bigint>
        nonces: Map<bigint, bigint>
        /** Kernel's `setValidNonceFrom`, which Slice never sends. */
        setInstallFloor: (floor: bigint) => void
        /** The timelock's record of a proposal: null for none. */
        setProposal: (
          proposal: { callData: Hex; nonce: bigint; permissionId: Hex },
          record: { epoch: bigint; status: number } | null
        ) => void
        setFunds: (held: { balance: bigint; deposit: bigint }) => void
        /** WeightedValidator's install of `data` in place of the root's, or none. */
        setRootData: (data: Hex | null) => void
      }) => void
    ) =>
      change({
        installNonces,
        nonces,
        setFunds: (held) => {
          funds = { ...held }
        },
        setInstallFloor: (floor) => {
          installFloor = floor
        },
        setProposal: ({ callData, nonce, permissionId }, record) => {
          const key = proposalKey(account, callData, nonce, id32(permissionId))
          if (record === null) proposals.delete(key)
          else proposals.set(key, record)
        },
        setRootData: (data) => {
          rootRecord = null
          if (data !== null) installRoot(data)
        }
      }),
    /**
     * Multicall3's `aggregate3` of views, as the chain answers them. Without
     * `modules`, as a chain Slice's modules aren't deployed on: a call to
     * an address without code succeeds and answers nothing.
     */
    read: (data: Hex, modules = true): Hex => {
      const { args } = decodeFunctionData({ abi: multicall3Abi, data })
      const [calls] = args as readonly [
        readonly { callData: Hex; target: Address }[]
      ]
      return encodeFunctionResult({
        abi: multicall3Abi,
        functionName: "aggregate3",
        result: calls.map(({ callData, target }) => {
          try {
            return {
              returnData:
                modules ||
                isAddressEqual(target, account) ||
                isAddressEqual(target, entryPoint09Address) ||
                isAddressEqual(target, sliceWalletSimulationMulticall)
                  ? encodeView(callData)
                  : ("0x" as Hex),
              success: true
            }
          } catch {
            return { returnData: "0x" as Hex, success: false }
          }
        })
      })
    },
    restore,
    /**
     * EntryPoint's `handleOps` of one operation: it throws when the
     * operation doesn't validate (nothing changes), and answers whether its
     * calls ran (its nonce is used either way). An operation that deploys
     * the account (`factory`) runs its creation first.
     */
    run: (
      operation: SliceWalletAccountTargetUserOperation,
      creation?: SliceWalletAccountCreation
    ) => {
      const saved = snapshot()
      try {
        if (operation.factory != null) {
          if (deployed) revert("AA10 sender already constructed")
          if (creation === undefined) revert("AA13 initCode failed")
          else deployCreation(creation)
        }
        const { key, sequence } = splitKernelNonce(operation.nonce)
        if ((nonces.get(key) ?? 0n) !== sequence)
          revert("AA25 invalid account nonce")
        validate(operation)
        nonces.set(key, sequence + 1n)
      } catch (error) {
        restore(saved)
        throw error
      }
      const validated = snapshot()
      try {
        execute(operation.callData)
        return true
      } catch (error) {
        if (!(error instanceof Revert)) throw error
        restore(validated)
        return false
      }
    },
    snapshot,
    get deployed() {
      return deployed
    }
  }
}

/**
 * An in-memory chain holding one account, served as a node serves it: a
 * state read (`eth_call` of Multicall3's `aggregate3`), with every request
 * counted. Any log query is refused: an account change scans none.
 */
export const createAccountChain = ({
  account,
  chainId,
  creation
}: {
  account: Address
  chainId: number
  creation: SliceWalletAccountCreation
}) => {
  const model = createAccountModel(account, chainId)
  const requests: { method: string; params: unknown }[] = []
  let block = 1n
  let funded = true
  /** Receipts a bundler would answer for, by the operation's hash. */
  const included = new Map<Hex, { blockNumber: bigint; success: boolean }>()
  const faults = {
    /** `handleOps` errors after including the operation: a lost confirmation. */
    loseConfirmation: false,
    /** Slice's modules have no code here. */
    noModules: false,
    /** Every request fails. */
    offline: false
  }
  const include = (operation: SliceWalletAccountTargetUserOperation) => {
    const success = model.run(operation, creation)
    block += 1n
    included.set(
      getUserOperationHash({
        chainId,
        entryPointAddress: kernelEntryPoint.address,
        entryPointVersion: "0.9",
        userOperation: operation
      }),
      { blockNumber: block, success }
    )
    return {
      blockNumber: block,
      success,
      transactionHash: keccak256(toHex(`${chainId}:${block}`))
    }
  }
  const client: SliceWalletPublicClient = createPublicClient({
    transport: custom({
      async request({ method, params }) {
        requests.push({ method, params })
        // Slice's RPC relay, as it bounds what a browser may ask a node.
        if (
          parseJsonRpcPayload({
            id: 1,
            jsonrpc: "2.0",
            method,
            params
          } as never) === null
        )
          throw new Error(`${method} is outside the relay's bounds.`)
        if (faults.offline) throw new Error("The node timed out.")
        if (method === "eth_chainId") return numberToHex(chainId)
        if (method === "eth_call") {
          const [{ data, to }] = params as [{ data: Hex; to: Address }]
          if (!isAddressEqual(to, sliceWalletSimulationMulticall))
            throw new Error(`Unexpected call to ${to}.`)
          return model.read(data, !faults.noModules)
        }
        if (method === "eth_getLogs")
          throw new Error("An account change scans no log.")
        throw new Error(`Unexpected chain request: ${method}`)
      }
    })
  })
  let submitted = 0
  /** A payer's part: the account pays, and can't deploy itself. */
  const payer: SliceWalletRotationPayer = {
    find: async (operation) => {
      const found = included.get(
        getSliceWalletReplayableEntryPointHash({
          chainId,
          userOperation: operation
        })
      )
      return found === undefined
        ? null
        : { ...found, transactionHash: keccak256(toHex(`${chainId}:found`)) }
    },
    submit: async (operation) => {
      if (!funded)
        throw new SliceWalletRotationUnfundedError({
          chainId,
          message: "The account needs more ETH.",
          shortfall: 1n
        })
      submitted += 1
      const inclusion = include(operation)
      if (faults.loseConfirmation) throw new Error("The connection dropped.")
      return inclusion
    }
  }
  return {
    chainId,
    client,
    /** The account exists here: anyone may send its creation. */
    deploy: () => model.deploy(creation),
    faults,
    /**
     * The account's own calls in a chain-bound operation (on a key no
     * change uses): whether they ran.
     */
    execute: (calls: Parameters<typeof encodeKernelCalls>[0]) =>
      model.call(encodeKernelCalls(calls)),
    /** An operation another device, or a guardian, got included here. */
    include,
    model,
    payer,
    /** A payer that sends the account's creation too (a recovery's does). */
    payerWithDeployment: {
      ...payer,
      deploy: async () => model.deploy(creation)
    } satisfies SliceWalletRotationPayer,
    /** Every request the chain was sent, in order. */
    requests,
    /** The methods of every request the chain was sent, in order. */
    methods: () => requests.map(({ method }) => method),
    /** How many operations the chain's payer sent. */
    sentCount: () => submitted,
    setFunded: (value: boolean) => {
      funded = value
    }
  }
}
