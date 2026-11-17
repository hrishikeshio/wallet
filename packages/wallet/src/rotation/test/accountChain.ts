import {
  type Address,
  concat,
  createPublicClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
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
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { decodeKernelCalls, encodeKernelCalls } from "../../kernel/execution"
import {
  sliceWalletKernelAddresses,
  sliceWalletSimulationMulticall
} from "../../protocol/constants"
import {
  decodeKernelNonce,
  encodeKernelPermissionSignature,
  getKernelPermissionValidationId,
  kernelFactoryAbi,
  kernelModuleType,
  kernelValidationManagementAbi,
  kernelValidationType,
  kernelValidatorLifecycleAbi,
  splitKernelNonce
} from "../../protocol/kernel"
import { getSliceWalletP256SignerId } from "../../protocol/p256Server"
import { parseJsonRpcPayload } from "../../rpc/readPayload"
import type { SliceWalletPublicClient } from "../../types/account"
import type {
  SliceWalletAccountCreation,
  SliceWalletReplayableUserOperation,
  SliceWalletRotationPayer
} from "../../types/rotation"
import { SliceWalletRotationUnfundedError } from "../errors"
import {
  getSliceWalletReplayableEntryPointHash,
  getSliceWalletReplayableOperationHash
} from "../operation"

/**
 * The views a state read calls, and the root's storage, as the contracts
 * declare them: written apart from the reader's own, so a test checks the
 * reader against them.
 */
const viewAbi = parseAbi([
  "function balanceOf(address account) view returns (uint256)",
  "function getEthBalance(address addr) view returns (uint256)",
  "function getNonce(address sender, uint192 key) view returns (uint256)",
  "function nonce(uint192 key) view returns (uint256)",
  "function root() view returns (bytes21)",
  "function validNonceFrom() view returns (uint64)",
  "function validationInfo(bytes21 vId) view returns ((uint32 nonce, bool installed, address scopedExecutionHook, address signer, address[] policies))",
  "function weightedStorage(address kernel) view returns (uint24 totalWeight, uint24 threshold, address firstGuardian)",
  "function soleOwner(address kernel) view returns (address owner)",
  "function configurationHash(address kernel) view returns (bytes32)",
  "function webAuthnSignerStorage(bytes32 id, address kernel) view returns (uint256 pubKeyX, uint256 pubKeyY)",
  "function weightedStorage(bytes32 id, address kernel) view returns (uint24 totalWeight, uint24 threshold, address firstGuardian)",
  "function guardian(address guardian, bytes32 id, address kernel) view returns (uint24 weight, address nextGuardian)",
  "function configurationEpoch(bytes32 id, address kernel) view returns (uint256)",
  "function timelockConfig(bytes32 id, address wallet) view returns (uint48 delay, uint48 expirationPeriod, address guardian, bool initialized)",
  "function currentEpoch(bytes32 id, address wallet) view returns (uint256)",
  "function configuredEntryPoint(bytes32 id, address wallet) view returns (address)",
  "function proposals(bytes32 userOpKey, bytes32 id, address wallet) view returns (uint8 status, uint48 validAfter, uint48 validUntil, uint256 epoch)",
  "function status(bytes32 id, address wallet) view returns (uint8)"
])
const timelockAbi = parseAbi([
  "function createProposal(bytes32 id, bytes proposalCallData, uint256 proposalNonce)",
  "function cancelProposal(bytes32 id, address account, bytes callData, uint256 nonce)"
])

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
 * A root owner's approval in these tests: the passkey's signature and its
 * key, which the model checks is the owner WeightedValidator holds.
 */
export const signRootAccountChange = (hash: Hex, key: Key) =>
  concat([
    signAccountChange(hash, key),
    toHex(key.x, { size: 32 }),
    toHex(key.y, { size: 32 })
  ])

/** A device passkey's signature, as Kernel reads a permission's. */
export const signDeviceAccountChange = (hash: Hex, key: Pick<Key, "x">) =>
  encodeKernelPermissionSignature({
    policySignatures: ["0x"],
    signerSignature: signAccountChange(hash, key)
  })

/** The guardians' signature of a recovery permission's operation. */
export const signGuardianAccountChange = (hash: Hex, permissionId: Hex) =>
  encodeKernelPermissionSignature({
    policySignatures: ["0x", "0x"],
    signerSignature: keccak256(concat([hash, pad(permissionId, { size: 32 })]))
  })

const id32 = (permissionId: Hex) =>
  pad(permissionId, { dir: "right", size: 32 })
const keyOf = (data: Hex): Key => {
  const [x, y] = decodeAbiParameters(
    [{ type: "uint256" }, { type: "uint256" }],
    slice(data, 0, 64)
  )
  return { x, y }
}
const rootOwnersOf = (data: Hex) =>
  decodeAbiParameters(
    [{ type: "address[]" }, { type: "uint24[]" }, { type: "uint24" }],
    data
  )
/**
 * The owner holding a root's install data alone, whatever its weight,
 * lowercased, or null.
 */
const rootOwnerOf = (data: Hex | null) => {
  if (data === null) return null
  const [owners] = rootOwnersOf(data)
  return owners.length === 1 ? (owners[0]?.toLowerCase() ?? null) : null
}
/**
 * WeightedValidator's storage of a root's install data: its total weight,
 * threshold and first owner, the one installed last.
 */
const rootStorageOf = (
  data: Hex | null
): readonly [number, number, Address] => {
  if (data === null) return [0, 0, zeroAddress]
  const [owners, weights, threshold] = rootOwnersOf(data)
  return [
    weights.reduce((total, weight) => total + weight, 0),
    threshold,
    owners.at(-1) ?? zeroAddress
  ]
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
 * One account's state on a chain, as Kernel v4 and Slice's modules keep it,
 * and what an operation does to it: enough of EntryPoint, Kernel,
 * WeightedValidator, WebAuthnSigner, WeightedECDSASigner, TimelockPolicy and
 * ScopedCallPolicy to run the calls an account change is made of.
 */
const createAccountModel = (account: Address) => {
  let deployed = false
  let root: Hex | null = null
  /** WeightedValidator's install data for the account's root, or null. */
  let rootData: Hex | null = null
  let nonces = new Map<bigint, bigint>()
  /** Kernel's install nonces, by key, and the floor under all of them. */
  let installNonces = new Map<bigint, bigint>()
  let installFloor = 0n
  let validations = new Map<string, Validation>()
  let deviceKeys = new Map<string, Key>()
  let weighted = new Map<
    string,
    { firstGuardian: Address; threshold: number; totalWeight: number }
  >()
  let guardians = new Map<string, { next: Address; weight: number }>()
  let configurationEpochs = new Map<string, bigint>()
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
    configurationEpochs: new Map(configurationEpochs),
    deployed,
    deviceKeys: new Map(deviceKeys),
    guardians: new Map(guardians),
    installFloor,
    installNonces: new Map(installNonces),
    nonces: new Map(nonces),
    proposals: new Map(
      [...proposals].map(([key, value]) => [key, { ...value }])
    ),
    root,
    rootData,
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
    configurationEpochs = saved.configurationEpochs
    deployed = saved.deployed
    deviceKeys = saved.deviceKeys
    guardians = saved.guardians
    installFloor = saved.installFloor
    installNonces = saved.installNonces
    nonces = saved.nonces
    proposals = saved.proposals
    root = saved.root
    rootData = saved.rootData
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
  const install = (packages: readonly Install[]) => {
    for (const { internalData, module, moduleData, moduleType } of packages) {
      if (moduleType === kernelModuleType.validator) {
        const info = validation(
          concat([toHex(kernelValidationType.validator, { size: 1 }), module])
        )
        if (info.installed) revert("OccupiedValidationId")
        info.installed = true
        info.nonce += 1
        if (rootData !== null) revert("AlreadyInitialized")
        rootData = moduleData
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
      if (isAddressEqual(module, sliceWalletKernelAddresses.webAuthnSigner)) {
        if (deviceKeys.has(permissionId)) revert("AlreadyInitialized")
        deviceKeys.set(permissionId, keyOf(data))
      }
      if (
        isAddressEqual(module, sliceWalletKernelAddresses.weightedEcdsaSigner)
      ) {
        if (weighted.has(permissionId)) revert("AlreadyInitialized")
        configurationEpochs.set(
          permissionId,
          (configurationEpochs.get(permissionId) ?? 0n) + 1n
        )
        const [addresses, weights, threshold] = decodeAbiParameters(
          [{ type: "address[]" }, { type: "uint24[]" }, { type: "uint24" }],
          data
        )
        let firstGuardian: Address = account
        let totalWeight = 0
        addresses.forEach((guardian, index) => {
          const weight = weights[index] ?? 0
          guardians.set(`${permissionId}:${guardian.toLowerCase()}`, {
            next: firstGuardian,
            weight
          })
          firstGuardian = guardian
          totalWeight += weight
        })
        weighted.set(permissionId, { firstGuardian, threshold, totalWeight })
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
    if (isAddressEqual(module, sliceWalletKernelAddresses.webAuthnSigner)) {
      if (!deviceKeys.delete(permissionId)) revert("NotInitialized")
    }
    if (
      isAddressEqual(module, sliceWalletKernelAddresses.weightedEcdsaSigner)
    ) {
      if (!weighted.delete(permissionId)) revert("NotInitialized")
      for (const key of [...guardians.keys()])
        if (key.startsWith(`${permissionId}:`)) guardians.delete(key)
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
        const decoded = decodeFunctionData({
          abi: kernelValidatorLifecycleAbi,
          data
        })
        if (decoded.functionName === "onUninstall") rootData = null
        else {
          if (rootData !== null) revert("AlreadyInitialized")
          rootData = decoded.args[0]
        }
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

  /** Kernel's validation of an operation, and the timelock's of a recovery's. */
  const validate = (operation: SliceWalletReplayableUserOperation) => {
    const hash = getSliceWalletReplayableOperationHash(operation)
    const { permissionId, validationType } = decodeKernelNonce(operation.nonce)
    if (!deployed) revert("AA20 account not deployed")
    if (validationType === kernelValidationType.root) {
      if (root === null || rootData === null) revert("InvalidVid")
      const signature = operation.signature
      const key =
        size(signature) === 96
          ? {
              x: BigInt(slice(signature, 32, 64)),
              y: BigInt(slice(signature, 64, 96))
            }
          : null
      if (
        key === null ||
        getSliceWalletP256SignerId(
          concat(["0x04", slice(signature, 32, 64), slice(signature, 64, 96)])
        ).toLowerCase() !== rootOwnerOf(rootData) ||
        signature !== signRootAccountChange(hash, key)
      )
        revert("AA24 signature error")
      return
    }
    if (permissionId === undefined) return revert("InvalidVid")
    const id = permissionId.toLowerCase() as Hex
    const info = validation(getKernelPermissionValidationId(id))
    if (!info.installed) revert("InvalidVid")
    if (
      isAddressEqual(info.signer, sliceWalletKernelAddresses.webAuthnSigner)
    ) {
      const key = deviceKeys.get(id)
      if (
        key === undefined ||
        operation.signature !== signDeviceAccountChange(hash, key)
      )
        revert("AA24 signature error")
      return
    }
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
      case "configurationHash":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "configurationHash",
          result: rootData === null ? zeroHash : keccak256(rootData)
        })
      case "webAuthnSignerStorage": {
        const key = deviceKeys.get(id(decoded.args[0]))
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "webAuthnSignerStorage",
          result: [key?.x ?? 0n, key?.y ?? 0n]
        })
      }
      case "soleOwner":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "soleOwner",
          result: (rootOwnerOf(rootData) as Address | null) ?? zeroAddress
        })
      case "weightedStorage": {
        // The root's, by the account alone; a permission's, by its id too.
        if (decoded.args.length === 1)
          return encodeFunctionResult({
            abi: viewAbi,
            functionName: "weightedStorage",
            result: rootStorageOf(rootData)
          })
        const stored = weighted.get(id(decoded.args[0] as Hex))
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "weightedStorage",
          result: [
            stored?.totalWeight ?? 0,
            stored?.threshold ?? 0,
            stored?.firstGuardian ?? zeroAddress
          ]
        })
      }
      case "guardian": {
        const stored = guardians.get(
          `${id(decoded.args[1])}:${decoded.args[0].toLowerCase()}`
        )
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "guardian",
          result: [stored?.weight ?? 0, stored?.next ?? zeroAddress]
        })
      }
      case "configurationEpoch":
        return encodeFunctionResult({
          abi: viewAbi,
          functionName: "configurationEpoch",
          result: configurationEpochs.get(id(decoded.args[0])) ?? 0n
        })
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

  return {
    /** The account's creation: its root and what it was created with. */
    deploy: (creation: SliceWalletAccountCreation) => {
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
    },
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
          rootData = data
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
     * calls ran (its nonce is used either way).
     */
    run: (operation: SliceWalletReplayableUserOperation) => {
      const saved = snapshot()
      try {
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
  const model = createAccountModel(account)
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
  const include = (operation: SliceWalletReplayableUserOperation) => {
    const success = model.run(operation)
    block += 1n
    included.set(
      getSliceWalletReplayableEntryPointHash({
        chainId,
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
