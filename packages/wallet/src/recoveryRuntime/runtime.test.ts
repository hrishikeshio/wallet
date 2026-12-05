import { beforeEach, describe, expect, it, mock, spyOn } from "bun:test"
import {
  iEntryPointAbi,
  timelockPolicyAbi,
  weightedSignerAbi,
  weightedValidatorAbi
} from "@slicekit/abi/wallet"
import {
  type Address,
  bytesToHex,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  type EIP1193Provider,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionData,
  encodeFunctionResult,
  getAbiItem,
  type Hex,
  hexToBigInt,
  isAddressEqual,
  keccak256,
  multicall3Abi,
  nonceManager,
  numberToHex,
  pad,
  parseTransaction,
  recoverTransactionAddress,
  slice,
  toHex,
  zeroAddress,
  zeroHash
} from "viem"
import {
  entryPoint09Abi,
  entryPoint09Address,
  toPackedUserOperation,
  toWebAuthnAccount
} from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { base, mainnet } from "viem/chains"
import { SliceWalletUserGestureRequiredError } from "../ceremony/broker"
import { decodeKernelCalls } from "../kernel/execution"
import { encodeSliceWalletRootValidatorData } from "../protocol/accountPrediction"
import { getSliceWalletCompositeKeyDigest } from "../protocol/compositeKey"
import {
  buildRecoveryPermissionInitConfig,
  createRecoveryCallPolicy,
  createSliceWalletRecoveryGuardians,
  createSliceWalletRecoveryKeyGuardians,
  encodeSliceWalletRecoveryGuardianSignature,
  encodeSliceWalletSecp256k1Approval,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryConfigurationHash,
  getSliceWalletRecoveryFinalizationTypedData,
  getSliceWalletRecoveryGuardianId,
  getSliceWalletRecoveryPermissionGeneration,
  getSliceWalletSignerId,
  normalizeSliceWalletRecoveryGuardians,
  predictSliceWalletKernelAccountAddress,
  readSliceWalletKeyApproval,
  recoverSliceWalletRecoveryApprovalSigner,
  type SliceWalletProtocolValue,
  type SliceWalletRecoveryGuardians,
  sliceRecoveryTimelockDelaySec,
  sliceRecoveryTimelockExpirationSec,
  sliceWalletKernelAddresses,
  sliceWalletTimelockPolicyAddress,
  splitSliceWalletWeightedApprovals
} from "../protocol/index"
import {
  getKernelPermissionValidationId,
  getKernelReplayableRootNonceKey,
  getKernelUserOperationSigningHash,
  getKernelValidatorValidationId,
  kernelRootAbi,
  kernelValidationInfoAbi,
  kernelValidatorLifecycleAbi,
  resolveSliceWalletDeployment,
  sliceWalletKernelV4Ep09R1DeploymentProfileId,
  splitKernelNonce
} from "../protocol/kernel"
import { sliceWalletLeanSphincsSignatureBytes } from "../protocol/leanSphincs"
import { getSliceWalletOwnerId } from "../protocol/ownerKey"
import {
  getTestLeanSphincsSigner,
  testOwnerKey
} from "../protocol/test/testOwnerKey"
import {
  getSliceWalletRootApprovalHash,
  getSliceWalletRootInstallHash,
  readSliceWalletRootInstallData,
  sliceWalletRootCreationSalt
} from "../protocol/weightedRoot"
import {
  attachSliceWalletRecoverySignature,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  type buildRecoveryUserOperation,
  getSliceWalletRecoveryNonceKey,
  parseSliceWalletRecoveryNonce
} from "../recovery"
import { signSliceWalletRecoveryPasskeyTypedData } from "../recoveryApprovals"
import { encodeSliceWalletRecoveryCode } from "../recoveryCode"
import { createSliceWalletRecoveryCodeSigner } from "../recoveryCodeKeys"
import {
  formatSliceWalletExistingCredentialAuthorization,
  getSliceWalletCredentialIdHash
} from "../registry"
import { toSliceWalletPasskeyAssertion } from "../rootValidator"
import {
  encodeSliceWalletChangeCallData,
  getSliceWalletReplayableEntryPointHash,
  getSliceWalletReplayableOperationHash,
  toSliceWalletReplayableViemUserOperation
} from "../rotation/operation"
import { serializeSliceWalletReplayableUserOperation } from "../rotation/serialization"
import { parseJsonRpcPayload } from "../rpc/readPayload"
import { createTestOwner, testOwnerSigner } from "../test/testOwner"
import type { SliceWalletOwnerSigner } from "../types/account"
import type {
  CreateSliceWalletRecoveryRuntimeParameters,
  SliceWalletRecoveryApprove,
  SliceWalletRecoveryRegistration,
  SliceWalletRecoverySession
} from "../types/recoveryRuntime"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import {
  drawSliceWalletRecoveryRequestKeys,
  selectSliceWalletRecoveryRequestKey,
  sliceWalletRecoveryRequestKeyCandidates
} from "./context"
import {
  SliceWalletRecoveryCancelledError,
  SliceWalletRecoveryIncompleteError
} from "./errors"
import {
  assertSliceWalletRecoveryProposalCallData,
  invalidateSliceWalletRecoveredRootAuthorizations
} from "./execution"
import {
  createSliceWalletRecoveryRuntime,
  parseSliceWalletRecoveredRoot,
  restoreSliceWalletPendingRecovery,
  sliceWalletRecoveryStorageKeys
} from "./runtime"
import {
  parseSliceWalletRecoverySession,
  saveSliceWalletRecoverySession,
  sliceWalletRecoverySessionStorageKey
} from "./session"
import {
  getSliceWalletRecoveryWalletCandidates,
  unlockSliceWalletRecoveryKey,
  unlockSliceWalletRecoveryWallet
} from "./unlock"

/** Slice ID's origin, where guardians' passkeys sign. */
const idOrigin = "https://id.slice.so"
const recoverySeed = `0x${"33".repeat(32)}` as const
const leanSphincs = getTestLeanSphincsSigner()
// The recovery key: one guardian, the composite key of its secp256k1 key,
// which also pays, and its leanSPHINCS key.
const recoveryKey = await createSliceWalletRecoveryCodeSigner({
  leanSphincs,
  recoverySeed
})
const payerAddress = recoveryKey.account.address
const codeKey = {
  address: recoveryKey.account.address,
  kind: "recovery-code",
  leanSphincs: recoveryKey.leanSphincsKey
} as const
const guardianAddress = getSliceWalletRecoveryGuardianId(codeKey)
const keyGuardians = createSliceWalletRecoveryKeyGuardians(codeKey)
const credential = {
  credentialIdHash: getSliceWalletCredentialIdHash("AQIDBAUGBwgJCgsMDQ4PEA"),
  publicKey: testOwnerKey(`0x04${"22".repeat(64)}`)
} as const
const keyAccount = await predictSliceWalletKernelAccountAddress({
  chainId: base.id,
  credential,
  recoveryGuardians: keyGuardians
})
const fixedRecoveryCode = encodeSliceWalletRecoveryCode({
  account: keyAccount,
  accountIndex: 0,
  chainId: base.id,
  credentialIdHash: credential.credentialIdHash,
  credentialPublicKey: credential.publicKey,
  recoveryGuardians: keyGuardians,
  recoverySeed
})
const testRecoveryGas = {
  callGasLimit: 1n,
  maxFeePerGas: 1n,
  maxPriorityFeePerGas: 1n,
  preVerificationGas: 1n,
  verificationGasLimit: 1n
}
/** A stand-in for the host's sign-out call (ERC-8128's `advanceEpoch`). */
const invalidationCall = {
  data: "0xabcdef01",
  to: "0x8128812881288128812881288128812881288128",
  value: 0n
} as const
const replacement = {
  id: "replacement-passkey",
  publicKey: testOwnerKey(`0x04${"55".repeat(64)}`)
} as const
const replacementCredential = {
  credentialId: replacement.id,
  credentialIdHash: getSliceWalletCredentialIdHash(replacement.id),
  credentialPublicKey: replacement.publicKey,
  rootSalt: `0x${"5a".repeat(32)}` as const
}
/** The root's owner a chain holds when `publicKey`'s owner holds it alone. */
const ownerOf = (publicKey: Hex) =>
  getSliceWalletOwnerId(publicKey).toLowerCase() as Hex
const deployment = resolveSliceWalletDeployment({ chainId: base.id })
/** The owners of a root's install data, lowercased as signer ids are. */
const rootOwnersOf = (data: Hex) =>
  (readSliceWalletRootInstallData(data)?.owners ?? []).map(
    (owner) => owner.toLowerCase() as Hex
  )
/** The single owner of a root's install data, or null for several. */
const rootOwnerOf = (data: Hex) => {
  const owners = rootOwnersOf(data)
  return owners.length === 1 ? (owners[0] ?? null) : null
}
/** The install hash of `publicKey`'s owner alone under `salt`. */
const installHashOf = (publicKey: Hex, salt: Hex) =>
  getSliceWalletRootInstallHash({ owners: [{ publicKey }], salt })
const signerModule = deployment.manifest.contracts.weightedSigner.address

const createStorage = () => {
  const values = new Map<string, string>()
  return {
    clear: () => values.clear(),
    getItem: (key: string) => values.get(key) ?? null,
    get length() {
      return values.size
    },
    key: (index: number) => [...values.keys()][index] ?? null,
    removeItem: (key: string) => {
      values.delete(key)
    },
    setItem: (key: string, value: string) => {
      values.set(key, value)
    }
  } satisfies Storage
}

type Proposal = { status: number; validAfter: bigint; validUntil: bigint }
type Log = {
  address: Address
  blockNumber: bigint
  data: Hex
  topics: Hex[]
  transactionHash: Hex
}

const userOperationEvent = getAbiItem({
  abi: entryPoint09Abi,
  name: "UserOperationEvent"
})

/** The operation a packed one stands for, as the runtime built it. */
const unpack = (packed: {
  accountGasLimits: Hex
  callData: Hex
  gasFees: Hex
  nonce: bigint
  preVerificationGas: bigint
  sender: Address
  signature: Hex
}): SliceWalletReplayableUserOperation => ({
  callData: packed.callData,
  callGasLimit: hexToBigInt(slice(packed.accountGasLimits, 16, 32)),
  maxFeePerGas: hexToBigInt(slice(packed.gasFees, 16, 32)),
  maxPriorityFeePerGas: hexToBigInt(slice(packed.gasFees, 0, 16)),
  nonce: packed.nonce,
  preVerificationGas: packed.preVerificationGas,
  sender: packed.sender,
  signature: packed.signature,
  verificationGasLimit: hexToBigInt(slice(packed.accountGasLimits, 0, 16))
})

/**
 * An in-memory chain for one account, as the runtime reaches it over RPC:
 * EntryPoint's nonces and `handleOps`, KernelFactory's deployment, the root
 * validator's key, TimelockPolicy's proposals and the guardian signer. It
 * validates what a recovery relies on (nonces, each key a sequence of its
 * own; the guardians' approvals of the configuration the chain holds; a
 * proposal's window; a creation that charges nothing) and bounded
 * guardian/deployment discovery. Every request must pass the policy of
 * Slice ID's RPC.
 */
const createChain = ({
  account,
  chainId,
  creationGuardians,
  now: start,
  permissionId: createdPermissionId
}: {
  account: Address
  chainId: number
  /** The guardians the account's creation installs; null for none. */
  creationGuardians: SliceWalletRecoveryGuardians | null
  now: bigint
  /** The recovery permission the guardians sign for. */
  permissionId: Hex | null
}) => {
  // The id the account holds its guardians under: its creation's, until a
  // test sets them up again under another generation.
  let permissionId = createdPermissionId
  /** Whether a module's 32-byte id is the held permission's. */
  const holds = (id: Hex) =>
    permissionId !== null &&
    id.toLowerCase() === pad(permissionId, { dir: "right", size: 32 })
  let now = start
  let blockNumber = 1n
  let deployed = false
  /** The root's install data as WeightedValidator took it, or null. */
  let root: Hex | null = null
  let guardians: SliceWalletRecoveryGuardians | null = null
  /**
   * The configuration hash WeightedSigner holds for the guardians: the
   * keccak of their install data under the held id's generation.
   */
  let configuration: Hex = zeroHash
  const configure = () => {
    configuration =
      guardians === null || permissionId === null
        ? zeroHash
        : getSliceWalletRecoveryConfigurationHash({
            // Guardians the id isn't a setup of hold their own data.
            generation:
              getSliceWalletRecoveryPermissionGeneration({
                chainId,
                permissionId,
                recoveryGuardians: guardians
              }) ?? 0,
            recoveryGuardians: guardians
          })
  }
  let authorizationEpoch = 1
  const nonces = new Map<bigint, bigint>()
  const proposals = new Map<string, Proposal>()
  const transactionCounts = new Map<string, number>()
  const balances = new Map<string, bigint>()
  const transactions = new Map<
    Hex,
    {
      blockNumber: bigint
      from: Address
      input: Hex
      logs: Log[]
      status: boolean
      to: Address
    }
  >()
  const refused: string[] = []
  /** Each transaction sent: "deploy" or "handleOps". */
  const sent: string[] = []
  /** The operations each `handleOps` ran, in order. */
  const operations: SliceWalletReplayableUserOperation[] = []
  const faults = {
    /** Every request fails: the chain's RPC is down. */
    unreachable: false,
    unreachableDeploys: 0,
    unreachableSends: 0,
    unreadableRecoveryAuthority: false,
    recoveryAuthority: true
  }
  const proposalKey = (callData: Hex, nonce: bigint) =>
    `${callData.toLowerCase()}:${nonce}`

  const deploy = (transactionHash: Hex) => {
    if (deployed) return []
    deployed = true
    root = encodeSliceWalletRootValidatorData(credential)
    if (creationGuardians !== null) {
      guardians = normalizeSliceWalletRecoveryGuardians(creationGuardians)
      configure()
    }
    return [
      {
        address: sliceWalletKernelAddresses.factory,
        blockNumber,
        data: "0x" as Hex,
        topics: [
          keccak256(toHex("KernelDeployed(address)")),
          pad(account, { size: 32 })
        ],
        transactionHash
      }
    ]
  }

  /** Whether an operation runs on one of the recovery permission's request keys. */
  const isRecovery = (userOperation: SliceWalletReplayableUserOperation) =>
    permissionId !== null &&
    parseSliceWalletRecoveryNonce(
      userOperation.nonce
    )?.permissionId.toLowerCase() === permissionId.toLowerCase()

  /**
   * A recovery operation's signature, as WeightedSigner reads it in
   * replayable mode: packed approvals over the operation, then one over its
   * hash, every one a guardian's and binding the configuration this chain
   * holds, their weights reaching the threshold. Throws otherwise.
   */
  const authorize = async (
    userOperation: SliceWalletReplayableUserOperation
  ) => {
    const fail = () => {
      throw new Error("AA24 signature error")
    }
    // A request's operation names its permission in its nonce: Kernel
    // validates none for a permission it doesn't hold.
    if (
      !isRecovery(userOperation) &&
      parseSliceWalletRecoveryNonce(userOperation.nonce) !== null
    )
      return fail()
    const held = permissionId
    if (!isRecovery(userOperation) || held === null) return
    if (guardians === null) return fail()
    const [signatures] = decodeAbiParameters(
      [{ type: "bytes[]" }],
      userOperation.signature
    )
    let approvals: Hex[]
    try {
      approvals = splitSliceWalletWeightedApprovals(signatures.at(-1) ?? "0x")
    } catch {
      return fail()
    }
    const unsigned = { ...userOperation, signature: "0x" as Hex }
    const signers = await Promise.all(
      approvals.map((approval, index) =>
        recoverSliceWalletRecoveryApprovalSigner({
          approval,
          // Where the test passkeys sign: no verifier on chain checks it.
          idOrigin,
          typedData:
            index === approvals.length - 1
              ? getSliceWalletRecoveryFinalizationTypedData({
                  configuration,
                  replayable: true,
                  signerModule,
                  userOperationHash:
                    getSliceWalletReplayableOperationHash(unsigned)
                })
              : getSliceWalletRecoveryApprovalTypedData({
                  configuration,
                  operation: unsigned,
                  permissionId: held,
                  signerModule
                })
        })
      )
    )
    const weight = signers.reduce(
      (total, address) =>
        total +
        (address === null
          ? Number.NaN
          : (guardians?.guardians.find((guardian) =>
              isAddressEqual(guardian.address, address)
            )?.weight ?? Number.NaN)),
      0
    )
    if (
      new Set(signers.map((address) => address?.toLowerCase())).size !==
        signers.length ||
      !(weight >= guardians.threshold)
    )
      fail()
  }

  /** Runs one operation as EntryPoint and the account would, or throws. */
  const run = (
    userOperation: SliceWalletReplayableUserOperation,
    transactionHash: Hex
  ): Log => {
    if (!deployed) throw new Error("AA20 account not deployed")
    const { key, sequence } = splitKernelNonce(userOperation.nonce)
    if ((nonces.get(key) ?? 0n) !== sequence)
      throw new Error("AA25 invalid account nonce")
    if (userOperation.signature === "0x") throw new Error("AA24 signature")
    const calls = decodeKernelCalls(userOperation.callData)
    const recovery = isRecovery(userOperation)
    let creation: { callData: Hex; nonce: bigint } | null = null
    let execution: Proposal | null = null
    if (recovery) {
      const [call] = calls
      const created =
        calls.length === 1 &&
        call !== undefined &&
        isAddressEqual(call.to, sliceWalletTimelockPolicyAddress)
          ? decodeFunctionData({
              abi: timelockPolicyAbi,
              data: call.data ?? "0x"
            })
          : null
      if (created?.functionName === "createProposal") {
        if (guardians === null) throw new Error("AA24 no recovery")
        if (userOperation.maxFeePerGas !== 0n)
          throw new Error("AA24 a proposal must charge nothing")
        const [, callData, nonce] = created.args
        if (proposals.has(proposalKey(callData, nonce)))
          throw new Error("ProposalNotPending")
        creation = { callData, nonce }
      } else {
        execution =
          proposals.get(
            proposalKey(userOperation.callData, userOperation.nonce)
          ) ?? null
        if (
          execution?.status !== 1 ||
          now <= execution.validAfter ||
          now > execution.validUntil
        )
          throw new Error("AA22 expired or not due")
      }
    }
    nonces.set(key, sequence + 1n)
    // Kernel's default batch reverts whole: a cancel of a proposal that
    // isn't pending takes every other call of the operation with it. The
    // operation's own nonce is used all the same.
    const reverted =
      creation === null &&
      calls.some((call) => {
        if (!isAddressEqual(call.to, sliceWalletTimelockPolicyAddress))
          return false
        const cancelled = decodeFunctionData({
          abi: timelockPolicyAbi,
          data: call.data ?? "0x"
        })
        if (cancelled.functionName !== "cancelProposal") return false
        const [, , callData, nonce] = cancelled.args
        return proposals.get(proposalKey(callData, nonce))?.status !== 1
      })
    if (creation !== null)
      proposals.set(proposalKey(creation.callData, creation.nonce), {
        status: 1,
        validAfter: now + BigInt(sliceRecoveryTimelockDelaySec),
        validUntil:
          now +
          BigInt(sliceRecoveryTimelockDelaySec) +
          BigInt(sliceRecoveryTimelockExpirationSec)
      })
    else if (!reverted) {
      if (execution !== null) execution.status = 2
      for (const call of calls) {
        if (isAddressEqual(call.to, deployment.rootValidator)) {
          const { args, functionName } = decodeFunctionData({
            abi: kernelValidatorLifecycleAbi,
            data: call.data ?? "0x"
          })
          if (functionName === "onUninstall") root = null
          else root = args[0]
        } else if (isAddressEqual(call.to, entryPoint09Address)) {
          const { args } = decodeFunctionData({
            abi: entryPoint09Abi,
            data: call.data ?? "0x"
          })
          const burned = args?.[0] as bigint
          nonces.set(burned, (nonces.get(burned) ?? 0n) + 1n)
        } else if (isAddressEqual(call.to, sliceWalletTimelockPolicyAddress)) {
          const cancelled = decodeFunctionData({
            abi: timelockPolicyAbi,
            data: call.data ?? "0x"
          })
          if (cancelled.functionName === "cancelProposal") {
            const [, , callData, nonce] = cancelled.args
            const proposal = proposals.get(proposalKey(callData, nonce))
            if (proposal?.status === 1) proposal.status = 3
          }
        } else if (isAddressEqual(call.to, invalidationCall.to)) {
          authorizationEpoch += 1
        }
      }
    }
    operations.push(userOperation)
    return {
      address: entryPoint09Address,
      blockNumber,
      data: encodeAbiParameters(
        [
          { type: "uint256" },
          { type: "bool" },
          { type: "uint256" },
          { type: "uint256" }
        ],
        [userOperation.nonce, !reverted, 0n, 1n]
      ),
      topics: encodeEventTopics({
        abi: [userOperationEvent],
        args: {
          paymaster: zeroAddress,
          sender: account,
          userOpHash: getSliceWalletReplayableEntryPointHash({
            chainId,
            userOperation
          })
        },
        eventName: "UserOperationEvent"
      }) as Hex[],
      transactionHash
    }
  }

  const send = async (raw: Hex) => {
    const transaction = parseTransaction(raw)
    const from = await recoverTransactionAddress({
      serializedTransaction: raw as never
    })
    const to = transaction.to ?? zeroAddress
    const input = transaction.data ?? "0x"
    const transactionHash = keccak256(raw)
    const count = transactionCounts.get(from.toLowerCase()) ?? 0
    /** As a node does: a sender's transaction runs at its next nonce only. */
    const assertNextNonce = () => {
      if (transaction.nonce !== count)
        throw new Error(
          `nonce too ${(transaction.nonce ?? 0) > count ? "high" : "low"}: next nonce ${count}, tx nonce ${transaction.nonce}`
        )
    }
    let kind = "call"
    let logs: Log[] = []
    let status = true
    if (isAddressEqual(to, sliceWalletKernelAddresses.factory)) {
      if (faults.unreachableDeploys > 0) {
        faults.unreachableDeploys -= 1
        throw new Error(`Chain ${chainId} is unreachable.`)
      }
      assertNextNonce()
      kind = "deploy"
      logs = deploy(transactionHash)
    } else if (isAddressEqual(to, entryPoint09Address)) {
      const call = decodeFunctionData({ abi: entryPoint09Abi, data: input })
      kind = call.functionName
      if (call.functionName === "handleOps" && faults.unreachableSends > 0) {
        faults.unreachableSends -= 1
        throw new Error(`Chain ${chainId} is unreachable.`)
      }
      assertNextNonce()
      if (call.functionName === "handleOps") {
        try {
          const packed = (
            call.args[0] as readonly Parameters<typeof unpack>[0][]
          ).map(unpack)
          for (const operation of packed) await authorize(operation)
          logs = packed.map((operation) => run(operation, transactionHash))
        } catch {
          status = false
        }
      }
    } else assertNextNonce()
    transactionCounts.set(from.toLowerCase(), count + 1)
    transactions.set(transactionHash, {
      blockNumber,
      from,
      input,
      logs,
      status,
      to
    })
    sent.push(kind)
    blockNumber += 1n
    return transactionHash
  }

  /** WeightedValidator's views the chain answered, in order. */
  const rootReads: string[] = []
  const call = ({ data, to }: { data: Hex; to: Address }): Hex => {
    if (isAddressEqual(to, account)) {
      if (!deployed) return "0x"
      // Kernel's root: WeightedValidator, once the account has code.
      if (
        data ===
        encodeFunctionData({ abi: kernelRootAbi, functionName: "root" })
      )
        return encodeFunctionResult({
          abi: kernelRootAbi,
          functionName: "root",
          result: getKernelValidatorValidationId(deployment.rootValidator)
        })
      if (faults.unreadableRecoveryAuthority) return "0x"
      const decoded = decodeFunctionData({ abi: kernelValidationInfoAbi, data })
      if (decoded.functionName !== "validationInfo")
        throw new Error("Unexpected account view.")
      return encodeFunctionResult({
        abi: kernelValidationInfoAbi,
        functionName: "validationInfo",
        result: {
          nonce: 1,
          installed:
            faults.recoveryAuthority &&
            guardians !== null &&
            permissionId !== null &&
            decoded.args[0].toLowerCase() ===
              getKernelPermissionValidationId(permissionId).toLowerCase(),
          scopedExecutionHook: zeroAddress,
          signer: signerModule,
          policies: [
            deployment.manifest.contracts.scopedCallPolicy.address,
            deployment.manifest.contracts.timelockPolicy.address
          ]
        }
      })
    }
    if (
      !isAddressEqual(to, entryPoint09Address) &&
      !isAddressEqual(to, sliceWalletTimelockPolicyAddress) &&
      !isAddressEqual(to, signerModule) &&
      !isAddressEqual(to, deployment.rootValidator)
    ) {
      const decoded = decodeFunctionData({ abi: multicall3Abi, data })
      if (decoded.functionName !== "aggregate3")
        throw new Error("Unexpected multicall.")
      return encodeFunctionResult({
        abi: multicall3Abi,
        functionName: "aggregate3",
        result: decoded.args[0].map(({ target, callData }) => ({
          success: true,
          returnData: call({ to: target, data: callData })
        }))
      })
    }
    if (isAddressEqual(to, entryPoint09Address)) {
      try {
        const decoded = decodeFunctionData({
          abi: iEntryPointAbi,
          data
        })
        if (decoded.functionName !== "getNonce")
          throw new Error(`Unexpected EntryPoint call: ${decoded.functionName}`)
        const key = decoded.args[1]
        return encodeFunctionResult({
          abi: iEntryPointAbi,
          functionName: "getNonce",
          result: (key << 64n) | (nonces.get(key) ?? 0n)
        })
      } catch {
        return encodeAbiParameters([{ type: "uint256" }], [0n])
      }
    }
    if (isAddressEqual(to, sliceWalletTimelockPolicyAddress)) {
      const decoded = decodeFunctionData({ abi: timelockPolicyAbi, data })
      if (decoded.functionName === "timelockConfig")
        return encodeFunctionResult({
          abi: timelockPolicyAbi,
          functionName: "timelockConfig",
          result:
            deployed && guardians !== null && holds(decoded.args[0])
              ? [
                  sliceRecoveryTimelockDelaySec,
                  sliceRecoveryTimelockExpirationSec,
                  zeroAddress,
                  true
                ]
              : [0, 0, zeroAddress, false]
        })
      if (decoded.functionName === "getProposal") {
        const [, callData, nonce] = decoded.args
        const proposal = proposals.get(proposalKey(callData, nonce))
        return encodeFunctionResult({
          abi: timelockPolicyAbi,
          functionName: "getProposal",
          result: [
            proposal?.status ?? 0,
            proposal?.validAfter ?? 0n,
            proposal?.validUntil ?? 0n
          ]
        })
      }
    }
    if (isAddressEqual(to, signerModule)) {
      const decoded = decodeFunctionData({ abi: weightedSignerAbi, data })
      if (
        decoded.functionName !== "configurationHash" &&
        decoded.functionName !== "signers" &&
        decoded.functionName !== "weightedStorage"
      )
        throw new Error(`Unexpected signer call: ${decoded.functionName}`)
      // The signer keeps a permission's guardians under its id alone.
      const held = holds(
        decoded.functionName === "signers" ? decoded.args[1] : decoded.args[0]
      )
      const list = held ? (guardians?.guardians ?? []) : []
      if (decoded.functionName === "configurationHash")
        return encodeFunctionResult({
          abi: weightedSignerAbi,
          functionName: "configurationHash",
          result: held ? configuration : zeroHash
        })
      if (decoded.functionName === "weightedStorage")
        return encodeFunctionResult({
          abi: weightedSignerAbi,
          functionName: "weightedStorage",
          result: [
            list.reduce((total, { weight }) => total + weight, 0),
            held ? (guardians?.threshold ?? 0) : 0,
            list[0]?.address ?? account
          ]
        })
      const index = list.findIndex(({ address }) =>
        isAddressEqual(address, decoded.args[0] as Address)
      )
      return encodeFunctionResult({
        abi: weightedSignerAbi,
        functionName: "signers",
        result: [list[index]?.weight ?? 0, list[index + 1]?.address ?? account]
      })
    }
    if (isAddressEqual(to, deployment.rootValidator)) {
      const decoded = decodeFunctionData({
        abi: weightedValidatorAbi,
        data
      })
      rootReads.push(decoded.functionName)
      if (decoded.functionName === "configurationHash")
        return encodeFunctionResult({
          abi: weightedValidatorAbi,
          functionName: "configurationHash",
          result: root === null ? zeroHash : keccak256(root)
        })
      if (decoded.functionName === "installHash")
        return encodeFunctionResult({
          abi: weightedValidatorAbi,
          functionName: "installHash",
          result: root === null ? zeroHash : keccak256(root)
        })
      if (decoded.functionName === "weightedStorage") {
        const owners = root === null ? [] : rootOwnersOf(root)
        return encodeFunctionResult({
          abi: weightedValidatorAbi,
          functionName: "weightedStorage",
          result: [
            owners.length,
            owners.length > 0 ? 1 : 0,
            owners[0] ?? zeroAddress,
            owners.length
          ]
        })
      }
      if (decoded.functionName === "owners") {
        const owned =
          root !== null &&
          rootOwnersOf(root).includes(decoded.args[0].toLowerCase() as Hex)
        return encodeFunctionResult({
          abi: weightedValidatorAbi,
          functionName: "owners",
          result: [owned ? 1 : 0, owned ? account : zeroAddress, false]
        })
      }
    }
    throw new Error(`Unexpected call to ${to}.`)
  }

  const toLog = (event: Log, logIndex: number) => ({
    address: event.address,
    blockHash: pad(numberToHex(event.blockNumber), { size: 32 }),
    blockNumber: numberToHex(event.blockNumber),
    data: event.data,
    logIndex: numberToHex(logIndex),
    removed: false,
    topics: event.topics,
    transactionHash: event.transactionHash,
    transactionIndex: "0x0"
  })

  const methods: string[] = []
  const request = async ({
    method,
    params
  }: {
    method: string
    params?: unknown
  }): Promise<unknown> => {
    methods.push(method)
    if (faults.unreachable) throw new Error(`Chain ${chainId} is unreachable.`)
    const args = (params ?? []) as readonly never[]
    if (
      parseJsonRpcPayload({
        id: 1,
        jsonrpc: "2.0",
        method,
        params: args
      } as never) === null
    )
      refused.push(method)
    switch (method) {
      case "eth_chainId":
        return numberToHex(chainId)
      case "eth_blockNumber":
        return numberToHex(blockNumber)
      case "eth_getBlockByNumber":
        return {
          baseFeePerGas: "0x1",
          difficulty: "0x0",
          extraData: "0x",
          gasLimit: "0x1c9c380",
          gasUsed: "0x0",
          hash: pad(numberToHex(blockNumber), { size: 32 }),
          logsBloom: `0x${"00".repeat(256)}`,
          miner: zeroAddress,
          nonce: "0x0000000000000000",
          number: numberToHex(blockNumber),
          parentHash: pad("0x0", { size: 32 }),
          timestamp: numberToHex(now),
          transactions: []
        }
      case "eth_maxPriorityFeePerGas":
      case "eth_gasPrice":
        return "0x1"
      case "eth_estimateGas":
        return "0x30000"
      case "eth_getTransactionCount": {
        const [address] = args as unknown as [string]
        return numberToHex(transactionCounts.get(address.toLowerCase()) ?? 0)
      }
      case "eth_getBalance": {
        const [address] = args as unknown as [string]
        return numberToHex(balances.get(address.toLowerCase()) ?? 10n ** 20n)
      }
      case "eth_getCode":
        return deployed ? "0x01" : "0x"
      case "eth_call":
        return call((args as unknown as [{ data: Hex; to: Address }])[0])
      case "eth_sendRawTransaction":
        return send((args as unknown as [Hex])[0])
      case "eth_getTransactionReceipt": {
        const hash = (args as unknown as [Hex])[0]
        const transaction = transactions.get(hash)
        if (transaction === undefined) return null
        return {
          blockHash: pad(numberToHex(transaction.blockNumber), { size: 32 }),
          blockNumber: numberToHex(transaction.blockNumber),
          contractAddress: null,
          cumulativeGasUsed: "0x1",
          effectiveGasPrice: "0x1",
          from: transaction.from,
          gasUsed: "0x1",
          logs: transaction.logs.map(toLog),
          logsBloom: `0x${"00".repeat(256)}`,
          status: transaction.status ? "0x1" : "0x0",
          to: transaction.to,
          transactionHash: hash,
          transactionIndex: "0x0",
          type: "0x2"
        }
      }
      case "eth_getTransactionByHash": {
        const hash = (args as unknown as [Hex])[0]
        const transaction = transactions.get(hash)
        if (transaction === undefined) return null
        return {
          blockHash: pad(numberToHex(transaction.blockNumber), { size: 32 }),
          blockNumber: numberToHex(transaction.blockNumber),
          from: transaction.from,
          gas: "0x1",
          gasPrice: "0x1",
          hash,
          input: transaction.input,
          nonce: "0x0",
          r: pad("0x01", { size: 32 }),
          s: pad("0x01", { size: 32 }),
          to: transaction.to,
          transactionIndex: "0x0",
          type: "0x0",
          v: "0x1b",
          value: "0x0"
        }
      }
      case "eth_getLogs":
        // Recovery reads current state alone: a log query is a bug.
        throw new Error("Recovery asked for logs.")
      default:
        throw Object.assign(new Error(`Method ${method} is not supported.`), {
          code: -32601
        })
    }
  }

  return {
    /** Advances the chain's clock. */
    advance: (seconds: bigint) => {
      now += seconds
    },
    get authorizationEpoch() {
      return authorizationEpoch
    },
    chainId,
    /** Deploys the account as its creation would, before any test step. */
    deploy: () => {
      deploy(keccak256(toHex(`${chainId}:seed-deploy`)))
      blockNumber += 1n
    },
    get deployed() {
      return deployed
    },
    faults,
    /** Runs a signed operation as anyone could, outside the runtime. */
    include: (userOperation: SliceWalletReplayableUserOperation) => {
      const transactionHash = keccak256(
        toHex(`${chainId}:outside:${blockNumber}`)
      )
      const log = run(userOperation, transactionHash)
      transactions.set(transactionHash, {
        blockNumber,
        from: payerAddress,
        input: encodeFunctionData({
          abi: entryPoint09Abi,
          args: [
            [
              toPackedUserOperation(
                toSliceWalletReplayableViemUserOperation(userOperation)
              )
            ],
            payerAddress
          ],
          functionName: "handleOps"
        }),
        logs: [log],
        status: true,
        to: entryPoint09Address
      })
      blockNumber += 1n
    },
    network: {
      batchFetch: async () => [],
      chain: chainId === mainnet.id ? mainnet : base,
      // As Slice ID connects: no `eth_fillTransaction` probe.
      transport: custom({ request } as EIP1193Provider, {
        methods: { exclude: ["eth_fillTransaction"] }
      })
    },
    methods,
    /** Where an EntryPoint key of the account stands. */
    nonce: (key: bigint) => nonces.get(key) ?? 0n,
    get lastMinedBlock() {
      return Number(blockNumber - 1n)
    },
    operations,
    proposals,
    /**
     * Sends a signed recovery operation as anyone holding its bytes could:
     * it runs only if this chain validates it (its nonce, and the
     * guardians' approvals of this chain's configuration), and rejects
     * otherwise.
     */
    replay: async (userOperation: SliceWalletReplayableUserOperation) => {
      await authorize(userOperation)
      const transactionHash = keccak256(
        toHex(`${chainId}:replay:${blockNumber}`)
      )
      run(userOperation, transactionHash)
      blockNumber += 1n
    },
    /** The configuration hash WeightedSigner holds for the guardians. */
    configurationOf: () => configuration,
    /** What WeightedSigner holds for the permission, whatever its guardians. */
    setConfiguration: (next: Hex) => {
      configuration = next
    },
    /** The guardians, set up again under another id of their permission. */
    setPermissionId: (next: Hex) => {
      permissionId = next
      configure()
    },
    setGuardians: (next: SliceWalletRecoveryGuardians) => {
      guardians = normalizeSliceWalletRecoveryGuardians(next)
      configure()
    },
    refused,
    rootReads,
    /** The owner holding the root alone, as its id, or null. */
    get root() {
      return root === null ? null : rootOwnerOf(root)
    },
    /** The root's install data, as the account took it. */
    get rootData() {
      return root
    },
    sent,
    setBalance: (address: Address, value: bigint) =>
      balances.set(address.toLowerCase(), value),
    /** The transactions of a sender the chain took: its next nonce. */
    transactionCount: (address: Address) =>
      transactionCounts.get(address.toLowerCase()) ?? 0
  }
}

const permissionIdOf = async (
  recoveryGuardians: SliceWalletRecoveryGuardians
) =>
  (await buildRecoveryPermissionInitConfig({ recoveryGuardians })).permissionId

/** Ethereum (sign-ins, clock at 1000) and Base (the wallet, at 1004). */
const createChains = async ({
  account,
  creationGuardians
}: {
  account: Address
  creationGuardians: SliceWalletRecoveryGuardians | null
}) => {
  const permissionId =
    creationGuardians === null ? null : await permissionIdOf(creationGuardians)
  return [
    createChain({
      account,
      chainId: mainnet.id,
      creationGuardians,
      now: 1_000n,
      permissionId
    }),
    createChain({
      account,
      chainId: base.id,
      creationGuardians,
      now: 1_004n,
      permissionId
    })
  ] as const
}

/**
 * The recovered owner's signer, as the app gives one: one prompt of the
 * passkey `credentialId` (`withPasskeyAssertions`' browser) for its
 * assertion, and a leanSPHINCS signature of its full size. The chains here
 * check no signature, only that there is one.
 */
const signOwner =
  (credentialId: string): SliceWalletOwnerSigner =>
  async (challenge) => ({
    assertion: toSliceWalletPasskeyAssertion(
      await toWebAuthnAccount({
        credential: {
          id: credentialId,
          publicKey: slice(replacement.publicKey, 0, 65)
        },
        rpId: "localhost"
      }).sign({ hash: challenge })
    ),
    leanSphincsSignature: `0x${"bb".repeat(sliceWalletLeanSphincsSignatureBytes)}`
  })

const runtimeOptions = (
  chains: readonly ReturnType<typeof createChain>[],
  overrides: Partial<CreateSliceWalletRecoveryRuntimeParameters> = {}
) =>
  ({
    authorizations: {
      chainId: mainnet.id,
      invalidationCall,
      readEpoch: async (client) => {
        const chainId = await client.getChainId()
        return (
          chains.find((chain) => chain.chainId === chainId)
            ?.authorizationEpoch ?? 0
        )
      }
    },
    connect: (chainId) => {
      const chain = chains.find((candidate) => candidate.chainId === chainId)
      if (chain === undefined) throw new Error(`No chain ${chainId}.`)
      return chain.network
    },
    createReplacementCredential: async () => replacement,
    signOwner,
    storage: createStorage(),
    walletChainId: base.id,
    ...overrides
  }) satisfies Omit<CreateSliceWalletRecoveryRuntimeParameters, "source">

const keySource = {
  allowedChainIds: [base.id],
  kind: "code",
  leanSphincs,
  recoveryCode: fixedRecoveryCode
} as const

const readSession = (storage: Storage) =>
  parseSliceWalletRecoverySession(
    storage.getItem(sliceWalletRecoverySessionStorageKey)
  )

const advanceAll = (
  chains: readonly ReturnType<typeof createChain>[],
  seconds: bigint
) => {
  for (const chain of chains) chain.advance(seconds)
}

const delay = BigInt(sliceRecoveryTimelockDelaySec)

// Each test's chains start over, as a page load's view of the recovery key's
// nonces does: what viem's nonce manager kept of it from a test before goes.
beforeEach(() => {
  for (const chainId of [mainnet.id, base.id])
    nonceManager.reset({ address: payerAddress, chainId })
})

/**
 * Makes the next recovery request draw these candidate nonce keys, in this
 * order, in place of random ones. Restore it once the request is prepared.
 */
const drawRequestKeys = (keys: readonly number[]) => {
  const random = crypto.getRandomValues.bind(crypto)
  return spyOn(crypto, "getRandomValues").mockImplementation(((
    values: ArrayBufferView
  ) => {
    if (!(values instanceof Uint16Array) || values.length !== keys.length)
      return random(values as never)
    values.set(keys)
    return values
  }) as never)
}

describe("a recovery request's nonce key", () => {
  it("draws distinct candidate keys, never 0", () => {
    for (let round = 0; round < 64; round += 1) {
      const keys = drawSliceWalletRecoveryRequestKeys()
      expect(keys).toHaveLength(sliceWalletRecoveryRequestKeyCandidates)
      expect(new Set(keys).size).toBe(keys.length)
      for (const key of keys) {
        expect(key).toBeGreaterThan(0n)
        expect(key).toBeLessThan(65_536n)
      }
    }
    // Zero and repeats are drawn again.
    const random = crypto.getRandomValues.bind(crypto)
    let draws = 0
    const drawn = spyOn(crypto, "getRandomValues").mockImplementation(((
      values: ArrayBufferView
    ) => {
      if (!(values instanceof Uint16Array)) return random(values as never)
      draws += 1
      values.set(draws === 1 ? [0, 7, 7, 0] : [9, 7, 12, 13])
      return values
    }) as never)
    try {
      expect(drawSliceWalletRecoveryRequestKeys()).toEqual([7n, 9n, 12n, 13n])
    } finally {
      drawn.mockRestore()
    }
  })

  it("takes the first candidate every chain shows unused, an account without code included", () => {
    const candidates = [11n, 22n, 33n]
    const select = (...chains: readonly (readonly bigint[])[]) =>
      selectSliceWalletRecoveryRequestKey({
        candidates,
        chains: chains.map((requestKeySequences) => ({ requestKeySequences }))
      })
    expect(select([0n, 0n, 0n], [0n, 0n, 0n])).toBe(11n)
    // Used on one chain alone, at any sequence: its proposal, its
    // execution or a stop's burns ran there.
    expect(select([1n, 0n, 0n], [0n, 0n, 0n])).toBe(22n)
    expect(select([0n, 0n, 0n], [2n, 3n, 0n])).toBe(33n)
    expect(select([1n, 0n, 0n], [0n, 1n, 0n], [0n, 0n, 2n])).toBeNull()
    expect(
      selectSliceWalletRecoveryRequestKey({ candidates: [], chains: [] })
    ).toBeNull()
  })
})

describe("recovery helpers", () => {
  it("keeps proposal and execution rotation calls within the guardian policy", async () => {
    const replacementKey = {
      credentialIdHash: `0x${"44".repeat(32)}` as const,
      publicKey: testOwnerKey(`0x04${"55".repeat(64)}`)
    }
    const calls = buildRecoveryRotationCalls({
      credential: replacementKey,
      salt: `0x${"5a".repeat(32)}`
    })
    await assertSliceWalletRecoveryProposalCallData({
      encodeCalls: async () => "0x1234",
      proposedCallData: "0x1234",
      rotationCalls: calls
    })
    const policy = createRecoveryCallPolicy()
    if (policy.kind !== "call") {
      throw new Error("Recovery call policy must be a call policy.")
    }
    const [permissions] = decodeAbiParameters(
      [
        {
          components: [
            { name: "callType", type: "bytes1" },
            { name: "target", type: "address" },
            { name: "selector", type: "bytes4" },
            { name: "valueLimit", type: "uint256" },
            {
              components: [
                { name: "condition", type: "uint8" },
                { name: "offset", type: "uint64" },
                { name: "params", type: "bytes32[]" }
              ],
              name: "rules",
              type: "tuple[]"
            }
          ],
          name: "permissions",
          type: "tuple[]"
        }
      ],
      policy.data
    )
    for (const call of calls)
      expect(
        permissions.some(
          (permission) =>
            permission.target.toLowerCase() === call.to.toLowerCase() &&
            permission.selector === call.data.slice(0, 10)
        )
      ).toBe(true)
  })

  it("refuses a proposal that installs another credential", async () => {
    await expect(
      assertSliceWalletRecoveryProposalCallData({
        encodeCalls: async () => "0x1234",
        proposedCallData: "0x5678",
        rotationCalls: buildRecoveryRotationCalls({
          credential: {
            credentialIdHash: `0x${"44".repeat(32)}`,
            publicKey: testOwnerKey(`0x04${"55".repeat(64)}`)
          },
          salt: `0x${"5a".repeat(32)}`
        })
      })
    ).rejects.toThrow("does not match the proposal")
  })

  it("invalidates authorizations only when separately requested", async () => {
    const epochs = [8, 9]
    const rootAccount = {} as never
    const built: Parameters<typeof buildRecoveryUserOperation>[0][] = []
    let submitted = 0
    const invalidatedAtEpoch =
      await invalidateSliceWalletRecoveredRootAuthorizations(
        {
          chainId: base.id,
          gas: testRecoveryGas,
          invalidationCall,
          readAuthorizationEpoch: async () => epochs.shift() ?? 9,
          rootAccount,
          submit: async () => {
            submitted += 1
            return `0x${"66".repeat(32)}`
          }
        },
        {
          buildUserOperation: async (input) => {
            built.push(input)
            return {} as never
          }
        }
      )
    expect(invalidatedAtEpoch).toBe(9)
    expect(submitted).toBe(1)
    expect(built[0]?.calls).toEqual([invalidationCall])
  })

  it("requires its invalidation to advance the immediately preceding epoch", async () => {
    const epochs = [8, 8]
    await expect(
      invalidateSliceWalletRecoveredRootAuthorizations(
        {
          chainId: base.id,
          gas: testRecoveryGas,
          invalidationCall,
          readAuthorizationEpoch: async () => epochs.shift() ?? 8,
          rootAccount: {} as never,
          submit: async () => `0x${"88".repeat(32)}`
        },
        { buildUserOperation: async () => ({}) as never }
      )
    ).rejects.toThrow("authorization epoch advance was not observed")
  })

  it("maps a chain-local registry read failure to retry guidance", async () => {
    await expect(
      invalidateSliceWalletRecoveredRootAuthorizations(
        {
          chainId: base.id,
          gas: testRecoveryGas,
          invalidationCall,
          readAuthorizationEpoch: async () => {
            throw new Error("registry unavailable")
          },
          rootAccount: {} as never,
          submit: async () => {
            throw new Error("No operation should be submitted.")
          }
        },
        {
          buildUserOperation: async () => {
            throw new Error("No operation should be built.")
          }
        }
      )
    ).rejects.toThrow("Authorization invalidation could not be confirmed")
  })
})

describe("recovery runtime", () => {
  it("rejects malformed and disallowed recovery keys before using RPC", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const options = runtimeOptions(chains)
    await expect(
      createSliceWalletRecoveryRuntime({
        ...options,
        source: {
          ...keySource,
          recoveryCode: `${fixedRecoveryCode.slice(0, -1)}Z`
        }
      })
    ).rejects.toThrow("checksum")
    await expect(
      createSliceWalletRecoveryRuntime({
        ...options,
        source: { ...keySource, allowedChainIds: [] }
      })
    ).rejects.toThrow("not enabled")
    await expect(
      unlockSliceWalletRecoveryKey({
        ...options,
        allowedChainIds: [],
        leanSphincs,
        recoveryCode: fixedRecoveryCode
      })
    ).rejects.toThrow("not enabled")
  })

  it("leaves out a chain whose RPC serves another chain, and recovers on the others", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, {
        // Ethereum's RPC is Base's.
        connect: () => chains[1].network
      }),
      source: keySource
    })
    const status = await runtime.getStatus()
    expect(status.chains.map(({ chainId }) => chainId)).toEqual([base.id])
    expect(status.leftOut).toEqual([
      expect.objectContaining({
        authorization: true,
        chainId: mainnet.id,
        reason: "unreadable"
      })
    ])
  })

  it("runs on every chain of the authorization chain's environment, Ethereum first", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      // A development chain allowed beside them stays out.
      source: { ...keySource, allowedChainIds: [base.id, 31_337] }
    })
    expect(runtime.account).toBe(keyAccount)
    expect(runtime.chainIds).toEqual([mainnet.id, base.id])
    expect(runtime.authorizationChainId).toBe(mainnet.id)
    expect(runtime.walletChainId).toBe(base.id)
  })

  it("counts recovery storage Kernel no longer holds as no recovery there", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.deploy()
    // The module keeps the guardians; Kernel revoked the permission.
    for (const chain of chains) chain.faults.recoveryAuthority = false
    const createReplacementCredential = mock(async () => replacement)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential }),
      source: keySource
    })
    await expect(runtime.propose()).rejects.toThrow(
      "This account can’t be recovered with this recovery key."
    )
    expect(createReplacementCredential).toHaveBeenCalledTimes(0)
    for (const chain of chains) expect(chain.sent).toEqual([])
  })

  it("treats a revoked permission as cancelled even when module data and epochs remain", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.deploy()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    await runtime.propose()
    chains[1].faults.recoveryAuthority = false
    advanceAll(chains, delay + 10n)
    await expect(runtime.execute()).rejects.toBeInstanceOf(
      SliceWalletRecoveryCancelledError
    )
    expect(chains[1].sent).toEqual(["handleOps"])
  })

  it("keeps an unreadable deployed permission unavailable and retries without cancelling", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.deploy()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    await runtime.propose()
    chains[1].faults.unreadableRecoveryAuthority = true
    advanceAll(chains, delay + 10n)
    await expect(runtime.getStatus()).rejects.toThrow(
      "The recovery permission authority could not be read."
    )
    await expect(runtime.execute()).rejects.toThrow(
      "The recovery permission authority could not be read."
    )
    expect(chains[1].sent).toEqual(["handleOps"])

    chains[1].faults.unreadableRecoveryAuthority = false
    const status = await runtime.getStatus()
    expect(status.cancelled).toBe(false)
    expect(status.chains.map(({ request }) => request)).toEqual([
      "executable",
      "executable"
    ])
    await runtime.execute()
    for (const chain of chains)
      expect(chain.sent).toEqual(["handleOps", "handleOps"])
  })

  it("proposes with one signature for every chain, deploying where missing, then executes it pre-signed", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    const storage = createStorage()
    const createReplacementCredential = mock(async () => replacement)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential, storage }),
      source: keySource
    })
    const pending = await runtime.propose()
    expect(createReplacementCredential).toHaveBeenCalledTimes(1)
    // Base had no account: the key deployed it, then sent the proposal.
    expect(ethereum.sent).toEqual(["handleOps"])
    expect(baseChain.sent).toEqual(["deploy", "handleOps"])
    // One operation, byte for byte the same on both chains.
    const [proposed] = ethereum.operations
    expect(baseChain.operations).toEqual([proposed as never])
    expect(proposed?.maxFeePerGas).toBe(0n)
    for (const chain of chains) {
      expect(chain.refused).toEqual([])
    }
    const execution = runtime.getSignedExecutions()[0]?.userOperation
    expect(execution?.signature).not.toBe("0x")
    // The recovery key signed it alone and last: one approval (kind 1) of
    // its composite key, both of its keys signing.
    const [signatures] = decodeAbiParameters(
      [{ type: "bytes[]" }],
      execution?.signature ?? "0x"
    )
    const [finalized, ...more] = splitSliceWalletWeightedApprovals(
      signatures.at(-1) ?? "0x"
    )
    expect(more).toEqual([])
    expect(finalized?.slice(0, 4)).toBe("0x01")
    expect(
      getSliceWalletSignerId(
        readSliceWalletKeyApproval(finalized ?? "0x").signer
      )
    ).toBe(guardianAddress)
    expect(execution?.callData).toBe(pending.proposals[0]?.callData)
    expect(execution?.nonce).toBe(BigInt(pending.proposals[0]?.nonce))
    expect(readSession(storage)?.accounts[0]?.phase).toBe("rotation_proposed")
    // Live reads suffice: no chain was asked for logs.
    expect(
      chains.every(({ methods }) => !methods.includes("eth_getLogs"))
    ).toBe(true)
    const waiting = await runtime.getStatus()
    expect(waiting.chains.map(({ request }) => request)).toEqual([
      "proposed",
      "proposed"
    ])
    expect(waiting.payerAddress).toBe(payerAddress)
    expect(waiting.guardianAddress).toBe(guardianAddress)
    expect(waiting.cancelled).toBe(false)

    // Not before the delay: nothing is sent.
    await expect(runtime.execute()).rejects.toThrow(
      "The recovery proposal on Ethereum is not executable yet or has expired."
    )
    advanceAll(chains, delay + 10n)
    expect(
      (await runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["executable", "executable"])
    // Each chain it ran on, with the block that holds it.
    const executed = await runtime.execute()
    expect(executed.map(({ chainId }) => chainId)).toEqual([
      mainnet.id,
      base.id
    ])
    expect(executed.every(({ blockNumber }) => blockNumber > 0n)).toBe(true)
    // Run already: nothing more to answer.
    expect(await runtime.execute()).toEqual([])
    expect(ethereum.operations[1]).toEqual(execution as never)
    expect(baseChain.operations[1]).toEqual(execution as never)
    const recoveredKey = ownerOf(replacement.publicKey)
    expect(ethereum.root).toEqual(recoveredKey)
    expect(baseChain.root).toEqual(recoveredKey)
    const done = await runtime.getStatus()
    expect(
      done.chains.map(({ request, recovered }) => [request, recovered])
    ).toEqual([
      ["executed", true],
      ["executed", true]
    ])
    expect(done.recoveredRoot).toMatchObject({
      account: keyAccount,
      credentialId: replacement.id
    })
    expect(readSession(storage)?.accounts[0]?.phase).toBe("rotation_executed")
    // Nothing this browser keeps carries the recovery key.
    const kept = Array.from({ length: storage.length }, (_, index) =>
      storage.getItem(storage.key(index) ?? "")
    ).join("\n")
    expect(kept).not.toContain(recoverySeed.slice(2))
  })

  it("recovers equal guardian state despite different root histories without replaying them", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    const rootChange = createRootChanges(keyAccount)({
      calls: buildRecoveryRequestBurnCalls({
        permissionId: "0x0b0b0b0b",
        requestKey: 1n
      }),
      fee: false
    })
    ethereum.include(rootChange)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    await runtime.propose()
    expect(baseChain.operations).toHaveLength(1)
    expect(ethereum.operations).toHaveLength(2)
    expect(baseChain.operations[0]).toEqual(ethereum.operations[1])
    expect(
      chains.every(({ methods }) => !methods.includes("eth_getLogs"))
    ).toBe(true)
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    expect(ethereum.root).toEqual(baseChain.root)
    expect(ethereum.root).toEqual(ownerOf(replacement.publicKey))
  })

  it("recovers with a replacement key using original creation after root rotation", async () => {
    const originalGuardians = createSliceWalletRecoveryKeyGuardians({
      address: "0x4444444444444444444444444444444444444444",
      leanSphincs: `0x${"44".repeat(32)}`
    })
    const original = await buildRecoveryPermissionInitConfig({
      chainId: base.id,
      recoveryGuardians: originalGuardians
    })
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      recoveryGuardians: originalGuardians
    })
    const code = encodeSliceWalletRecoveryCode({
      account,
      accountIndex: 0,
      chainId: base.id,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey: credential.publicKey,
      initConfig: original.initConfig,
      recoveryGuardians: keyGuardians,
      recoverySeed
    })
    const permissionId = await permissionIdOf(keyGuardians)
    const chains = [mainnet.id, base.id].map((chainId) =>
      createChain({
        account,
        chainId,
        creationGuardians: originalGuardians,
        now: 1_000n,
        permissionId
      })
    )
    for (const chain of chains) {
      chain.deploy()
      chain.setGuardians(keyGuardians)
      chain.include(
        createRootChanges(account)({
          calls: buildRecoveryRotationCalls({
            credential: {
              credentialIdHash: `0x${"66".repeat(32)}`,
              publicKey: testOwnerKey(`0x04${"77".repeat(64)}`)
            },
            salt: `0x${"6b".repeat(32)}`
          }),
          fee: false
        })
      )
    }
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: { ...keySource, recoveryCode: code }
    })
    await runtime.propose()
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    expect((await runtime.getStatus()).recoveredRoot?.account).toBe(account)
    for (const chain of chains)
      expect(chain.root).toEqual(ownerOf(replacement.publicKey))
    expect(
      chains.every(({ methods }) => !methods.includes("eth_getLogs"))
    ).toBe(true)
  })

  it("recovers chains with different recovery pasts with one proposal and one execution signature, on a key none of them used", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    const permissionId = await permissionIdOf(keyGuardians)
    // Each chain went through something else: Ethereum stopped an earlier
    // request (its key burned twice), Base ran another's proposal.
    ethereum.include(
      createRootChanges(keyAccount)({
        calls: buildRecoveryRequestBurnCalls({ permissionId, requestKey: 11n }),
        fee: false
      })
    )
    baseChain.include(
      createRootChanges(keyAccount)({
        calls: buildRecoveryRequestBurnCalls({
          permissionId,
          requestKey: 22n
        }).slice(1),
        fee: false
      })
    )
    const keyOf = (requestKey: bigint) =>
      getSliceWalletRecoveryNonceKey({ permissionId, requestKey })
    expect([ethereum.nonce(keyOf(11n)), baseChain.nonce(keyOf(11n))]).toEqual([
      2n,
      0n
    ])
    expect([ethereum.nonce(keyOf(22n)), baseChain.nonce(keyOf(22n))]).toEqual([
      0n,
      1n
    ])
    const storage = createStorage()
    // The request draws both used keys first: it takes the first one every
    // chain shows unused.
    const drawn = drawRequestKeys([11, 22, 33, 44])
    let pending: Awaited<ReturnType<typeof runtime.propose>>
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    try {
      pending = await runtime.propose()
    } finally {
      drawn.mockRestore()
    }
    // One request for both chains: the proposal at sequence 0 of its key,
    // the execution at 1, whatever each chain ran before.
    expect(pending.proposals).toHaveLength(1)
    expect(pending.proposals[0]?.chainIds).toEqual([mainnet.id, base.id])
    expect(
      parseSliceWalletRecoveryNonce(BigInt(pending.proposals[0]?.nonce ?? 0))
    ).toEqual({ permissionId, requestKey: 33n, sequence: 1n })
    expect(readSession(storage)?.accounts[0]?.requests).toHaveLength(1)
    const executions = runtime.getSignedExecutions()
    expect(executions).toHaveLength(1)
    // One signed proposal, byte for byte the same on both chains.
    const proposed = ethereum.operations.at(-1)
    expect(proposed?.nonce).toBe(keyOf(33n) << 64n)
    expect(baseChain.operations.at(-1)).toEqual(proposed as never)
    advanceAll(chains, delay + 10n)
    baseChain.faults.unreachableSends = 1
    await expect(runtime.execute()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    expect(
      (await runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["executed", "executable"])
    // A reload resumes the chain it missed with the same signed execution.
    const resumed = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    await resumed.execute()
    expect(resumed.getSignedExecutions()).toEqual(executions)
    expect(ethereum.operations.at(-1)).toEqual(
      executions[0]?.userOperation as never
    )
    expect(baseChain.operations.at(-1)).toEqual(
      executions[0]?.userOperation as never
    )
    expect(ethereum.root).toEqual(baseChain.root)
    expect(ethereum.root).toEqual(ownerOf(replacement.publicKey))
    expect(
      chains.every(({ methods }) => !methods.includes("eth_getLogs"))
    ).toBe(true)
  })

  it("finds the guardians under the generation of their permission each chain holds", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.deploy()
    // The key was removed and set up again: its permission's second id.
    const again = (
      await buildRecoveryPermissionInitConfig({
        generation: 1,
        recoveryGuardians: keyGuardians
      })
    ).permissionId
    expect(again).not.toBe(await permissionIdOf(keyGuardians))
    for (const chain of chains) chain.setPermissionId(again)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    const pending = await runtime.propose()
    expect(pending.proposals.map(({ permissionId }) => permissionId)).toEqual([
      again
    ])
    // One read per chain tells the generation: no log, no second lookup.
    for (const { methods } of chains)
      expect(methods).not.toContain("eth_getLogs")
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    const recoveredKey = ownerOf(replacement.publicKey)
    for (const chain of chains) expect(chain.root).toEqual(recoveredKey)
  })

  it("gives chains that hold the guardians under another generation a request of their own", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    for (const chain of chains) chain.deploy()
    const first = await permissionIdOf(keyGuardians)
    const again = (
      await buildRecoveryPermissionInitConfig({
        generation: 1,
        recoveryGuardians: keyGuardians
      })
    ).permissionId
    // Removed and set up again on Base alone.
    baseChain.setPermissionId(again)
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    const pending = await runtime.propose()
    // Both operations name the permission id, in their nonce and in the
    // proposal they record: each id has its own request, on its own key.
    expect(
      pending.proposals.map(({ chainIds, permissionId }) => [
        chainIds,
        permissionId
      ])
    ).toEqual([
      [[mainnet.id], first],
      [[base.id], again]
    ])
    const [onEthereum] = ethereum.operations
    const [onBase] = baseChain.operations
    expect(
      parseSliceWalletRecoveryNonce(onEthereum?.nonce ?? 0n)?.permissionId
    ).toBe(first)
    expect(
      parseSliceWalletRecoveryNonce(onBase?.nonce ?? 0n)?.permissionId
    ).toBe(again)
    // Neither chain takes the other's operation.
    await expect(baseChain.replay(onEthereum as never)).rejects.toThrow()
    await expect(ethereum.replay(onBase as never)).rejects.toThrow()
    expect(
      runtime.getSignedExecutions().map(({ chainIds }) => chainIds)
    ).toEqual([[mainnet.id], [base.id]])
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    const recoveredKey = ownerOf(replacement.publicKey)
    expect(ethereum.root).toEqual(recoveredKey)
    expect(baseChain.root).toEqual(recoveredKey)
    expect(
      (await runtime.getStatus()).chains.map(({ chainId, recovered }) => [
        chainId,
        recovered
      ])
    ).toEqual([
      [mainnet.id, true],
      [base.id, true]
    ])
  })

  it("goes ahead without a chain that doesn't answer, and brings it in when a retry reaches it", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    for (const chain of chains) chain.deploy()
    ethereum.faults.unreachable = true
    // Base's proposal doesn't get through either: the start isn't done.
    baseChain.faults.unreachableSends = 1
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    const before = await runtime.getStatus()
    expect(before.chains.map(({ chainId }) => chainId)).toEqual([base.id])
    expect(before.leftOut).toEqual([
      expect.objectContaining({ chainId: mainnet.id, reason: "unreadable" })
    ])
    await expect(runtime.propose()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    expect(readSession(storage)?.accounts[0]?.requests?.[0]?.chainIds).toEqual([
      base.id
    ])
    // Ethereum answers again: the retry reads it, finds the same guardians
    // under the same id, and sends it the request it already signed.
    ethereum.faults.unreachable = false
    await runtime.propose()
    expect(readSession(storage)?.accounts[0]).toMatchObject({
      phase: "rotation_proposed",
      requests: [{ chainIds: [base.id, mainnet.id] }]
    })
    expect(ethereum.operations).toEqual(baseChain.operations)
    expect((await runtime.getStatus()).leftOut).toEqual([])
  })

  it("keeps a chain that stayed out once the recovery started, and finishes on the others", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [, baseChain] = chains
    for (const chain of chains) chain.deploy()
    baseChain.faults.unreachable = true
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    await runtime.propose()
    expect(readSession(storage)?.accounts[0]?.phase).toBe("rotation_proposed")
    baseChain.faults.unreachable = false
    const waiting = await runtime.getStatus()
    expect(waiting.chains.map(({ chainId }) => chainId)).toEqual([mainnet.id])
    expect(waiting.leftOut).toEqual([
      expect.objectContaining({ chainId: base.id, reason: "not-included" })
    ])
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    const register = mock<SliceWalletRecoveryRegistration>(async () => {})
    await runtime.completeInPlace(register)
    // Verified where it ran, and reported where it didn't.
    const done = await runtime.getStatus()
    expect(done.completed).toBe(true)
    expect(
      done.chains.map(({ chainId, recovered }) => [chainId, recovered])
    ).toEqual([[mainnet.id, true]])
    expect(done.leftOut.map(({ chainId }) => chainId)).toEqual([base.id])
    expect(readSession(storage)?.accounts[0]?.verifiedChainIds).toEqual([
      mainnet.id
    ])
    expect(baseChain.root).toEqual(ownerOf(credential.publicKey))
  })

  it("creates no passkey when every key it drew is used somewhere", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    const permissionId = await permissionIdOf(keyGuardians)
    // Two used on Ethereum alone, two on Base alone.
    for (const [chain, requestKeys] of [
      [ethereum, [11n, 22n]],
      [baseChain, [33n, 44n]]
    ] as const)
      chain.include(
        createRootChanges(keyAccount)({
          calls: requestKeys.flatMap((requestKey) =>
            buildRecoveryRequestBurnCalls({ permissionId, requestKey })
          ),
          fee: false
        })
      )
    const createReplacementCredential = mock(async () => replacement)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential }),
      source: keySource
    })
    const drawn = drawRequestKeys([11, 22, 33, 44])
    try {
      await expect(runtime.propose()).rejects.toThrow(
        "Recovery couldn’t pick a new request number. Try again."
      )
    } finally {
      drawn.mockRestore()
    }
    expect(createReplacementCredential).not.toHaveBeenCalled()
    expect(chains.flatMap(({ sent }) => sent)).toEqual([])
    // Trying again draws other keys.
    await runtime.propose()
    expect(createReplacementCredential).toHaveBeenCalledTimes(1)
  })

  it("signs one request for every chain holding the same id, each at the same configuration", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    for (const chain of chains) chain.deploy()
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    await runtime.propose()
    // The same guardians under the same id are the same install data, and
    // so the same configuration hash, on every chain: one request, one
    // signature, which both chains took.
    expect(
      readSession(storage)?.accounts[0]?.requests?.map(
        ({ chainIds }) => chainIds
      )
    ).toEqual([[mainnet.id, base.id]])
    expect(ethereum.operations).toEqual(baseChain.operations)
    expect(ethereum.configurationOf()).toBe(
      getSliceWalletRecoveryConfigurationHash({
        generation: 0,
        recoveryGuardians: keyGuardians
      })
    )
    expect(baseChain.configurationOf()).toBe(ethereum.configurationOf())
  })

  it("leaves out a chain whose signer holds another configuration under the recovery's id", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.deploy()
    // WeightedSigner holds other install data under the id: the guardians'
    // approvals would bind another configuration hash, so they aren't this
    // chain's recovery, whatever its list reads.
    chains[0].setConfiguration(keccak256(toHex("another configuration")))
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    const status = await runtime.getStatus()
    expect(status.leftOut).toEqual([
      expect.objectContaining({ chainId: mainnet.id, reason: "other-recovery" })
    ])
    await runtime.propose()
    expect(chains[0].operations).toHaveLength(0)
    expect(chains[1].operations).toHaveLength(1)
  })

  it("leaves out a chain whose live guardians are more than this recovery's, and recovers the others", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.deploy()
    chains[0].setGuardians({
      ...keyGuardians,
      guardians: [
        ...keyGuardians.guardians,
        {
          address: privateKeyToAccount(`0x${"44".repeat(32)}`).address,
          weight: 1
        }
      ]
    })
    const createReplacementCredential = mock(async () => replacement)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential }),
      source: keySource
    })
    // Ethereum's recovery is another guardian set: it is left out, named,
    // and Base is recovered.
    const status = await runtime.getStatus()
    expect(status.leftOut).toEqual([
      {
        authorization: true,
        chainId: mainnet.id,
        chainName: "Ethereum",
        note: "On Ethereum the account’s recovery isn’t set to this recovery key, so it can’t be recovered there this way. Nothing changes on Ethereum. Slice ID checks sign-ins on Ethereum: until the account is recovered there, the new passkey can’t sign in.",
        reason: "other-recovery"
      }
    ])
    await runtime.propose()
    expect(createReplacementCredential).toHaveBeenCalledTimes(1)
    expect(chains[0].operations).toHaveLength(0)
    expect(chains[1].operations).toHaveLength(1)
  })

  it("invalidates a saved approval when that chain's signer stops holding the guardians' configuration", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.deploy()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    await runtime.propose()
    chains[0].setConfiguration(zeroHash)
    advanceAll(chains, delay + 10n)
    expect(
      (await runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["cancelled", "executable"])
    await expect(runtime.execute()).rejects.toBeInstanceOf(
      SliceWalletRecoveryCancelledError
    )
    expect(chains.every(({ operations }) => operations.length === 1)).toBe(true)
  })

  it("refuses altered unsigned journal bytes before the guardian signs them", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) {
      chain.deploy()
      chain.faults.unreachableSends = 1
    }
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    await expect(runtime.propose()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    const session = readSession(storage)
    const requests = session?.accounts[0]?.requests
    if (session === null || requests === undefined)
      throw new Error("Expected the unsigned request fixture.")
    for (const request of requests) {
      request.creation = {
        ...request.creation,
        callData: "0x1234",
        signature: "0x"
      }
      request.execution = { ...request.execution, signature: "0x" }
    }
    saveSliceWalletRecoverySession(storage, session)
    const resumed = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    await expect(resumed.propose()).rejects.toThrow(
      "The saved request isn't this account's recovery"
    )
    expect(chains.flatMap(({ operations }) => operations)).toHaveLength(0)
  })

  it("resumes on the chain it missed with the same operation, passkey and signature", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    baseChain.faults.unreachableSends = 1
    const storage = createStorage()
    const createReplacementCredential = mock(async () => replacement)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential, storage }),
      source: keySource
    })
    const failure = await runtime.propose().then(
      () => null,
      (error: unknown) => error
    )
    expect(failure).toBeInstanceOf(SliceWalletRecoveryIncompleteError)
    expect(
      (failure as SliceWalletRecoveryIncompleteError).chains
    ).toMatchObject([{ chainId: base.id, chainName: "Base" }])
    expect(ethereum.operations).toHaveLength(1)
    expect(baseChain.operations).toHaveLength(0)
    // Journaled and signed: not done until every chain has it.
    expect(readSession(storage)?.accounts[0]?.phase).toBe("requested")
    const halfway = await runtime.getStatus()
    expect(halfway.chains.map(({ request }) => request)).toEqual([
      "proposed",
      "requested"
    ])
    expect(halfway.proposal?.status).toBe("none")
    // A reload resumes: the same passkey, the same signed operation.
    const reloaded = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential, storage }),
      source: keySource
    })
    await reloaded.propose()
    expect(createReplacementCredential).toHaveBeenCalledTimes(1)
    expect(baseChain.operations).toEqual(ethereum.operations)
    expect(readSession(storage)?.accounts[0]?.phase).toBe("rotation_proposed")
  })

  it("retries in the same page at the key's next nonce after a send that never reached the chain", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    // Base has no account: the key deploys it there, at its nonce 0, before
    // the proposal that Base never hears of.
    baseChain.faults.unreachableSends = 1
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    const failure = await runtime.propose().then(
      () => null,
      (error: unknown) => error
    )
    expect(failure).toBeInstanceOf(SliceWalletRecoveryIncompleteError)
    expect(baseChain.sent).toEqual(["deploy"])
    expect(baseChain.transactionCount(payerAddress)).toBe(1)
    // The lost send took no nonce on Base. viem forgets the one it counted
    // for it (from 2.50.0 on), so the retry runs at 1: a nonce past it would
    // be refused, or wait for good.
    await runtime.propose()
    expect(baseChain.sent).toEqual(["deploy", "handleOps"])
    expect(baseChain.transactionCount(payerAddress)).toBe(2)
    expect(baseChain.operations).toEqual(ethereum.operations)
    expect(readSession(storage)?.accounts[0]?.phase).toBe("rotation_proposed")
  })

  it("retries a sign-out that never reached Ethereum at the key's next nonce", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum] = chains
    if (ethereum === undefined) throw new Error("Expected Ethereum.")
    for (const chain of chains) chain.deploy()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    await runtime.propose()
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    // The proposal and its execution: the key's nonces 0 and 1 on Ethereum.
    expect(ethereum.transactionCount(payerAddress)).toBe(2)
    ethereum.faults.unreachableSends = 1
    await expect(
      withPasskeyAssertions(() => runtime.invalidateAuthorizations())
    ).rejects.toThrow("Authorization invalidation failed.")
    expect(ethereum.transactionCount(payerAddress)).toBe(2)
    expect(ethereum.authorizationEpoch).toBe(1)
    const challenges: Hex[] = []
    const rootReads = ethereum.rootReads.length
    expect(
      await withPasskeyAssertions(
        () => runtime.invalidateAuthorizations(),
        (challenge) => challenges.push(challenge)
      )
    ).toBe(2)
    expect(ethereum.transactionCount(payerAddress)).toBe(3)
    // The recovered root signs under the salt the recovery installed it
    // with, which is what the chain holds, and reads nothing of the root.
    expect(ethereum.rootReads.length).toBe(rootReads)
    const recoveredRoot = (await runtime.getStatus()).recoveredRoot
    const operation = ethereum.operations.at(-1)
    if (recoveredRoot == null || operation === undefined || !ethereum.rootData)
      throw new Error("Expected the recovered root's operation.")
    const installHash = installHashOf(
      recoveredRoot.credentialPublicKey,
      recoveredRoot.rootSalt
    )
    expect(installHash).toBe(keccak256(ethereum.rootData))
    expect(installHash).not.toBe(
      installHashOf(
        recoveredRoot.credentialPublicKey,
        sliceWalletRootCreationSalt
      )
    )
    // Both of the owner's keys sign the composite digest of the root's
    // hash, under that install hash.
    expect(challenges).toEqual([
      getSliceWalletCompositeKeyDigest({
        hash: getSliceWalletRootApprovalHash({
          chainId: ethereum.chainId,
          installHash,
          hash: getKernelUserOperationSigningHash({
            chainId: ethereum.chainId,
            entryPointAddress: entryPoint09Address,
            userOperation: toSliceWalletReplayableViemUserOperation(operation)
          }),
          nonce: operation.nonce,
          validator: deployment.rootValidator
        })
      })
    ])
  })

  it("names a cancelled request, and starts over only when asked", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    await runtime.propose()
    // One of the account's passkeys stops it: cancels the proposal and
    // burns the request's key, on both chains.
    const permissionId = await permissionIdOf(keyGuardians)
    const pending = runtime.getSignedExecutions()[0]?.userOperation
    const request = parseSliceWalletRecoveryNonce(pending?.nonce ?? 0n)
    if (pending === undefined || request === null)
      throw new Error("Expected a signed execution.")
    const [proposed] = ethereum.operations
    if (proposed === undefined) throw new Error("Expected the proposal.")
    const cancel = createRootChanges(keyAccount)({
      calls: [
        cancelProposalCall({
          account: keyAccount,
          callData: pending.callData,
          nonce: pending.nonce,
          permissionId
        }),
        ...buildRecoveryRequestBurnCalls(request)
      ]
    })
    ethereum.include(cancel)
    baseChain.include(cancel)
    // Neither signed operation runs anywhere again, wait or no wait.
    advanceAll(chains, delay + 10n)
    for (const chain of chains) {
      expect(chain.nonce(pending.nonce >> 64n)).toBe(3n)
      await expect(chain.replay(proposed)).rejects.toThrow("AA25")
      await expect(chain.replay(pending)).rejects.toThrow("AA25")
    }
    const status = await runtime.getStatus()
    expect(status.cancelled).toBe(true)
    expect(status.chains.map(({ request }) => request)).toEqual([
      "cancelled",
      "cancelled"
    ])
    await expect(runtime.execute()).rejects.toBeInstanceOf(
      SliceWalletRecoveryCancelledError
    )
    const refusal = await runtime.propose().then(
      () => null,
      (error: unknown) => error
    )
    expect(refusal).toBeInstanceOf(SliceWalletRecoveryCancelledError)
    expect((refusal as SliceWalletRecoveryCancelledError).reason).toBe(
      "cancelled"
    )
    // Starting over: a new request, on another key of its own, and a new
    // passkey root under a salt of its own.
    const firstSalt =
      readSession(storage)?.accounts[0]?.temporaryCredential.rootSalt
    const restarted = await runtime.propose({ restart: true })
    const nextSalt =
      readSession(storage)?.accounts[0]?.temporaryCredential.rootSalt
    expect(firstSalt).toBeDefined()
    expect(nextSalt).toBeDefined()
    expect(nextSalt).not.toBe(firstSalt)
    const again = parseSliceWalletRecoveryNonce(
      BigInt(restarted.proposals[0]?.nonce ?? 0)
    )
    expect(again).toMatchObject({ permissionId, sequence: 1n })
    expect(again?.requestKey).not.toBe(request.requestKey)
    expect(
      (await runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["proposed", "proposed"])
  })

  it("reports a request whose key was burned before it reached any chain", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    ethereum.faults.unreachableSends = 1
    baseChain.faults.unreachableSends = 1
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    await expect(runtime.propose()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    const request = parseSliceWalletRecoveryNonce(
      BigInt(
        readSession(storage)?.accounts[0]?.requests?.[0]?.proposal.nonce ?? 0
      )
    )
    if (request === null) throw new Error("Expected the journaled request.")
    const burn = createRootChanges(keyAccount)({
      calls: buildRecoveryRequestBurnCalls(request)
    })
    ethereum.include(burn)
    baseChain.include(burn)
    expect(
      (await runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["cancelled", "cancelled"])
    await expect(runtime.propose()).rejects.toBeInstanceOf(
      SliceWalletRecoveryCancelledError
    )
  })

  it("is stopped for good by its key's two burns where its proposal landed on one chain only", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    baseChain.faults.unreachableSends = 1
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    await expect(runtime.propose()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    // The signed proposal is public on Ethereum; the signed execution is
    // held by whoever has the finish.
    const [proposed] = ethereum.operations
    const execution = runtime.getSignedExecutions()[0]?.userOperation
    const request = parseSliceWalletRecoveryNonce(execution?.nonce ?? 0n)
    if (proposed === undefined || execution === undefined || request === null)
      throw new Error("Expected both signed operations.")
    const key = execution.nonce >> 64n
    expect([ethereum.nonce(key), baseChain.nonce(key)]).toEqual([1n, 0n])
    // One of the account's passkeys stops it. Base holds no proposal, so a
    // cancel in the shared change would revert it whole there: the change
    // is the two burns, the same calls on both chains.
    const burns = createRootChanges(keyAccount)({
      calls: buildRecoveryRequestBurnCalls(request)
    })
    ethereum.include(burns)
    baseChain.include(burns)
    expect([ethereum.nonce(key), baseChain.nonce(key)]).toEqual([3n, 2n])
    // Before any cancel: the burns alone retire both operations, on the
    // chain the proposal reached and on the one it didn't.
    advanceAll(chains, delay + 10n)
    for (const chain of chains) {
      await expect(chain.replay(proposed)).rejects.toThrow("AA25")
      await expect(chain.replay(execution)).rejects.toThrow("AA25")
    }
    expect(
      (await runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["cancelled", "cancelled"])
    await expect(runtime.propose()).rejects.toBeInstanceOf(
      SliceWalletRecoveryCancelledError
    )
    await expect(runtime.execute()).rejects.toBeInstanceOf(
      SliceWalletRecoveryCancelledError
    )
    expect(ethereum.root).toEqual(ownerOf(credential.publicKey))
  })

  it("reverts a stop whole where its cancel finds no pending proposal, burns included", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    baseChain.faults.unreachableSends = 1
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    await expect(runtime.propose()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    const execution = runtime.getSignedExecutions()[0]?.userOperation
    const request = parseSliceWalletRecoveryNonce(execution?.nonce ?? 0n)
    if (execution === undefined || request === null)
      throw new Error("Expected the signed execution.")
    // Why a stop's shared change cancels only what every chain holds.
    const stop = createRootChanges(keyAccount)({
      calls: [
        cancelProposalCall({
          account: keyAccount,
          callData: execution.callData,
          nonce: execution.nonce,
          permissionId: request.permissionId
        }),
        ...buildRecoveryRequestBurnCalls(request)
      ]
    })
    ethereum.include(stop)
    baseChain.include(stop)
    const key = execution.nonce >> 64n
    // Base ran none of it: its key still stands where the proposal starts.
    expect([ethereum.nonce(key), baseChain.nonce(key)]).toEqual([3n, 0n])
  })

  it("keeps two requests apart: each on its own key, stopped or finished on its own", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.deploy()
    const permissionId = await permissionIdOf(keyGuardians)
    // The same recovery key asks twice, from two browsers.
    const start = async () => {
      const runtime = await createSliceWalletRecoveryRuntime({
        ...runtimeOptions(chains, { storage: createStorage() }),
        source: keySource
      })
      const pending = await runtime.propose()
      const execution = runtime.getSignedExecutions()[0]?.userOperation
      const request = parseSliceWalletRecoveryNonce(execution?.nonce ?? 0n)
      if (execution === undefined || request === null)
        throw new Error("Expected the signed execution.")
      return { execution, pending, request, runtime }
    }
    const first = await start()
    const proposedFirst = ethereum.operations.at(-1)
    const second = await start()
    if (proposedFirst === undefined) throw new Error("Expected the proposal.")
    // Two keys, so two proposals wait on each chain at once.
    expect(second.request.requestKey).not.toBe(first.request.requestKey)
    expect(ethereum.proposals.size).toBe(2)
    expect(baseChain.proposals.size).toBe(2)
    for (const { runtime } of [first, second])
      expect(
        (await runtime.getStatus()).chains.map(({ request }) => request)
      ).toEqual(["proposed", "proposed"])
    // Nobody can use one request's signed operations against the other:
    // they share no nonce.
    await expect(ethereum.replay(proposedFirst)).rejects.toThrow("AA25")
    // The owner stops the first alone.
    const stop = createRootChanges(keyAccount)({
      calls: [
        cancelProposalCall({
          account: keyAccount,
          callData: first.execution.callData,
          nonce: first.execution.nonce,
          permissionId
        }),
        ...buildRecoveryRequestBurnCalls(first.request)
      ]
    })
    ethereum.include(stop)
    baseChain.include(stop)
    expect(
      (await first.runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["cancelled", "cancelled"])
    // The second is untouched, and still finishes: stopping a request
    // stops that request.
    expect(
      (await second.runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["proposed", "proposed"])
    advanceAll(chains, delay + 10n)
    for (const chain of chains)
      await expect(chain.replay(first.execution)).rejects.toThrow("AA25")
    await second.runtime.execute()
    expect(ethereum.root).toEqual(ownerOf(replacement.publicKey))
    expect(baseChain.root).toEqual(ethereum.root)
  })

  it("reports an expired proposal and never executes it", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    chains[0].deploy()
    chains[1].deploy()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source: keySource
    })
    await runtime.propose()
    advanceAll(chains, delay + BigInt(sliceRecoveryTimelockExpirationSec) + 10n)
    expect(
      (await runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["expired", "expired"])
    const refusal = await runtime.execute().then(
      () => null,
      (error: unknown) => error
    )
    expect((refusal as SliceWalletRecoveryCancelledError).reason).toBe(
      "expired"
    )
  })

  it("refuses to propose for an account without recovery anywhere, before any passkey", async () => {
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      recoveryGuardians: null
    })
    const code = encodeSliceWalletRecoveryCode({
      account,
      accountIndex: 0,
      chainId: base.id,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey: credential.publicKey,
      recoveryGuardians: keyGuardians,
      recoverySeed
    })
    const chains = await createChains({ account, creationGuardians: null })
    const createReplacementCredential = mock(async () => replacement)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential }),
      source: { ...keySource, accountIndex: 1, recoveryCode: code }
    })
    const refusal = await runtime.propose().then(
      () => null,
      (error: Error) => error
    )
    expect(refusal?.name).toBe("SliceWalletRecoveryNotice")
    expect(refusal?.message).toBe(
      "This account can’t be recovered with this recovery key. The account isn’t set up on Ethereum yet, and it was created without a recovery method, so this recovery key can’t recover it on Ethereum. Slice ID checks sign-ins on Ethereum: until the account is recovered there, the new passkey can’t sign in. The account isn’t set up on Base yet, and it was created without a recovery method, so this recovery key can’t recover it on Base."
    )
    expect(createReplacementCredential).not.toHaveBeenCalled()
    expect(chains[0].sent).toEqual([])
  })

  it("checks the payer's balance on every chain before it creates a passkey", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    chains[0].setBalance(payerAddress, 0n)
    const createReplacementCredential = mock(async () => replacement)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential }),
      source: keySource
    })
    await expect(runtime.propose()).rejects.toThrow(
      new RegExp(
        `^Fund ${payerAddress} with at least [\\d.]+ ETH on Ethereum\\.$`
      )
    )
    expect(createReplacementCredential).not.toHaveBeenCalled()
    expect(chains[1].sent).toEqual([])
  })

  it("registers the recovered root in place, on Ethereum, only once it is the root everywhere", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    chains[0].deploy()
    chains[1].deploy()
    const storage = createStorage()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: keySource
    })
    const register = mock<SliceWalletRecoveryRegistration>(async () => {})
    await expect(runtime.completeInPlace(register)).rejects.toThrow(
      "Execute recovery before finishing it."
    )
    await expect(runtime.handoffToId()).rejects.toThrow("no Slice ID handoff")
    await runtime.propose()
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    const installed =
      readSession(storage)?.accounts[0]?.temporaryCredential.rootSalt
    if (installed === undefined) throw new Error("Expected the root's salt.")
    await runtime.completeInPlace(register)
    expect(register).toHaveBeenCalledTimes(1)
    expect(register.mock.calls[0]?.[0]).toMatchObject({
      account: keyAccount,
      accountIndex: 0,
      chainId: mainnet.id,
      credential: replacement,
      factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
      recoveryGuardians: keyGuardians,
      // Slice ID keeps the salt every chain holds the recovered root under.
      rootSalt: installed
    })
    for (const chain of chains) {
      if (!chain.rootData) throw new Error("Expected the recovered root.")
      expect(keccak256(chain.rootData)).toBe(
        installHashOf(replacement.publicKey, installed)
      )
    }
    const session = readSession(storage)
    expect(session?.accounts[0]).toMatchObject({
      phase: "verified",
      verifiedRootPublicKey: replacement.publicKey
    })
    expect(session?.accounts[0]?.requests?.[0]).toBeUndefined()
    expect((await runtime.getStatus()).completed).toBe(true)
  })

  it("hands the root over to Slice ID using current state and no extra event call", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    chains[0].deploy()
    chains[1].deploy()
    const storage = createStorage()
    // Slice ID's own ceremony opens a popup, which needs a click: this
    // window has had none.
    const idle = { navigator: { userActivation: { isActive: false } } }
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, {
        handoff: { window: idle as Window },
        storage
      }),
      source: keySource
    })
    await runtime.propose()
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    // The Slice ID passkey is registered already, as its ceremony leaves it.
    const idCredential = {
      credentialIdHash: getSliceWalletCredentialIdHash(
        "ERITFBUWFxgZGhscHR4fIA"
      ),
      publicKey: testOwnerKey(`0x04${"77".repeat(64)}`)
    } as const
    const journal = sliceWalletRecoveryStorageKeys.pendingIdHandoff(keyAccount)
    const handoverSalt = `0x${"7c".repeat(32)}` as const
    storage.setItem(
      journal,
      JSON.stringify({
        account: keyAccount,
        credentialId: "ERITFBUWFxgZGhscHR4fIA",
        credentialIdHash: idCredential.credentialIdHash,
        credentialPublicKey: idCredential.publicKey,
        phase: "registered",
        rootSalt: handoverSalt
      })
    )
    // The recovered passkey signs the handover; the step after it, Slice
    // ID's passkey proving itself in its own ceremony, stops for the click.
    const stopped = await withPasskeyAssertions(() =>
      runtime.handoffToId().then(
        () => null,
        (error: unknown) => error
      )
    )
    expect(stopped).toBeInstanceOf(SliceWalletUserGestureRequiredError)
    expect(JSON.parse(storage.getItem(journal) ?? "{}")).toMatchObject({
      phase: "rotated",
      proofReceipt: { chainId: base.id, blockNumber: chains[1].lastMinedBlock }
    })
    for (const chain of chains) {
      // The proposal, its execution, then the handover: a root change.
      expect(chain.operations).toHaveLength(3)
      const handover = chain.operations.at(-1)
      if (handover === undefined) throw new Error("Expected the handover.")
      expect(splitKernelNonce(handover.nonce)).toEqual({
        key: getKernelReplayableRootNonceKey(),
        sequence: 0n
      })
      // Every chain installs the Slice ID passkey alone under the
      // hand-over's one salt, so each ends on the same install hash.
      expect(decodeKernelCalls(handover.callData)).toEqual([
        ...buildRecoveryRotationCalls(
          { credential: idCredential, salt: handoverSalt },
          { chainId: chain.chainId }
        )
      ])
      expect(chain.root).toEqual(ownerOf(idCredential.publicKey))
    }
  })

  it("tells Slice ID the salt the handover installs its passkey under, before installing it", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    chains[0].deploy()
    chains[1].deploy()
    const storage = createStorage()
    const idPasskey = {
      credentialId: "ERITFBUWFxgZGhscHR4fIA",
      publicKey: testOwnerKey(`0x04${"77".repeat(64)}`)
    }
    const ceremony = createIdRecoveryCeremony(idPasskey)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, {
        handoff: { window: ceremony.window },
        storage
      }),
      source: keySource
    })
    await runtime.propose()
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    // The registration and the handover run; the new passkey's own proof,
    // in a window of its own, is refused here.
    await withPasskeyAssertions(() =>
      runtime.handoffToId().catch(() => undefined)
    )
    const [answer] = ceremony.answers
    const journal = JSON.parse(
      storage.getItem(
        sliceWalletRecoveryStorageKeys.pendingIdHandoff(keyAccount)
      ) ?? "{}"
    ) as { phase?: string; rootSalt?: Hex }
    expect(journal.phase).toBe("rotated")
    if (journal.rootSalt === undefined) throw new Error("Expected its salt.")
    // Slice ID was given the salt with the registration, before any chain
    // took it: the one the handover installs everywhere.
    expect(ceremony.answers).toHaveLength(1)
    expect(answer).toMatchObject({
      rootSalt: journal.rootSalt,
      type: "slice-wallet:recovery-root-signature"
    })
    const recoveredSalt =
      readSession(storage)?.accounts[0]?.temporaryCredential.rootSalt
    expect(journal.rootSalt).not.toBe(recoveredSalt)
    for (const chain of chains) {
      if (!chain.rootData) throw new Error("Expected the handed-over root.")
      expect(keccak256(chain.rootData)).toBe(
        installHashOf(idPasskey.publicKey, journal.rootSalt)
      )
    }
  })

  it("takes no hand-over journal without its salt or a rotation's install hash", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    chains[0].deploy()
    chains[1].deploy()
    const storage = createStorage()
    const idle = {
      crypto: globalThis.crypto,
      navigator: { userActivation: { isActive: false } }
    }
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, {
        handoff: { window: idle as Window },
        storage
      }),
      source: keySource
    })
    await runtime.propose()
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    const journal = sliceWalletRecoveryStorageKeys.pendingIdHandoff(keyAccount)
    const registered = {
      account: keyAccount,
      credentialId: "ERITFBUWFxgZGhscHR4fIA",
      credentialIdHash: getSliceWalletCredentialIdHash(
        "ERITFBUWFxgZGhscHR4fIA"
      ),
      credentialPublicKey: testOwnerKey(`0x04${"77".repeat(64)}`),
      phase: "registered",
      rootSalt: `0x${"7c".repeat(32)}`
    }
    const { rootSalt: _rootSalt, ...unsalted } = registered
    const [proposal] = chains[0].operations
    if (proposal === undefined) throw new Error("Expected the proposal.")
    for (const stored of [
      unsalted,
      { ...registered, rootSalt: `0x${"7c".repeat(31)}` },
      {
        ...registered,
        rotations: [
          {
            chainIds: [mainnet.id],
            userOperation: serializeSliceWalletReplayableUserOperation({
              ...proposal,
              sender: keyAccount
            })
          }
        ]
      }
    ]) {
      storage.setItem(journal, JSON.stringify(stored))
      // Read as no journal: the runtime starts a new registration, which
      // stops for the click, and hands nothing over.
      await expect(
        withPasskeyAssertions(() => runtime.handoffToId())
      ).rejects.toBeInstanceOf(SliceWalletUserGestureRequiredError)
      for (const chain of chains) expect(chain.operations).toHaveLength(2)
    }
  })

  it("reads a saved recovered root only with its whole salt", () => {
    const saved = {
      account: keyAccount,
      credentialId: replacement.id,
      credentialPublicKey: replacement.publicKey,
      rootSalt: replacementCredential.rootSalt
    }
    expect(parseSliceWalletRecoveredRoot(JSON.stringify(saved))).toEqual(saved)
    const { rootSalt: _rootSalt, ...unsalted } = saved
    for (const stored of [
      unsalted,
      { ...saved, rootSalt: `0x${"5a".repeat(31)}` }
    ])
      expect(parseSliceWalletRecoveredRoot(JSON.stringify(stored))).toBeNull()
  })

  it("restores the pending recovery from its session", () => {
    const session: SliceWalletRecoverySession = {
      accounts: [
        {
          account: keyAccount,
          accountIndex: 0,
          phase: "rotation_executed",
          requests: [
            {
              chainIds: [mainnet.id, base.id],
              creation: {},
              execution: {},
              proposal: { callData: "0x1234", nonce: "2", permissionId: "0x12" }
            }
          ],
          temporaryCredential: replacementCredential
        }
      ],
      chainIds: [mainnet.id, base.id],
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey: credential.publicKey,
      guardianAddress,
      idCredential: null
    }
    expect(
      restoreSliceWalletPendingRecovery({
        account: keyAccount,
        accountIndex: 0,
        session
      })
    ).toEqual({
      account: keyAccount,
      credentialId: replacement.id,
      credentialPublicKey: replacement.publicKey,
      proposals: [
        {
          chainIds: [mainnet.id, base.id],
          callData: "0x1234",
          nonce: "2",
          permissionId: "0x12"
        }
      ],
      rootSalt: replacementCredential.rootSalt
    })
  })
})

// Two guardians of weight 1, threshold 2: a wallet asks, another approves.
const walletKey = `0x${"44".repeat(32)}` as const
const approverKey = `0x${"45".repeat(32)}` as const
const payerKey = `0x${"46".repeat(32)}` as const
const wallet = privateKeyToAccount(walletKey)
const approver = privateKeyToAccount(approverKey)
const pairGuardians = normalizeSliceWalletRecoveryGuardians({
  guardians: [
    { address: wallet.address, weight: 1 },
    { address: approver.address, weight: 1 }
  ],
  threshold: 2
})

/**
 * The wallet's EIP-1193 provider: it signs typed data with its key, and
 * records every method it's asked, so a test sees it never transacts.
 */
const createWalletProvider = () => {
  const methods: string[] = []
  const provider = {
    request: async ({
      method,
      params
    }: {
      method: string
      params?: unknown
    }) => {
      methods.push(method)
      if (method === "eth_chainId") return numberToHex(mainnet.id)
      if (method !== "eth_signTypedData_v4")
        throw new Error(`The wallet was asked for ${method}.`)
      const [, json] = params as [Address, string]
      const typedData = JSON.parse(json) as {
        domain: Record<string, unknown>
        message: Record<string, unknown>
        primaryType: string
        types: Record<string, { name: string; type: string }[]>
      }
      const fields = typedData.types[typedData.primaryType] ?? []
      const message = Object.fromEntries(
        Object.entries(typedData.message).map(([name, value]) => [
          name,
          fields.find((field) => field.name === name)?.type.startsWith("uint")
            ? BigInt(value as string)
            : value
        ])
      )
      const { EIP712Domain: _domain, ...types } = typedData.types
      return wallet.signTypedData({
        domain: typedData.domain,
        message,
        primaryType: typedData.primaryType,
        types
      } as never)
    }
  } as unknown as EIP1193Provider
  return { methods, provider }
}

/** The approving guardian's hook: its approval, then the wallet finalizes. */
const createApprove = () => {
  const calls: Parameters<SliceWalletRecoveryApprove>[0][] = []
  const approve: SliceWalletRecoveryApprove = async (input) => {
    calls.push(input)
    const signerSignature = async (
      group: NonNullable<typeof input.operations.creation>
    ) => {
      const approvalTypedData = getSliceWalletRecoveryApprovalTypedData({
        configuration: input.request.configuration,
        operation: group.userOperation,
        permissionId: input.request.permissionId,
        signerModule
      })
      const finalizationTypedData = getSliceWalletRecoveryFinalizationTypedData(
        {
          configuration: input.request.configuration,
          replayable: true,
          signerModule,
          userOperationHash: group.hash
        }
      )
      const approval = {
        approval: encodeSliceWalletSecp256k1Approval(
          await approver.signTypedData(approvalTypedData)
        ),
        guardian: approver.address
      }
      // The requester signs last, its approval packed.
      const finalization = {
        approval: await input.finalize(finalizationTypedData as never),
        guardian: input.request.finalizer
      }
      return encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData,
        approvals: [approval],
        finalization,
        finalizationTypedData,
        recoveryGuardians: input.request.recoveryGuardians
      })
    }
    return {
      ...(input.operations.creation === undefined
        ? {}
        : { creation: await signerSignature(input.operations.creation) }),
      execution: await signerSignature(input.operations.execution)
    }
  }
  return { approve, calls }
}

const walletAccountOf = async () => {
  const { initConfig } = await buildRecoveryPermissionInitConfig({
    recoveryGuardians: pairGuardians
  })
  const account = await predictSliceWalletKernelAccountAddress({
    chainId: base.id,
    credential,
    recoveryGuardians: pairGuardians
  })
  // The account as a wallet's recovery takes it: its address, its
  // guardians, and how it was created (what deploys it where missing).
  return {
    account,
    creation: {
      accountIndex: 0,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey: credential.publicKey,
      factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
      initConfig
    },
    recoveryGuardians: pairGuardians
  } as const
}

describe("recovery by a wallet, from the account's address alone", () => {
  it("recovers where the account lives, and leaves out a chain it can't deploy it on", async () => {
    const aloneGuardians = createSliceWalletRecoveryGuardians({
      keys: [{ address: wallet.address, kind: "wallet" }],
      threshold: 1
    })
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      recoveryGuardians: aloneGuardians
    })
    const chains = await createChains({
      account,
      creationGuardians: aloneGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    const storage = createStorage()
    const { provider } = createWalletProvider()
    // Nothing but the address: no guardians, no creation.
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      source: {
        account,
        allowedChainIds: [base.id],
        kind: "wallet",
        payer: privateKeyToAccount(payerKey),
        provider,
        signerAddress: wallet.address
      }
    })
    const status = await runtime.getStatus()
    expect(status.chains.map(({ chainId }) => chainId)).toEqual([mainnet.id])
    expect(status.leftOut).toEqual([
      {
        authorization: false,
        chainId: base.id,
        chainName: "Base",
        note: "The account isn’t set up on Base yet, and it can’t be set up there from its address alone. Nothing is done on Base.",
        reason: "creation-unknown"
      }
    ])
    await runtime.propose()
    expect(ethereum.sent).toEqual(["handleOps"])
    expect(baseChain.sent).toEqual([])
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    expect(ethereum.root).toEqual(ownerOf(replacement.publicKey))
    // The account's own number isn't known from its address: Slice ID's
    // registration is told so, and resolves it.
    const register = mock<SliceWalletRecoveryRegistration>(async () => {})
    await runtime.completeInPlace(register)
    expect(register.mock.calls[0]?.[0]).toMatchObject({
      account,
      accountIndex: null,
      chainId: mainnet.id
    })
    expect(readSession(storage)).toMatchObject({
      accounts: [{ account, phase: "verified" }],
      guardianAddress: wallet.address,
      signer: "wallet"
    })
    expect(readSession(storage)?.credentialIdHash).toBeUndefined()
    for (const { methods } of chains)
      expect(methods).not.toContain("eth_getLogs")
  })

  it("sets the account up before journaling, so a later visit resumes from the address alone", async () => {
    const aloneGuardians = createSliceWalletRecoveryGuardians({
      keys: [{ address: wallet.address, kind: "wallet" }],
      threshold: 1
    })
    const { initConfig } = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: aloneGuardians
    })
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      recoveryGuardians: aloneGuardians
    })
    const chains = await createChains({
      account,
      creationGuardians: aloneGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    // Base's proposal doesn't get through on the first visit.
    baseChain.faults.unreachableSends = 1
    const storage = createStorage()
    const createReplacementCredential = mock(async () => replacement)
    const options = runtimeOptions(chains, {
      createReplacementCredential,
      storage
    })
    const source = {
      account,
      allowedChainIds: [base.id],
      kind: "wallet",
      payer: privateKeyToAccount(payerKey),
      provider: createWalletProvider().provider,
      signerAddress: wallet.address
    } as const
    // A lookup told how the account was created: Base, without code, is
    // part of the recovery and deployed before anything is journaled.
    const first = await createSliceWalletRecoveryRuntime({
      ...options,
      source: {
        ...source,
        creation: {
          accountIndex: 0,
          credentialIdHash: credential.credentialIdHash,
          credentialPublicKey: credential.publicKey,
          factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
          initConfig
        }
      }
    })
    await expect(first.propose()).rejects.toBeInstanceOf(
      SliceWalletRecoveryIncompleteError
    )
    expect(baseChain.sent).toEqual(["deploy"])
    // Another visit knows the address alone, and needs nothing more.
    const later = await createSliceWalletRecoveryRuntime({ ...options, source })
    await later.propose()
    expect(createReplacementCredential).toHaveBeenCalledTimes(1)
    expect(baseChain.sent).toEqual(["deploy", "handleOps"])
    expect(baseChain.operations).toEqual(ethereum.operations)
    expect((await later.getStatus()).leftOut).toEqual([])
  })

  it("refuses a wallet that isn't one of the guardians it was told", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    const { provider } = createWalletProvider()
    await expect(
      createSliceWalletRecoveryRuntime({
        ...runtimeOptions(chains),
        source: {
          account: keyAccount,
          allowedChainIds: [base.id],
          kind: "wallet",
          payer: privateKeyToAccount(payerKey),
          provider,
          recoveryGuardians: keyGuardians,
          signerAddress: wallet.address
        }
      })
    ).rejects.toThrow(
      "This wallet isn’t one of the recovery wallets given for this account."
    )
  })
})

describe("opening a wallet's recovery of the account it is given", () => {
  const open = (
    chains: readonly ReturnType<typeof createChain>[],
    input: Pick<
      Parameters<typeof unlockSliceWalletRecoveryWallet>[0],
      "account" | "candidates" | "creation"
    >
  ) =>
    unlockSliceWalletRecoveryWallet({
      ...runtimeOptions(chains),
      ...input,
      allowedChainIds: [mainnet.id, base.id],
      payer: privateKeyToAccount(payerKey),
      provider: createWalletProvider().provider,
      signerAddress: wallet.address
    })

  it("asks each chain whether the wallet is the account's recovery, and never for logs", async () => {
    const aloneGuardians = createSliceWalletRecoveryGuardians({
      keys: [{ address: wallet.address, kind: "wallet" }],
      threshold: 1
    })
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      recoveryGuardians: aloneGuardians
    })
    const chains = await createChains({
      account,
      creationGuardians: aloneGuardians
    })
    // Deployed on Base alone: Ethereum, without code, tells nothing.
    chains[1].deploy()
    const unlocked = await open(chains, { account })
    expect(unlocked).toMatchObject({
      chainId: base.id,
      defaultAccount: { account, accountIndex: 0 },
      signer: "wallet",
      signerAddress: wallet.address
    })
    const runtime = await unlocked?.activate()
    expect(runtime?.account).toBe(account)
    for (const { methods } of chains)
      expect(methods).not.toContain("eth_getLogs")
  })

  it("answers null for an account the wallet doesn't recover", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.deploy()
    expect(await open(chains, { account: keyAccount })).toBeNull()
  })

  it("finds the set the wallet shares the recovery with among the ones it is told", async () => {
    const walletAccount = await walletAccountOf()
    const chains = await createChains({
      account: walletAccount.account,
      creationGuardians: pairGuardians
    })
    chains[0].deploy()
    // Alone, the wallet recovers nothing here.
    expect(await open(chains, { account: walletAccount.account })).toBeNull()
    const unlocked = await open(chains, {
      account: walletAccount.account,
      candidates: getSliceWalletRecoveryWalletCandidates({
        others: [approver.address],
        wallet: wallet.address
      })
    })
    expect(unlocked?.chainId).toBe(mainnet.id)
  })

  it("deploys nowhere from a creation that doesn't derive the account", async () => {
    const walletAccount = await walletAccountOf()
    const chains = await createChains({
      account: walletAccount.account,
      creationGuardians: pairGuardians
    })
    // Deployed nowhere: only its creation could tell these guardians are
    // its recovery, and this one is another account's.
    expect(
      await open(chains, {
        account: walletAccount.account,
        candidates: [pairGuardians],
        creation: { ...walletAccount.creation, accountIndex: 5 }
      })
    ).toBeNull()
    expect(
      (
        await open(chains, {
          account: walletAccount.account,
          candidates: [pairGuardians],
          creation: walletAccount.creation
        })
      )?.defaultAccount
    ).toMatchObject({ account: walletAccount.account, accountIndex: 0 })
  })

  it("says the network couldn't be reached when no chain answers", async () => {
    const chains = await createChains({
      account: keyAccount,
      creationGuardians: keyGuardians
    })
    for (const chain of chains) chain.faults.unreachable = true
    await expect(open(chains, { account: keyAccount })).rejects.toThrow(
      "The network could not be reached to read the account."
    )
  })
})

describe("recovery by several guardians", () => {
  it("collects approvals after the passkey and the journal, the wallet signing last and never paying", async () => {
    const walletAccount = await walletAccountOf()
    const chains = await createChains({
      account: walletAccount.account,
      creationGuardians: pairGuardians
    })
    chains[0].deploy()
    const storage = createStorage()
    const { approve, calls } = createApprove()
    const { methods, provider } = createWalletProvider()
    const payer = privateKeyToAccount(payerKey)
    const order: string[] = []
    const createReplacementCredential = mock(async () => {
      order.push("passkey")
      return replacement
    })
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential, storage }),
      approve: async (input) => {
        // The request is journaled before anyone is asked to sign.
        order.push(
          `approve:${readSession(storage)?.accounts[0]?.phase ?? "none"}`
        )
        return approve(input)
      },
      source: {
        ...walletAccount,
        allowedChainIds: [base.id],
        kind: "wallet",
        payer,
        provider,
        signerAddress: wallet.address
      }
    })
    const pending = await runtime.propose()
    expect(order).toEqual(["passkey", "approve:requested"])
    const [input] = calls
    expect(input?.request).toMatchObject({
      account: walletAccount.account,
      accountIndex: 0,
      chainIds: [mainnet.id, base.id],
      configuration: getSliceWalletRecoveryConfigurationHash({
        generation: 0,
        recoveryGuardians: pairGuardians
      }),
      factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
      finalizer: wallet.address,
      permissionId: await permissionIdOf(pairGuardians),
      recoveryGuardians: pairGuardians,
      replacement: {
        credentialIdHash: replacementCredential.credentialIdHash,
        publicKey: replacement.publicKey
      }
    })
    expect(input?.proposal).toEqual({
      callData: pending.proposals[0]?.callData,
      nonce: BigInt(pending.proposals[0]?.nonce)
    })
    expect(input?.operations.creation?.chainIds).toEqual([mainnet.id, base.id])
    // The bytes the hook returned, attached as they are.
    const [sent] = chains[0].operations
    const hookSignatures = await approve(input as never)
    expect(sent?.signature).toBe(
      attachSliceWalletRecoverySignature({
        signerSignature: hookSignatures.creation as Hex,
        userOperation: input?.operations.creation?.userOperation as never
      }).signature
    )
    // The wallet only signed: two finalizations per hook run. The page's
    // key sent every transaction.
    expect(new Set(methods)).toEqual(new Set(["eth_signTypedData_v4"]))
    expect((await runtime.getStatus()).payerAddress).toBe(payer.address)
    expect(chains[1].sent).toEqual(["deploy", "handleOps"])
  })

  it("asks again for the same hashes after a failed collection, and never without approvals", async () => {
    const walletAccount = await walletAccountOf()
    const chains = await createChains({
      account: walletAccount.account,
      creationGuardians: pairGuardians
    })
    chains[0].deploy()
    chains[1].deploy()
    const storage = createStorage()
    const { approve, calls } = createApprove()
    const { provider } = createWalletProvider()
    const source = {
      ...walletAccount,
      allowedChainIds: [base.id],
      kind: "wallet",
      payer: privateKeyToAccount(payerKey),
      provider,
      signerAddress: wallet.address
    } as const
    // Without the hook, a guardian below the threshold can't start.
    const createReplacementCredential = mock(async () => replacement)
    const alone = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential, storage }),
      source
    })
    await expect(alone.propose()).rejects.toThrow(
      "the other guardians must approve"
    )
    expect(createReplacementCredential).not.toHaveBeenCalled()
    // The first collection fails; the request stays journaled.
    let attempts = 0
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential, storage }),
      approve: async (input) => {
        attempts += 1
        if (attempts === 1) {
          calls.push(input)
          throw new Error("Not every guardian approved yet.")
        }
        return approve(input)
      },
      source
    })
    await expect(runtime.propose()).rejects.toThrow("Not every guardian")
    expect(chains[0].sent).toEqual([])
    expect(
      (await runtime.getStatus()).chains.map(({ request }) => request)
    ).toEqual(["requested", "requested"])
    await runtime.propose()
    expect(createReplacementCredential).toHaveBeenCalledTimes(1)
    const [first, second] = calls
    expect(second?.operations.creation?.hash).toBe(
      first?.operations.creation?.hash as Hex
    )
    expect(second?.operations.execution.hash).toBe(
      first?.operations.execution.hash
    )
    expect(second?.request).toEqual(first?.request as never)
  })

  it("journals nothing and asks no one when the passkey can't be created, then creates it once", async () => {
    const walletAccount = await walletAccountOf()
    const chains = await createChains({
      account: walletAccount.account,
      creationGuardians: pairGuardians
    })
    chains[0].deploy()
    chains[1].deploy()
    const storage = createStorage()
    const { approve, calls } = createApprove()
    const { methods, provider } = createWalletProvider()
    // The host's device still holds one of the account's passkeys: the
    // browser refuses to save another beside it.
    const refusal = Object.assign(
      new Error("The authenticator already holds an excluded credential."),
      { name: "InvalidStateError" }
    )
    let held = true
    const createReplacementCredential = mock(async () => {
      if (held) throw refusal
      return replacement
    })
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { createReplacementCredential, storage }),
      approve,
      source: {
        ...walletAccount,
        allowedChainIds: [base.id],
        kind: "wallet",
        payer: privateKeyToAccount(payerKey),
        provider,
        signerAddress: wallet.address
      }
    })
    await expect(runtime.propose()).rejects.toBe(refusal)
    // Nothing to resume, sign or send: the next try starts clean.
    expect(readSession(storage)).toBeNull()
    expect((await runtime.getStatus()).pending).toBeNull()
    expect(calls).toEqual([])
    expect(methods).not.toContain("eth_signTypedData_v4")
    expect(chains.map(({ sent }) => sent)).toEqual([[], []])
    held = false
    await runtime.propose()
    // The request has its passkey: running the step again reuses it.
    await runtime.propose()
    expect(createReplacementCredential).toHaveBeenCalledTimes(2)
    expect(
      readSession(storage)?.accounts[0]?.temporaryCredential.credentialId
    ).toBe(replacement.id)
  })

  it("deploys every chain before the hook runs, and asks no one when a deployment fails", async () => {
    const walletAccount = await walletAccountOf()
    const chains = await createChains({
      account: walletAccount.account,
      creationGuardians: pairGuardians
    })
    const [ethereum, baseChain] = chains
    ethereum.deploy()
    baseChain.faults.unreachableDeploys = 1
    const { approve } = createApprove()
    const { provider } = createWalletProvider()
    const deployedWhenAsked: boolean[] = []
    const asked = mock(
      async (input: Parameters<SliceWalletRecoveryApprove>[0]) => {
        deployedWhenAsked.push(baseChain.deployed)
        return approve(input)
      }
    )
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      approve: asked,
      source: {
        ...walletAccount,
        allowedChainIds: [base.id],
        kind: "wallet",
        payer: privateKeyToAccount(payerKey),
        provider,
        signerAddress: wallet.address
      }
    })
    const failure = await runtime.propose().then(
      () => null,
      (error: unknown) => error
    )
    expect(failure).toBeInstanceOf(SliceWalletRecoveryIncompleteError)
    expect(
      (failure as SliceWalletRecoveryIncompleteError).chains
    ).toMatchObject([{ chainId: base.id, status: "undeployed" }])
    expect(asked).not.toHaveBeenCalled()
    // The retry deploys Base, then asks: the guardians are readable there.
    await runtime.propose()
    expect(deployedWhenAsked).toEqual([true])
    expect(baseChain.sent).toEqual(["deploy", "handleOps"])
  })

  it("asks the hook for the execution alone when none is stored", async () => {
    const walletAccount = await walletAccountOf()
    const chains = await createChains({
      account: walletAccount.account,
      creationGuardians: pairGuardians
    })
    chains[0].deploy()
    chains[1].deploy()
    const storage = createStorage()
    const { approve, calls } = createApprove()
    const { provider } = createWalletProvider()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      approve,
      source: {
        ...walletAccount,
        allowedChainIds: [base.id],
        kind: "wallet",
        payer: privateKeyToAccount(payerKey),
        provider,
        signerAddress: wallet.address
      }
    })
    await runtime.propose()
    // This browser lost the execution's signature.
    const session = readSession(storage)
    const account = session?.accounts[0]
    if (session === null || account?.requests?.[0] === undefined)
      throw new Error("Expected a journaled request.")
    const savedRequest = account.requests[0]
    saveSliceWalletRecoverySession(storage, {
      ...session,
      accounts: [
        {
          ...account,
          requests: [
            {
              ...savedRequest,
              execution: {
                ...savedRequest.execution,
                signature: "0x"
              }
            }
          ]
        }
      ]
    })
    expect(runtime.getSignedExecutions()).toEqual([])
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    const last = calls.at(-1)
    expect(last?.operations.creation).toBeUndefined()
    expect(last?.operations.execution.userOperation.nonce).toBe(
      BigInt(savedRequest.proposal.nonce)
    )
    expect(chains[0].root).toEqual(ownerOf(replacement.publicKey))
    expect(chains[1].root).toEqual(chains[0].root)
  })
})

/**
 * Slice ID's recovery window, as the handover opens it: it asks the
 * recovered root to authorize `passkey`, keeps each answer (`answers`), and
 * returns the passkey registered. Any window opened after it is closed at
 * once, so a later ceremony is refused.
 */
const createIdRecoveryCeremony = (passkey: {
  credentialId: string
  publicKey: Hex
}) => {
  const answers: SliceWalletProtocolValue[] = []
  let onMessage:
    | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
    | null = null
  let opened = 0
  let closed = false
  const challenge = `0x${"55".repeat(32)}` as const
  const credentialIdHash = getSliceWalletCredentialIdHash(passkey.credentialId)
  const popup = Object.assign(Object.create(null) as WindowProxy, {
    close: () => {
      closed = true
    },
    get closed() {
      return closed
    },
    location: { href: "about:blank" },
    postMessage: (
      message: { nonce: Hex },
      _targetOrigin: string,
      [port]: MessagePort[]
    ) => {
      if (port === undefined) throw new Error("Expected the ceremony's port.")
      const { searchParams } = new URL(popup.location.href)
      const request = {
        accountAddress: searchParams.get("account") as Address,
        accountIndex: Number(searchParams.get("accountIndex")),
        challenge,
        chainId: Number(searchParams.get("chainId")),
        credentialIdHash,
        factoryVersion: searchParams.get("factoryVersion") ?? "",
        publicKey: passkey.publicKey
      }
      port.addEventListener(
        "message",
        (event: MessageEvent<SliceWalletProtocolValue>) => {
          answers.push(event.data)
          const answer = event.data as { recoveryPermissionId: Hex }
          port.postMessage({
            credentialId: passkey.credentialId,
            nonce: message.nonce,
            registry: {
              accountAddress: request.accountAddress,
              accountIndex: request.accountIndex,
              createdAt: new Date(0).toISOString(),
              credentialIdHash,
              factoryVersion: request.factoryVersion,
              publicKey: passkey.publicKey,
              recoveryGuardians: keyGuardians,
              recoveryPermissionId: answer.recoveryPermissionId,
              registrationKind: "existing_account"
            },
            type: "slice-wallet:recovery-credential",
            version: 1
          })
        },
        { once: true }
      )
      port.start()
      port.postMessage({
        account: request.accountAddress,
        accountIndex: request.accountIndex,
        challenge,
        chainId: request.chainId,
        credentialIdHash,
        factoryVersion: request.factoryVersion,
        message: formatSliceWalletExistingCredentialAuthorization(request),
        nonce: message.nonce,
        publicKey: passkey.publicKey,
        type: "slice-wallet:recovery-root-authorization",
        version: 1
      })
    }
  })
  const window = Object.assign(Object.create(null) as Window, {
    addEventListener: (type: string, listener: EventListener) => {
      if (type === "message")
        onMessage = listener as typeof onMessage & EventListener
    },
    crypto: globalThis.crypto,
    matchMedia: () => ({ matches: false }),
    navigator: {
      userActivation: { isActive: true },
      userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36"
    },
    open: () => {
      opened += 1
      if (opened > 1) return { closed: true, location: { href: "" } }
      queueMicrotask(() =>
        onMessage?.(
          Object.assign(
            Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
            {
              data: { type: "slice-wallet:ceremony-ready", version: 1 },
              origin: "https://id.slice.so",
              source: popup
            }
          )
        )
      )
      return popup
    },
    removeEventListener: (type: string, listener: EventListener) => {
      if (type === "message" && onMessage === listener) onMessage = null
    }
  })
  return { answers, window }
}

/**
 * Runs `run` in a browser whose passkey prompt returns one fixed assertion:
 * the chains here check no signature, only that there is one.
 */
const withPasskeyAssertions = async <Result>(
  run: () => Promise<Result>,
  /** Called with each challenge the passkey is asked to sign. */
  onPrompt: (challenge: Hex) => void = () => {}
) => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "window")
  Object.defineProperty(globalThis, "window", {
    configurable: true,
    value: {
      navigator: {
        credentials: {
          get: async ({
            publicKey
          }: {
            publicKey: { challenge: ArrayBuffer | Uint8Array }
          }) => {
            onPrompt(bytesToHex(new Uint8Array(publicKey.challenge)))
            return {
              id: replacement.id,
              response: {
                authenticatorData: Uint8Array.from([1, 2]).buffer,
                // The challenge asked for, as a browser writes it back.
                clientDataJSON: new TextEncoder().encode(
                  `{"type":"webauthn.get","challenge":"${btoa(
                    String.fromCharCode(...new Uint8Array(publicKey.challenge))
                  )
                    .replaceAll("+", "-")
                    .replaceAll("/", "_")
                    .replace(/=+$/, "")}"}`
                ).buffer,
                // DER for r = 1, s = 2.
                signature: Uint8Array.from([0x30, 6, 2, 1, 1, 2, 1, 2]).buffer
              }
            }
          }
        }
      }
    }
  })
  try {
    return await run()
  } finally {
    if (previous === undefined) Reflect.deleteProperty(globalThis, "window")
    else Object.defineProperty(globalThis, "window", previous)
  }
}

/**
 * A root change of `account`, signed (fakely) for every chain, as Slice ID
 * sends one: the next of the root's replayable sequence, counted by test,
 * its calls followed by the account's record of it.
 */
const createRootChanges = (account: Address) => {
  let sequence = 0n
  return ({
    calls,
    fee = true
  }: {
    calls: readonly { data: Hex; to: Address; value: bigint }[]
    /** A change that charges nothing fits every chain, like recovery's. */
    fee?: boolean
  }): SliceWalletReplayableUserOperation => {
    sequence += 1n
    const nonce = (getKernelReplayableRootNonceKey() << 64n) | (sequence - 1n)
    return {
      callData: encodeSliceWalletChangeCallData(calls),
      callGasLimit: 700_000n,
      maxFeePerGas: fee ? 1_000_000n : 0n,
      maxPriorityFeePerGas: fee ? 1_000n : 0n,
      nonce,
      preVerificationGas: 150_000n,
      sender: account,
      signature: `0x${"aa".repeat(65)}`,
      verificationGasLimit: 2_000_000n
    }
  }
}

/** One of the account's passkeys cancelling a proposal. */
const cancelProposalCall = ({
  account,
  callData,
  nonce,
  permissionId
}: {
  account: Address
  callData: Hex
  nonce: bigint
  permissionId: Hex
}) => ({
  data: encodeFunctionData({
    abi: timelockPolicyAbi,
    args: [
      pad(permissionId, { dir: "right", size: 32 }),
      account,
      callData,
      nonce
    ],
    functionName: "cancelProposal"
  }),
  to: sliceWalletTimelockPolicyAddress,
  value: 0n
})

/*
 * Guardians as Slice ID sets them up, each one member of WeightedSigner:
 * the recovery code (its composite key), a passkey guardian (its composite
 * key, as an owner's), and two wallets. k = 2 of the n = 3 others: the code
 * at k and threshold k recovers alone; required, the code at n − k + 1 and
 * threshold n + 1 recovers only with k of the others.
 */
const guardianPasskey = await createTestOwner("guardian passkey")
const guardianPasskeyKey = {
  kind: "passkey",
  publicKey: guardianPasskey.publicKey
} as const
const others = [
  guardianPasskeyKey,
  { address: approver.address, kind: "wallet" },
  { address: wallet.address, kind: "wallet" }
] as const
const codeAtK = createSliceWalletRecoveryGuardians({
  keys: [{ ...codeKey, weight: 2 }, ...others],
  threshold: 2
})
const codeRequired = createSliceWalletRecoveryGuardians({
  keys: [{ ...codeKey, weight: 2 }, ...others],
  threshold: 4
})

/** An account created with `recoveryGuardians`, and its recovery code. */
const codeAccountOf = async (
  recoveryGuardians: SliceWalletRecoveryGuardians
) => {
  const account = await predictSliceWalletKernelAccountAddress({
    chainId: base.id,
    credential,
    recoveryGuardians
  })
  return {
    account,
    source: {
      allowedChainIds: [base.id],
      kind: "code",
      leanSphincs,
      recoveryCode: encodeSliceWalletRecoveryCode({
        account,
        accountIndex: 0,
        chainId: base.id,
        credentialIdHash: credential.credentialIdHash,
        credentialPublicKey: credential.publicKey,
        recoveryGuardians,
        recoverySeed
      })
    }
  } as const
}

/** The approvers this hook collects, by what they sign. */
type Approver = (
  typedData: ReturnType<typeof getSliceWalletRecoveryApprovalTypedData>
) => Promise<{ approval: Hex; guardian: Address }>
const walletApprover =
  (signer: typeof wallet): Approver =>
  async (typedData) => ({
    approval: encodeSliceWalletSecp256k1Approval(
      await signer.signTypedData(typedData)
    ),
    guardian: signer.address
  })
const passkeyApprover: Approver = async (typedData) => ({
  approval: await signSliceWalletRecoveryPasskeyTypedData({
    publicKey: guardianPasskey.publicKey,
    sign: testOwnerSigner(guardianPasskey, idOrigin),
    typedData
  }),
  guardian: getSliceWalletOwnerId(guardianPasskey.publicKey)
})

/**
 * A hook that collects `approvers`' approvals, then the requester's last,
 * each checked as the signer will, passkeys at Slice ID's origin.
 */
const approveWith = (approvers: readonly Approver[]) => {
  const calls: Parameters<SliceWalletRecoveryApprove>[0][] = []
  const approve: SliceWalletRecoveryApprove = async (input) => {
    calls.push(input)
    const signerSignature = async (
      operation: NonNullable<typeof input.operations.creation>
    ) => {
      const approvalTypedData = getSliceWalletRecoveryApprovalTypedData({
        configuration: input.request.configuration,
        operation: operation.userOperation,
        permissionId: input.request.permissionId,
        signerModule
      })
      const finalizationTypedData = getSliceWalletRecoveryFinalizationTypedData(
        {
          configuration: input.request.configuration,
          replayable: true,
          signerModule,
          userOperationHash: operation.hash
        }
      )
      return encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData,
        approvals: await Promise.all(
          approvers.map((approver) => approver(approvalTypedData))
        ),
        finalization: {
          approval: await input.finalize(finalizationTypedData as never),
          guardian: input.request.finalizer
        },
        finalizationTypedData,
        idOrigin,
        recoveryGuardians: input.request.recoveryGuardians
      })
    }
    return {
      ...(input.operations.creation === undefined
        ? {}
        : { creation: await signerSignature(input.operations.creation) }),
      execution: await signerSignature(input.operations.execution)
    }
  }
  return { approve, calls }
}

/** The signer part of a sent operation's signature: its packed approvals. */
const approvalsOf = (userOperation: SliceWalletReplayableUserOperation) => {
  const [signatures] = decodeAbiParameters(
    [{ type: "bytes[]" }],
    userOperation.signature
  )
  return splitSliceWalletWeightedApprovals(signatures.at(-1) ?? "0x")
}
const signerOf = (approval: Hex) =>
  approval.startsWith("0x00")
    ? null
    : getSliceWalletSignerId(readSliceWalletKeyApproval(approval).signer)

describe("recovery by composite guardians", () => {
  it("lets a code at weight k recover alone, from the set it carries", async () => {
    const { account, source } = await codeAccountOf(codeAtK)
    const chains = await createChains({ account, creationGuardians: codeAtK })
    for (const chain of chains) chain.deploy()
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains),
      source
    })
    expect(runtime.account).toBe(account)
    await runtime.propose()
    for (const chain of chains) expect(chain.refused).toEqual([])
    const [sent] = chains[0].operations
    // The code alone, signing last with both of its keys.
    const approvals = approvalsOf(sent as SliceWalletReplayableUserOperation)
    expect(approvals.map(signerOf)).toEqual([guardianAddress])
    expect((await runtime.getStatus()).guardianAddress).toBe(guardianAddress)
  })

  it("starts from a required code: the others approve, the code signs last and pays", async () => {
    const { account, source } = await codeAccountOf(codeRequired)
    const chains = await createChains({
      account,
      creationGuardians: codeRequired
    })
    for (const chain of chains) chain.deploy()
    // Without the others' approvals, the code can't start.
    await expect(
      (
        await createSliceWalletRecoveryRuntime({
          ...runtimeOptions(chains),
          source
        })
      ).propose()
    ).rejects.toThrow("the other guardians must approve")
    // One other guardian is short: 2 + 1 of 4.
    const short = approveWith([walletApprover(approver)])
    await expect(
      (
        await createSliceWalletRecoveryRuntime({
          ...runtimeOptions(chains),
          approve: short.approve,
          source
        })
      ).propose()
    ).rejects.toThrow("add up to 3 of the 4 needed")
    for (const chain of chains) expect(chain.operations).toEqual([])
    // The passkey guardian and a wallet: 2 + 1 + 1.
    const { approve, calls } = approveWith([
      passkeyApprover,
      walletApprover(approver)
    ])
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage: createStorage() }),
      approve,
      source
    })
    await runtime.propose()
    for (const chain of chains) expect(chain.refused).toEqual([])
    const [input] = calls
    // The request names the set the code carries, and the code as finalizer.
    expect(input?.request.recoveryGuardians).toEqual(codeRequired)
    expect(input?.request.finalizer).toBe(guardianAddress)
    const [sent] = chains[0].operations
    const approvals = approvalsOf(sent as SliceWalletReplayableUserOperation)
    expect(approvals).toHaveLength(3)
    expect(signerOf(approvals.at(-1) as Hex)).toBe(guardianAddress)
    expect(chains[0].transactionCount(payerAddress)).toBe(1)
    advanceAll(chains, delay + 10n)
    await runtime.execute()
    for (const chain of chains)
      expect(chain.root).toEqual(ownerOf(replacement.publicKey))
  })

  it("recovers with guardians alone: a passkey guardian signs last after a wallet", async () => {
    const guardiansAlone = createSliceWalletRecoveryGuardians({
      keys: others,
      threshold: 2
    })
    const { initConfig } = await buildRecoveryPermissionInitConfig({
      recoveryGuardians: guardiansAlone
    })
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      recoveryGuardians: guardiansAlone
    })
    const chains = await createChains({
      account,
      creationGuardians: guardiansAlone
    })
    chains[0].deploy()
    const storage = createStorage()
    const payer = privateKeyToAccount(payerKey)
    const { approve, calls } = approveWith([walletApprover(approver)])
    const prompts: Hex[] = []
    const sign = testOwnerSigner(guardianPasskey, idOrigin)
    const runtime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage }),
      approve,
      source: {
        account,
        allowedChainIds: [base.id],
        creation: {
          accountIndex: 0,
          credentialIdHash: credential.credentialIdHash,
          credentialPublicKey: credential.publicKey,
          factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
          initConfig
        },
        idOrigin,
        kind: "passkey",
        payer,
        publicKey: guardianPasskey.publicKey,
        recoveryGuardians: guardiansAlone,
        sign: (challenge) => {
          prompts.push(challenge)
          return sign(challenge)
        }
      }
    })
    await runtime.propose()
    for (const chain of chains) expect(chain.refused).toEqual([])
    const passkeyId = getSliceWalletOwnerId(guardianPasskey.publicKey)
    expect(calls[0]?.request.finalizer).toBe(passkeyId)
    // One prompt for each operation it finalizes: the creation and the
    // execution.
    expect(prompts).toHaveLength(2)
    const [sent] = chains[0].operations
    const approvals = approvalsOf(sent as SliceWalletReplayableUserOperation)
    expect(approvals.map(signerOf)).toEqual([null, passkeyId])
    const status = await runtime.getStatus()
    expect(status).toMatchObject({
      guardianAddress: passkeyId,
      payerAddress: payer.address,
      signer: "passkey"
    })
    // Its session is named by its guardians, as a wallet's is.
    expect(readSession(storage)).toMatchObject({
      guardianAddress: passkeyId,
      recoveryGuardians: guardiansAlone,
      signer: "passkey"
    })
    // A wallet may sign last with the passkey approving, the same set.
    const byWallet = approveWith([passkeyApprover])
    const walletRuntime = await createSliceWalletRecoveryRuntime({
      ...runtimeOptions(chains, { storage: createStorage() }),
      approve: byWallet.approve,
      source: {
        account,
        allowedChainIds: [base.id],
        kind: "wallet",
        payer,
        provider: createWalletProvider().provider,
        recoveryGuardians: guardiansAlone,
        signerAddress: wallet.address
      }
    })
    expect((await walletRuntime.getStatus()).signer).toBe("wallet")
  })
})
