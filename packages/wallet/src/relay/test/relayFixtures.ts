import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionData,
  type Hex,
  isAddressEqual,
  pad,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { buildSliceWalletAccountChangeCopyCalls } from "../../accountTargetCalls"
import { encodeKernelCalls } from "../../kernel/execution"
import {
  buildSliceWalletAccountTargetProof,
  hashSliceWalletAccountTarget,
  serializeSliceWalletAccountTargetProof
} from "../../protocol/accountTarget"
import { buildSliceWalletAccountTargetMarkerCalls } from "../../protocol/accountTargetMarkers"
import {
  sliceWalletCurrentDeploymentProfileId,
  sliceWalletKernelAddresses,
  sliceWalletSimulationMulticall
} from "../../protocol/constants"
import { getSliceWalletOwnerId } from "../../protocol/ownerKey"
import {
  buildRecoveryPermissionInitConfig,
  createRecoveryPermission
} from "../../protocol/recovery"
import {
  getSliceWalletAccountChangeCopyNonce,
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../../protocol/rotationNonce"
import type { SliceWalletRegisteredRootCredential } from "../../protocol/types/account"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRecovery,
  SliceWalletAccountTargetRow,
  SliceWalletAccountTargetSigner,
  SliceWalletAccountTargetUserOperation
} from "../../protocol/types/accountTarget"
import type { SliceWalletRecoveryGuardians } from "../../protocol/types/recovery"
import {
  getSliceWalletRootInstallHash,
  getSliceWalletRootOperationApprovalHash,
  sliceWalletRootCreationSalt
} from "../../protocol/weightedRoot"
import { getSliceWalletRecoveryNonceKey } from "../../recovery"
import {
  buildSliceWalletRecoveryStop,
  getSliceWalletRecoveryStopNonceKey,
  serializeSliceWalletRecoveryStopEntry
} from "../../recoveryStop"
import {
  getSliceWalletAccountChangeApproval,
  signSliceWalletAccountChange
} from "../../rotation/change"
import { getSliceWalletAccountCreation } from "../../rotation/creation"
import { readSliceWalletAccountState } from "../../rotation/state"
import { createAccountChain } from "../../rotation/test/accountChain"
import { createTestOwner, signTestOwnerApproval } from "../../test/testOwner"
import type {
  SliceWalletRecoveryStop,
  SliceWalletRecoveryStopRequest
} from "../../types/recoveryStop"
import type {
  SliceWalletRelayCreation,
  SliceWalletRelayOperation,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey
} from "../../types/relay"
import type { SliceWalletAccountChangeScope } from "../../types/rotation"
import { sliceWalletRelayLimits } from "../limits"

export const idOrigin = "https://id.slice.so"
/**
 * Local development's chain: the one wallet chain admitted today, and so
 * the one the relayer sends on.
 */
export const chainId = 31_337

/**
 * An owner with its passkey's private key: its key is its passkey's, then a
 * leanSPHINCS key.
 */
export type Passkey = SliceWalletRegisteredRootCredential & {
  key: CryptoKey
  owner: Awaited<ReturnType<typeof createTestOwner>>
}

export const newPasskey = async (marker: number): Promise<Passkey> => {
  const owner = await createTestOwner(`owner ${marker}`)
  return {
    credentialIdHash: pad(toHex(marker), { size: 32 }),
    key: owner.key,
    owner,
    publicKey: owner.publicKey
  }
}

export const credentialOf = ({
  credentialIdHash,
  publicKey
}: Passkey): SliceWalletRegisteredRootCredential => ({
  credentialIdHash,
  publicKey
})

/** The passkey the account is created with, and two it adds later. */
export const first = await newPasskey(0xa1)
export const second = await newPasskey(0xa2)
export const third = await newPasskey(0xa3)

/** An owner's id, as WeightedValidator keeps it. */
export const ownerOf = (passkey: { publicKey: Hex }) =>
  getSliceWalletOwnerId(passkey.publicKey)

const guardians: SliceWalletRecoveryGuardians = {
  guardians: [
    {
      address: "0x00000000000000000000000000000000000000A1" as Address,
      weight: 1
    }
  ],
  threshold: 1
}

/** The recovery method the account is created with. */
export const recovery: SliceWalletAccountTargetRecovery = {
  permissionId: createRecoveryPermission({
    chainId,
    recoveryGuardians: guardians
  }).id,
  recoveryGuardians: guardians
}

/** The account's creation, as the registry's rows derive it. */
export const creation: SliceWalletRelayCreation = {
  call: getSliceWalletAccountCreation({
    chainId,
    credential: credentialOf(first),
    index: 0n,
    initConfig: (
      await buildRecoveryPermissionInitConfig({
        chainId,
        recoveryGuardians: guardians
      })
    ).initConfig
  }),
  owners: [credentialOf(first)],
  recovery
}
export const { account } = creation.call

/** The registry's row of the passkey the account was created with. */
export const creationCredential = {
  accountIndex: 0,
  ...credentialOf(first),
  factoryVersion: sliceWalletCurrentDeploymentProfileId,
  recoveryGuardians: guardians
}

/** The creation's install hash, which every approval in these tests binds. */
export const installHash = getSliceWalletRootInstallHash({
  owners: [first],
  salt: sliceWalletRootCreationSalt
})

/** `passkey` as the signer of an operation, under the creation's install. */
export const signerOf = (passkey: Passkey): SliceWalletAccountTargetSigner => ({
  ...credentialOf(passkey),
  installHash
})

/** A passkey's registry row, as the relayer reads it. */
export const rowOf = (
  passkey: Passkey,
  { removed = false }: { removed?: boolean } = {}
): SliceWalletRelayPasskey => ({ credential: credentialOf(passkey), removed })

/** WeightedValidator's `addOwner` of `passkey` at weight 1. */
export const addOwnerOf = (passkey: Passkey): SliceWalletAccountTargetCall => ({
  data: encodeFunctionData({
    abi: weightedValidatorAbi,
    args: [ownerOf(passkey), 1],
    functionName: "addOwner"
  }),
  to: sliceWalletKernelAddresses.weightedValidator,
  value: 0n
})

/** WeightedValidator's `removeOwner` of `passkey`. */
export const removeOwnerOf = (
  passkey: Passkey
): SliceWalletAccountTargetCall => ({
  data: encodeFunctionData({
    abi: weightedValidatorAbi,
    args: [ownerOf(passkey)],
    functionName: "removeOwner"
  }),
  to: sliceWalletKernelAddresses.weightedValidator,
  value: 0n
})

/**
 * The account's targets in these tests, one change each from its creation:
 * `second` added (version 1), `third` added (2), `first` removed (3).
 */
export const targets: readonly SliceWalletAccountTarget[] = [
  {
    account,
    owners: [credentialOf(first), credentialOf(second)],
    recovery,
    removed: [],
    version: 1
  },
  {
    account,
    owners: [credentialOf(first), credentialOf(second), credentialOf(third)],
    recovery,
    removed: [],
    version: 2
  },
  {
    account,
    owners: [credentialOf(second), credentialOf(third)],
    recovery,
    removed: [{ ...credentialOf(first), version: 3 }],
    version: 3
  }
]

/** The target of `version`, as the tests store it. */
export const targetAt = (version: number) => {
  const target = targets[version - 1]
  if (target === undefined) throw new Error(`No target at ${version}.`)
  return target
}

/** What a target's change starts from: the creation's for the first. */
export const previousOf = (version: number) =>
  version === 1
    ? { owners: creation.owners, recovery: creation.recovery }
    : targetAt(version - 1)

export const markersOf = (target: SliceWalletAccountTarget) =>
  buildSliceWalletAccountTargetMarkerCalls({
    account,
    targetHash: hashSliceWalletAccountTarget(target),
    version: target.version
  })

/** An account change's fees in these tests. */
export const fees = {
  maxFeePerGas: 2_000_000_000n,
  maxPriorityFeePerGas: 1_000_000n
}

/**
 * A chain's own operation of a change, unsigned: `calls` on the chain-bound
 * rotation key at `sequence`, with a fee, and `fields` besides.
 */
export const changeOf = ({
  calls,
  fields = {},
  sequence = 0n
}: {
  calls: readonly SliceWalletAccountTargetCall[]
  fields?: Partial<SliceWalletAccountTargetUserOperation>
  sequence?: bigint
}): SliceWalletAccountTargetUserOperation => ({
  callData: encodeKernelCalls(calls),
  callGasLimit: 400_000n,
  ...fees,
  nonce: (sliceWalletChainRotationNonceKey << 64n) | sequence,
  preVerificationGas: 100_000n,
  sender: account,
  signature: "0x",
  verificationGasLimit: 300_000n,
  ...fields
})

/** The catch-up copy of the change that sets `version`, unsigned. */
export const copyOf = (
  version: number
): SliceWalletAccountTargetUserOperation => ({
  callData: encodeKernelCalls(
    buildSliceWalletAccountChangeCopyCalls({
      chainId,
      next: targetAt(version),
      previous: previousOf(version)
    })
  ),
  ...sliceWalletRelayLimits.signedGas,
  maxFeePerGas: 0n,
  maxPriorityFeePerGas: 0n,
  nonce: getSliceWalletAccountChangeCopyNonce(version),
  sender: account,
  signature: "0x"
})

/**
 * `operations` signed by `by` with one approval of them all
 * (`getSliceWalletAccountChangeApproval`), each with its proof.
 */
export const signTogether = async <
  const Operation extends {
    chainId: number | null
    userOperation: SliceWalletAccountTargetUserOperation
  }
>({
  by,
  operations,
  origin = idOrigin
}: {
  by: Passkey
  operations: readonly Operation[]
  origin?: string
}) => {
  const { hash, proofs, proposals, root } = getSliceWalletAccountChangeApproval(
    { installHash, operations }
  )
  return signSliceWalletAccountChange({
    // Both of the owner's keys, in one prompt.
    approval: await signTestOwnerApproval({ hash, origin, owner: by.owner }),
    operations,
    proofs,
    proposals,
    root
  })
}

/** A request's operation of a chain's own, signed by `by` alone. */
export const changeOperation = async ({
  by,
  userOperation
}: {
  by: Passkey
  userOperation: SliceWalletAccountTargetUserOperation
}): Promise<SliceWalletRelayOperationRequest> => {
  const [signed] = await signTogether({
    by,
    operations: [{ chainId, userOperation }]
  })
  if (signed === undefined) throw new Error("Nothing was signed.")
  return {
    chainIds: [chainId],
    signer: signerOf(by),
    userOperation: signed.userOperation
  }
}

/** The copy of `version`'s change, signed by `by` with one approval of it alone. */
export const signedCopy = async ({
  by,
  version
}: {
  by: Passkey
  version: number
}): Promise<SliceWalletRelayOperationRequest> => {
  const [signed] = await signTogether({
    by,
    operations: [{ chainId: null, userOperation: copyOf(version) }]
  })
  if (signed === undefined) throw new Error("Nothing was signed.")
  return {
    chainIds: [chainId],
    signer: signerOf(by),
    userOperation: signed.userOperation
  }
}

/** A copy as the relayer reads a stored one. */
export const storedCopyOf = async (
  by: Passkey,
  version: number
): Promise<Extract<SliceWalletRelayOperation, { kind: "copy" }>> => ({
  ...(await signedCopy({ by, version })),
  kind: "copy",
  version
})

/** A recovery request of the account's own method, on `requestKey`. */
export const requestOf = (
  requestKey = 0x51cen
): SliceWalletRecoveryStopRequest => ({
  permissionId: recovery.permissionId,
  requestKey
})

/** The EntryPoint key of a request's own two operations. */
export const requestKeyOf = (request = requestOf()) =>
  getSliceWalletRecoveryNonceKey(request)

/** The EntryPoint key of a stop of a request. */
export const stopKeyOf = (request = requestOf()) =>
  getSliceWalletRecoveryStopNonceKey({ requestKey: request.requestKey })

/**
 * The one-prompt stop of `request` that `by` signs once for every chain,
 * with the relay's gas: its packed approval of the stop alone.
 */
export const signStop = async ({
  by,
  origin = idOrigin,
  request = requestOf(),
  sequence = 0n
}: {
  by: Passkey
  origin?: string
  request?: SliceWalletRecoveryStopRequest
  sequence?: bigint
}): Promise<SliceWalletRecoveryStop> => {
  const signer = signerOf(by)
  const { hash, userOperation } = buildSliceWalletRecoveryStop({
    account,
    gas: sliceWalletRelayLimits.signedGas,
    request,
    sequence,
    signer
  })
  return {
    request,
    sequence,
    signer,
    userOperation: {
      ...userOperation,
      signature: await signTestOwnerApproval({
        hash: getSliceWalletRootOperationApprovalHash({
          chainId,
          installHash,
          replayable: true,
          userOperationHash: hash,
          validator: sliceWalletKernelAddresses.weightedValidator
        }),
        origin,
        owner: by.owner
      })
    }
  }
}

/** A stop as a relay request's operation. */
export const stopOperation = (
  {
    signer,
    userOperation
  }: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">,
  chainIds: readonly number[] = [chainId]
): SliceWalletRelayOperationRequest => ({ chainIds, signer, userOperation })

/** A stop as it is stored beside the account's target: plain JSON. */
export const stopEntryOf = (
  stop: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">
) => serializeSliceWalletRecoveryStopEntry(stop)

/** The account's row: `target`, proven by its copy. */
export const storedRow = (
  target: SliceWalletAccountTarget,
  { signer, userOperation }: SliceWalletRelayOperationRequest
): SliceWalletAccountTargetRow => ({
  proof: buildSliceWalletAccountTargetProof({
    chainId: null,
    signer,
    userOperation
  }),
  target
})

/** An operation as a request's JSON carries it. */
export const wireOf = ({
  chainIds,
  signer,
  userOperation
}: SliceWalletRelayOperationRequest) => {
  const replayable = (userOperation.nonce >> 248n) & 0x40n
  const proof = serializeSliceWalletAccountTargetProof({
    chainId: replayable === 0n ? (chainIds[0] ?? chainId) : null,
    signer,
    userOperation
  })
  return {
    chainIds: [...chainIds],
    signer: proof.signer,
    userOperation: proof.userOperation
  }
}

/**
 * A chain holding the account, its root holding the creation's passkey and
 * `added` besides, with the markers of `version` where it is given: as
 * copies alone leave it when `copied`, by its own operations otherwise.
 */
export const chainWith = ({
  added = [],
  copied = false,
  deployed = true,
  version
}: {
  added?: readonly Passkey[]
  copied?: boolean
  deployed?: boolean
  version?: number
} = {}) => {
  const chain = createAccountChain({
    account,
    chainId,
    creation: creation.call
  })
  if (!deployed) return chain
  chain.deploy()
  if (
    (added.length > 0 || version !== undefined) &&
    !chain.execute([
      ...added.map(addOwnerOf),
      ...(version === undefined ? [] : markersOf(targetAt(version)))
    ])
  )
    throw new Error("The chain's changes did not run.")
  if (version !== undefined)
    chain.model.mutate(({ nonces }) => {
      // Each copy moves the chain-bound key on too; its own operations move
      // that key alone.
      nonces.set(sliceWalletChainRotationNonceKey, BigInt(version))
      if (copied)
        nonces.set(sliceWalletReplayableRotationNonceKey, BigInt(version))
    })
  return chain
}

export const readState = (
  chain: ReturnType<typeof chainWith>,
  scope: SliceWalletAccountChangeScope
) =>
  readSliceWalletAccountState({
    account,
    chainId,
    client: chain.client,
    scope
  })

class Reverted extends Error {}

/**
 * What one of the relayer's transactions does to `chain` when it runs, as
 * Kernel and EntryPoint do it; it throws where the chain would revert it.
 * Signatures are not checked here: an admitted operation's were. Answers
 * whether an operation's calls ran.
 */
export const applyRelayTransaction = (
  chain: ReturnType<typeof chainWith>,
  { data, to }: { data: Hex; to: Address }
) => {
  if (isAddressEqual(to, creation.call.factory)) {
    if (data.toLowerCase() !== creation.call.factoryData.toLowerCase())
      throw new Reverted("Another account's deployment.")
    if (chain.model.deployed) throw new Reverted("Already deployed.")
    chain.deploy()
    return true
  }
  if (!isAddressEqual(to, entryPoint09Address))
    throw new Reverted("Not a transaction the relayer sends.")
  const decoded = decodeFunctionData({ abi: entryPoint09Abi, data })
  if (decoded.functionName !== "handleOps")
    throw new Reverted("Not a transaction the relayer sends.")
  const [[packed]] = decoded.args
  if (packed === undefined) throw new Reverted("No operation.")
  if (packed.initCode !== "0x") {
    if (chain.model.deployed)
      throw new Reverted("AA10 sender already constructed")
    chain.deploy()
  } else if (!chain.model.deployed)
    throw new Reverted("AA20 account not deployed")
  const key = packed.nonce >> 64n
  const sequence = packed.nonce & ((1n << 64n) - 1n)
  chain.model.mutate(({ nonces }) => {
    if ((nonces.get(key) ?? 0n) !== sequence)
      throw new Reverted("AA25 invalid account nonce")
    nonces.set(key, sequence + 1n)
  })
  // The operation is included whether or not its calls run.
  return chain.model.call(packed.callData)
}

/**
 * A node over `chain`, as the relayer asks one: the account's state read
 * (`eth_call`) and one simulation of a plan (`eth_simulateV1`), whose
 * transactions run as `applyRelayTransaction` runs them, each operation
 * logging its `UserOperationEvent`, and leave the chain as it was. Every
 * request is kept, in order.
 */
export const createRelayChainNode = (
  chain: ReturnType<typeof chainWith>,
  /** Each operation's EntryPoint hash, for its event, by its nonce. */
  hashes: ReadonlyMap<bigint, Hex> = new Map()
) => {
  const requests: { method: string; params: readonly unknown[] }[] = []
  return {
    request: async (
      method: string,
      params: readonly unknown[]
    ): Promise<unknown> => {
      requests.push({ method, params })
      if (method === "eth_call") {
        const [{ data }] = params as [{ data: Hex }]
        return chain.model.read(data)
      }
      if (method !== "eth_simulateV1")
        throw new Error(`Unexpected chain request: ${method}`)
      const [{ blockStateCalls }] = params as [
        { blockStateCalls: [{ calls: { data: Hex; to: Address }[] }] }
      ]
      const saved = chain.model.snapshot()
      try {
        return [
          {
            calls: blockStateCalls[0].calls.map(({ data, to }, index) => {
              if (isAddressEqual(to, sliceWalletSimulationMulticall))
                return {
                  gasUsed: "0x5208",
                  returnData: chain.model.read(data),
                  status: "0x1"
                }
              try {
                const ran = applyRelayTransaction(chain, { data, to })
                return {
                  gasUsed: toHex(100_000 * (index + 1)),
                  logs: isAddressEqual(to, entryPoint09Address)
                    ? [userOperationEventOf(data, ran, hashes)]
                    : [],
                  returnData: "0x",
                  status: "0x1"
                }
              } catch (error) {
                if (!(error instanceof Reverted)) throw error
                return { gasUsed: "0x5208", returnData: "0x", status: "0x0" }
              }
            })
          }
        ]
      } finally {
        // A simulation changes nothing.
        chain.model.restore(saved)
      }
    },
    requests
  }
}

/** The `UserOperationEvent` of `handleOps`' one operation. */
const userOperationEventOf = (
  data: Hex,
  success: boolean,
  hashes: ReadonlyMap<bigint, Hex>
) => {
  const decoded = decodeFunctionData({ abi: entryPoint09Abi, data })
  if (decoded.functionName !== "handleOps") throw new Error("No handleOps.")
  const [[packed]] = decoded.args
  if (packed === undefined) throw new Error("No operation.")
  const hash = hashes.get(packed.nonce) ?? pad("0x", { size: 32 })
  return {
    address: entryPoint09Address,
    data: encodeEventData(packed.nonce, success),
    topics: userOperationEventTopics(hash, packed.sender)
  }
}

const userOperationEventTopics = (hash: Hex, sender: Address): Hex[] => {
  const [topic] = encodeEventTopicsOf()
  return [
    topic as Hex,
    hash,
    pad(sender, { size: 32 }),
    pad("0x", { size: 32 })
  ]
}

const encodeEventTopicsOf = () =>
  encodeEventTopics({ abi: entryPoint09Abi, eventName: "UserOperationEvent" })

const encodeEventData = (nonce: bigint, success: boolean) =>
  encodeAbiParameters(
    [
      { type: "uint256" },
      { type: "bool" },
      { type: "uint256" },
      { type: "uint256" }
    ],
    [nonce, success, 1_000_000n, 100_000n]
  )
