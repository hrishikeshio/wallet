import {
  type Address,
  decodeFunctionData,
  type Hex,
  isAddressEqual,
  pad,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getSliceWalletDeviceApprovalChallenge } from "../../deviceApproval"
import { encodeKernelCalls } from "../../kernel/execution"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "../../p256"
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
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "../../protocol/devicePermission"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionSignature,
  getKernelPermissionInstalls,
  getKernelReplayableRootNonceKey,
  kernelInstallByApprovalAbi,
  splitKernelNonce
} from "../../protocol/kernel"
import {
  buildRecoveryPermissionInitConfig,
  createRecoveryPermission
} from "../../protocol/recovery"
import type { SliceWalletRegisteredRootCredential } from "../../protocol/types/account"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRecovery,
  SliceWalletAccountTargetRow,
  SliceWalletAccountTargetSigner
} from "../../protocol/types/accountTarget"
import {
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootOperationApprovalHash,
  sliceWalletRootCreationSalt
} from "../../protocol/weightedRoot"
import {
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey
} from "../../recovery"
import {
  buildSliceWalletRecoveryStop,
  getSliceWalletRecoveryStopNonceKey,
  serializeSliceWalletRecoveryStopEntry
} from "../../recoveryStop"
import { getSliceWalletAccountCreation } from "../../rotation/creation"
import {
  getSliceWalletReplayableOperationHash,
  getSliceWalletRotationNonceKey
} from "../../rotation/operation"
import { readSliceWalletAccountState } from "../../rotation/state"
import { createAccountChain } from "../../rotation/test/accountChain"
import { signTestPasskeyApproval } from "../../test/passkeyApproval"
import type { SliceWalletDeviceApproval } from "../../types/device"
import type {
  SliceWalletRecoveryStop,
  SliceWalletRecoveryStopRequest
} from "../../types/recoveryStop"
import type {
  SliceWalletRelayCreation,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey
} from "../../types/relay"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletReplayableUserOperation
} from "../../types/rotation"
import { sliceWalletRelayLimits } from "../limits"

export const idOrigin = "https://id.slice.so"
/**
 * Local development's chain: the one wallet chain admitted today, and so
 * the one the relayer sends on.
 */
export const chainId = 31_337

export type Passkey = SliceWalletRegisteredRootCredential & { key: CryptoKey }

export const newPasskey = async (marker: number): Promise<Passkey> => {
  const pair = await generateSliceWalletP256KeyPair()
  return {
    credentialIdHash: pad(toHex(marker), { size: 32 }),
    key: pair.privateKey,
    publicKey: pair.publicKeyHex
  }
}

export const credentialOf = ({ credentialIdHash, publicKey }: Passkey) => ({
  credentialIdHash,
  publicKey
})

/** The main passkey the account is created with, and a later one. */
export const main = await newPasskey(0xa1)
export const laterMain = await newPasskey(0xa2)
/** Device passkeys. */
export const phone = await newPasskey(0xd1)
export const tablet = await newPasskey(0xd2)
export const spare = await newPasskey(0xd3)

const guardians = {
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
    credential: credentialOf(main),
    index: 0n,
    initConfig: (
      await buildRecoveryPermissionInitConfig({
        chainId,
        recoveryGuardians: guardians
      })
    ).initConfig
  }),
  recovery,
  root: credentialOf(main)
}
export const { account } = creation.call

/** The registry's row of the passkey the account was created with. */
export const creationCredential = {
  accountIndex: 0,
  ...credentialOf(main),
  factoryVersion: sliceWalletCurrentDeploymentProfileId,
  recoveryGuardians: guardians
}

/** A passkey's assertion over `challenge`, made at Slice ID's origin. */
export const assert = (passkey: Passkey, challenge: Hex, origin = idOrigin) =>
  encodeSliceWalletSyntheticWebAuthnSignature({
    chainId,
    challenge,
    key: passkey.key,
    origin,
    rpId: new URL(origin).hostname
  })

/**
 * The salt a main passkey's root is installed under in these tests: the
 * creation's for the passkey the account is created with, one fixed salt for
 * any later main passkey.
 */
export const promotionSalt = `0x${"5a".repeat(32)}` as const
export const rootSaltOf = (passkey: { publicKey: Hex }) =>
  passkey.publicKey === main.publicKey
    ? sliceWalletRootCreationSalt
    : promotionSalt
/** The configuration hash of `passkey`'s root, under its salt. */
export const configurationOf = (passkey: { publicKey: Hex }) =>
  getSliceWalletRootConfigurationHash({
    publicKey: passkey.publicKey,
    salt: rootSaltOf(passkey)
  })
/**
 * `passkey` as the signer of a change of `kind`: a root names the
 * configuration its approval signs under.
 */
export const signerOf = (
  passkey: Passkey,
  kind: "device" | "root"
): SliceWalletAccountTargetSigner =>
  kind === "root"
    ? {
        ...credentialOf(passkey),
        configuration: configurationOf(passkey),
        kind
      }
    : { ...credentialOf(passkey), kind }
/** The calls that make `passkey` the root under its salt. */
export const rotationTo = (passkey: Passkey) =>
  buildRecoveryRotationCalls(
    { credential: credentialOf(passkey), salt: rootSaltOf(passkey) },
    { chainId }
  )

/**
 * `by`'s approval of `device`, as the device's registry row keeps it: signed
 * under `by`'s root configuration.
 */
export const approve = async (
  by: Passkey,
  device: Passkey,
  index = 0
): Promise<SliceWalletDeviceApproval> => {
  const configuration = configurationOf(by)
  return {
    configuration,
    index,
    root: credentialOf(by),
    signature: await signTestPasskeyApproval({
      challenge: getSliceWalletDeviceApprovalChallenge({
        account,
        approvalIndex: index,
        configuration,
        credential: credentialOf(device)
      }),
      key: by.key,
      origin: idOrigin,
      publicKey: by.publicKey
    })
  }
}

/** A passkey's registry row, as the relayer reads it. */
export const rowOf = (
  passkey: Passkey,
  {
    approvals = [],
    removed = false
  }: {
    approvals?: readonly SliceWalletDeviceApproval[]
    removed?: boolean
  } = {}
): SliceWalletRelayPasskey => ({
  approvals,
  credential: credentialOf(passkey),
  removed
})

export const deviceKeyOf = (device: Passkey, approvalIndex = 0) =>
  getSliceWalletDeviceInstallNonceKey({
    approvalIndex,
    permissionId: getSliceWalletDevicePermissionId(device.credentialIdHash)
  })

/** The account's own install of a device, as a change makes it. */
export const installOf = (device: Passkey): SliceWalletAccountTargetCall => ({
  data: encodeKernelInstallPackagesCall(
    getKernelPermissionInstalls(
      getSliceWalletDevicePermissionData(credentialOf(device))
    )
  ),
  to: account,
  value: 0n
})

export const targetOf = (
  overrides: Partial<SliceWalletAccountTarget> = {}
): SliceWalletAccountTarget => ({
  account,
  recovery,
  removed: [],
  root: credentialOf(main),
  rootSalt: rootSaltOf(overrides.root ?? main),
  version: 1,
  ...overrides
})

export const markersOf = (target: SliceWalletAccountTarget) =>
  buildSliceWalletAccountTargetMarkerCalls({
    account,
    targetHash: hashSliceWalletAccountTarget(target),
    version: target.version
  })

/** The nonce of a passkey's replayable change key, at `sequence`. */
export const nonceOf = (by: Passkey, kind: "device" | "root", sequence = 0n) =>
  ((kind === "root"
    ? getKernelReplayableRootNonceKey()
    : getSliceWalletRotationNonceKey({
        kind: "permission",
        permissionId: getSliceWalletDevicePermissionId(by.credentialIdHash)
      })) <<
    64n) |
  sequence

/**
 * An operation `by` signs once for every chain, with no fee and the relay's
 * gas unless `fields` says otherwise.
 */
export const signOperation = async ({
  by,
  calls,
  fields = {},
  kind = "root",
  sequence = 0n
}: {
  by: Passkey
  calls: readonly SliceWalletAccountTargetCall[]
  fields?: Partial<SliceWalletReplayableUserOperation>
  kind?: "device" | "root"
  sequence?: bigint
}): Promise<SliceWalletReplayableUserOperation> => {
  const unsigned: SliceWalletReplayableUserOperation = {
    callData: encodeKernelCalls(calls),
    ...sliceWalletRelayLimits.signedGas,
    maxFeePerGas: 0n,
    maxPriorityFeePerGas: 0n,
    nonce: nonceOf(by, kind, sequence),
    sender: account,
    signature: "0x",
    ...fields
  }
  return {
    ...unsigned,
    signature: await signatureOf(
      by,
      kind,
      getSliceWalletReplayableOperationHash(unsigned)
    )
  }
}

/** A relay request's operation: `calls`, then `target`'s markers. */
export const targetOperation = async ({
  by,
  calls = [],
  chainIds = [chainId],
  fields,
  kind = "root",
  sequence,
  target
}: {
  by: Passkey
  calls?: readonly SliceWalletAccountTargetCall[]
  chainIds?: readonly number[]
  fields?: Partial<SliceWalletReplayableUserOperation>
  kind?: "device" | "root"
  sequence?: bigint
  target: SliceWalletAccountTarget
}): Promise<SliceWalletRelayOperationRequest> => ({
  chainIds,
  signer: signerOf(by, kind),
  userOperation: await signOperation({
    by,
    calls: [...calls, ...markersOf(target)],
    ...(fields === undefined ? {} : { fields }),
    kind,
    ...(sequence === undefined ? {} : { sequence })
  })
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

/** The EntryPoint key of `by`'s stop of a request. */
export const stopKeyOf = (
  by: Passkey,
  kind: "device" | "root" = "root",
  request = requestOf()
) =>
  getSliceWalletRecoveryStopNonceKey({
    requestKey: request.requestKey,
    signer: signerOf(by, kind)
  })

/**
 * A passkey's signature of a replayable operation, as its kind sends it: a
 * root's packed approval under its configuration, a device's assertion.
 */
const signatureOf = async (
  by: Passkey,
  kind: "device" | "root",
  hash: Hex,
  origin = idOrigin
) =>
  kind === "root"
    ? signTestPasskeyApproval({
        challenge: getSliceWalletRootOperationApprovalHash({
          chainId,
          configuration: configurationOf(by),
          replayable: true,
          userOperationHash: hash,
          validator: sliceWalletKernelAddresses.weightedValidator
        }),
        key: by.key,
        origin,
        publicKey: by.publicKey
      })
    : encodeKernelPermissionSignature({
        policySignatures: ["0x"],
        signerSignature: await assert(by, hash, origin)
      })

/**
 * The one-prompt stop of `request` that `by` signs once for every chain,
 * with the relay's gas.
 */
export const signStop = async ({
  by,
  kind = "root",
  origin,
  request = requestOf(),
  sequence = 0n
}: {
  by: Passkey
  kind?: "device" | "root"
  origin?: string
  request?: SliceWalletRecoveryStopRequest
  sequence?: bigint
}): Promise<SliceWalletRecoveryStop> => {
  const signer = signerOf(by, kind)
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
      signature: await signatureOf(by, kind, hash, origin)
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

/** The account's row: `target`, proven by `operation`. */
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
  const proof = serializeSliceWalletAccountTargetProof({
    chainId: null,
    signer,
    userOperation
  })
  return {
    chainIds: [...chainIds],
    signer: proof.signer,
    userOperation: proof.userOperation
  }
}

/** A chain holding the account, with these devices installed on it. */
export const chainWith = (
  devices: readonly Passkey[] = [],
  deployed = true
) => {
  const chain = createAccountChain({
    account,
    chainId,
    creation: creation.call
  })
  if (deployed) {
    chain.deploy()
    if (devices.length > 0 && !chain.execute(devices.map(installOf)))
      throw new Error("The devices were not installed.")
  }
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
 * Signatures are not checked here: an admitted operation's were.
 */
export const applyRelayTransaction = (
  chain: ReturnType<typeof chainWith>,
  { data, to }: { data: Hex; to: Address }
) => {
  if (isAddressEqual(to, creation.call.factory)) {
    if (data.toLowerCase() !== creation.call.factoryData.toLowerCase())
      throw new Reverted("Another account's deployment.")
    chain.deploy()
    return
  }
  if (!chain.model.deployed) throw new Reverted("The account has no code.")
  if (isAddressEqual(to, account)) {
    const [replayable, nonce, packages] = decodeFunctionData({
      abi: kernelInstallByApprovalAbi,
      data
    }).args
    const { key, sequence } = splitKernelNonce(nonce)
    chain.model.mutate(({ installNonces }) => {
      // Kernel spends the approval's nonce, and takes it once.
      if (!replayable || (installNonces.get(key) ?? 0n) !== sequence)
        throw new Reverted("InvalidNonce")
      if (
        !chain.execute([
          {
            data: encodeKernelInstallPackagesCall(packages),
            to: account,
            value: 0n
          }
        ])
      )
        throw new Reverted("The installation reverted.")
      installNonces.set(key, sequence + 1n)
    })
    return
  }
  if (!isAddressEqual(to, entryPoint09Address))
    throw new Reverted("Not a transaction the relayer sends.")
  const [[packed]] = decodeFunctionData({ abi: entryPoint09Abi, data })
    .args as unknown as [[{ callData: Hex; nonce: bigint }]]
  const { key, sequence } = splitKernelNonce(packed.nonce)
  chain.model.mutate(({ nonces }) => {
    if ((nonces.get(key) ?? 0n) !== sequence)
      throw new Reverted("AA25 invalid account nonce")
    nonces.set(key, sequence + 1n)
  })
  // The operation is included whether or not its calls run.
  chain.model.call(packed.callData)
}

/**
 * A node over `chain`, as the relayer asks one: the account's state read
 * (`eth_call`) and one simulation of a plan (`eth_simulateV1`), whose
 * transactions run as `applyRelayTransaction` runs them and leave the
 * chain as it was. Every request is kept, in order.
 */
export const createRelayChainNode = (chain: ReturnType<typeof chainWith>) => {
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
                applyRelayTransaction(chain, { data, to })
                return {
                  gasUsed: toHex(100_000 * (index + 1)),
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
