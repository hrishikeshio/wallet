import { describe, expect, test } from "bun:test"
import {
  type Address,
  decodeFunctionData,
  type Hex,
  hashTypedData,
  isAddressEqual,
  pad,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import {
  buildSliceWalletAccountTargetCalls,
  getSliceWalletAccountTargetAuthority,
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetScope,
  resolveSliceWalletAccountTargetAction,
  selectSliceWalletAccountTargetRemoved
} from "./accountTarget"
import { buildSliceWalletDeviceApprovalTypedData } from "./deviceApproval"
import { encodeKernelCalls } from "./kernel/execution"
import {
  encodeSliceWalletSyntheticWebAuthnSignature,
  generateSliceWalletP256KeyPair
} from "./p256"
import {
  buildSliceWalletAccountTargetProof,
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget,
  parseSliceWalletAccountTargetProof,
  serializeSliceWalletAccountTargetProof
} from "./protocol/accountTarget"
import {
  buildSliceWalletAccountTargetMarkerCalls,
  getSliceWalletAccountTargetKey,
  readSliceWalletAccountTargetMarkers,
  readSliceWalletInstallNonceKey,
  sliceWalletAccountTargetVersionKey
} from "./protocol/accountTargetMarkers"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "./protocol/devicePermission"
import { maxAcceptedSliceCallsPerBatch } from "./protocol/execution/utils/sliceUserOperationLimits"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionSignature,
  getKernelPermissionInstalls,
  getKernelReplayableRootNonceKey,
  kernelValidationManagementAbi,
  kernelWebAuthnValidatorLifecycleAbi
} from "./protocol/kernel"
import {
  buildRecoveryPermissionInitConfig,
  createRecoveryPermission
} from "./protocol/recovery"
import type { SliceWalletRegisteredRootCredential } from "./protocol/types/account"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRecovery,
  SliceWalletAccountTargetRow
} from "./protocol/types/accountTarget"
import {
  buildRecoveryCancelCall,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import { getSliceWalletAccountCreation } from "./rotation/creation"
import {
  getSliceWalletReplayableOperationHash,
  getSliceWalletRotationNonceKey
} from "./rotation/operation"
import { readSliceWalletAccountState } from "./rotation/state"
import { createAccountChain } from "./rotation/test/accountChain"
import type { SliceWalletAccountTargetPasskey } from "./types/accountTarget"
import type { SliceWalletDeviceApproval } from "./types/device"
import type { SliceWalletAccountChangeScope } from "./types/rotation"

const idOrigin = "https://id.slice.so"
const chainId = 8453

type Passkey = SliceWalletRegisteredRootCredential & { key: CryptoKey }
const newPasskey = async (marker: number): Promise<Passkey> => {
  const pair = await generateSliceWalletP256KeyPair()
  return {
    credentialIdHash: pad(toHex(marker), { size: 32 }),
    key: pair.privateKey,
    publicKey: pair.publicKeyHex
  }
}
const credentialOf = ({ credentialIdHash, publicKey }: Passkey) => ({
  credentialIdHash,
  publicKey
})

/** The main passkey the account is created with, and a later one. */
const main = await newPasskey(0xa1)
const laterMain = await newPasskey(0xa2)
/** Devices: the one acting, one removed while installed, one never installed. */
const phone = await newPasskey(0xd1)
const tablet = await newPasskey(0xd2)
const watch = await newPasskey(0xd3)

const guardiansOf = (address: Address) => ({
  guardians: [{ address, weight: 1 }],
  threshold: 1
})
const methodOf = (address: Address): SliceWalletAccountTargetRecovery => ({
  permissionId: createRecoveryPermission({
    chainId,
    recoveryGuardians: guardiansOf(address)
  }).id,
  recoveryGuardians: guardiansOf(address)
})
/** The recovery the account is created with, and the one it changes to. */
const firstRecovery = methodOf("0x00000000000000000000000000000000000000A1")
const nextRecovery = methodOf("0x00000000000000000000000000000000000000b2")

const creation = getSliceWalletAccountCreation({
  chainId,
  credential: credentialOf(main),
  index: 0n,
  initConfig: (
    await buildRecoveryPermissionInitConfig({
      chainId,
      recoveryGuardians: firstRecovery.recoveryGuardians
    })
  ).initConfig
})
const { account } = creation
const created = { recovery: firstRecovery, root: credentialOf(main) }

const assert = (passkey: Passkey, challenge: Hex) =>
  encodeSliceWalletSyntheticWebAuthnSignature({
    chainId,
    challenge,
    key: passkey.key,
    origin: idOrigin,
    rpId: new URL(idOrigin).hostname
  })

/** `by`'s approval of `device`, as the device's registry row keeps it. */
const approve = async (
  by: Passkey,
  device: Passkey,
  index = 0
): Promise<SliceWalletDeviceApproval> => ({
  index,
  root: credentialOf(by),
  signature: await assert(
    by,
    hashTypedData(
      buildSliceWalletDeviceApprovalTypedData({
        account,
        approvalIndex: index,
        credential: credentialOf(device)
      })
    )
  )
})

const installOf = (device: Passkey): SliceWalletAccountTargetCall => ({
  data: encodeKernelInstallPackagesCall(
    getKernelPermissionInstalls(
      getSliceWalletDevicePermissionData(credentialOf(device))
    )
  ),
  to: account,
  value: 0n
})
const deviceKeyOf = (device: Passkey, approvalIndex = 0) =>
  getSliceWalletDeviceInstallNonceKey({
    approvalIndex,
    permissionId: getSliceWalletDevicePermissionId(device.credentialIdHash)
  })

/** A chain holding the account, with these devices installed on it. */
const chainWith = (devices: readonly Passkey[] = [], deployed = true) => {
  const chain = createAccountChain({ account, chainId, creation })
  if (deployed) {
    chain.deploy()
    if (devices.length > 0 && !chain.execute(devices.map(installOf)))
      throw new Error("The devices were not installed.")
  }
  return chain
}
type Chain = ReturnType<typeof chainWith>

const target = (
  overrides: Partial<SliceWalletAccountTarget> = {}
): SliceWalletAccountTarget => ({
  account,
  recovery: firstRecovery,
  removed: [],
  root: credentialOf(main),
  stopped: [],
  version: 1,
  ...overrides
})

const read = (chain: Chain, scope: SliceWalletAccountChangeScope) =>
  readSliceWalletAccountState({
    account,
    chainId,
    client: chain.client,
    scope
  })

/** What a call does, for reading an operation's order. */
const nameOf = (call: SliceWalletAccountTargetCall) => {
  if (isAddressEqual(call.to, account)) {
    const decoded = decodeFunctionData({
      abi: kernelValidationManagementAbi,
      data: call.data
    })
    if (decoded.functionName === "setNonce")
      return `setNonce:${readSliceWalletInstallNonceKey(decoded.args[0])?.kind}`
    if (decoded.functionName === "uninstallModule") {
      const [, module] = decoded.args
      const name = Object.entries(sliceWalletKernelAddresses).find(
        ([, address]) => isAddressEqual(address, module)
      )?.[0]
      return `uninstall:${name}`
    }
    return decoded.functionName
  }
  if (isAddressEqual(call.to, sliceWalletKernelAddresses.webAuthnRootValidator))
    return decodeFunctionData({
      abi: kernelWebAuthnValidatorLifecycleAbi,
      data: call.data
    }).functionName
  if (isAddressEqual(call.to, entryPoint09Address))
    return decodeFunctionData({ abi: entryPoint09Abi, data: call.data })
      .functionName
  return isAddressEqual(call.to, sliceWalletKernelAddresses.timelockPolicy)
    ? "cancelProposal"
    : "other"
}
const deviceUninstall = ["uninstall:sudoPolicy", "uninstall:webAuthnSigner"]
const recoveryUninstall = [
  "uninstall:timelockPolicy",
  "uninstall:callPolicy",
  "uninstall:weightedEcdsaSigner"
]
const markerNames = ["setNonce:targetVersion", "setNonce:target"]

/** The scope and state a passkey reads before it applies `of` to a chain. */
const stateFor = async (
  chain: Chain,
  of: SliceWalletAccountTarget,
  given: Partial<Parameters<typeof getSliceWalletAccountTargetScope>[0]> = {}
) => {
  const scope = getSliceWalletAccountTargetScope({
    recoveryMethods: [firstRecovery, nextRecovery],
    target: of,
    ...given
  })
  return { scope, state: await read(chain, scope) }
}

/** Brings `chain` to `of`, as a passkey with a say there would. */
const apply = async (
  chain: Chain,
  of: SliceWalletAccountTarget,
  given: Partial<Parameters<typeof getSliceWalletAccountTargetScope>[0]> = {}
) => {
  const { state } = await stateFor(chain, of, given)
  const built = buildSliceWalletAccountTargetCalls({
    chainId,
    creation: created,
    recoveryMethods: [firstRecovery, nextRecovery],
    state,
    target: of
  })
  for (const operation of built.operations)
    if (!chain.execute(operation)) throw new Error("A batch reverted.")
  return built
}

describe("reading a chain's markers", () => {
  test("comes with the one read an account change makes of a chain", async () => {
    const chain = chainWith([phone])
    const first = target()
    const { scope, state } = await stateFor(chain, first)
    expect(chain.methods()).toEqual(["eth_call"])
    expect(
      getSliceWalletAccountTargetMarkers({
        state,
        targetHash: hashSliceWalletAccountTarget(first)
      })
    ).toEqual({ floor: 0n, holdsTarget: false, version: 0n })
    expect(scope.installNonceKeys).toContain(sliceWalletAccountTargetVersionKey)

    await apply(chain, first)
    const next = target({ version: 2, removed: [] })
    const after = (
      await stateFor(chain, next, {
        targetHashes: [hashSliceWalletAccountTarget(first)]
      })
    ).state
    // The chain holds the first target, and not yet the next.
    expect(
      getSliceWalletAccountTargetMarkers({
        state: after,
        targetHash: hashSliceWalletAccountTarget(first)
      })
    ).toEqual({ floor: 0n, holdsTarget: true, version: 1n })
    expect(
      getSliceWalletAccountTargetMarkers({
        state: after,
        targetHash: hashSliceWalletAccountTarget(next)
      })
    ).toEqual({ floor: 0n, holdsTarget: false, version: 1n })
    expect(
      getSliceWalletAccountTargetMarkers({ state: after, targetHash: null })
    ).toEqual({ floor: 0n, holdsTarget: null, version: 1n })
    // One request per state read, and nothing else.
    expect(chain.methods()).toEqual(["eth_call", "eth_call", "eth_call"])
  })

  test("reports a raised floor, under which a version means nothing", async () => {
    const chain = chainWith()
    chain.model.mutate(({ setInstallFloor }) => setInstallFloor(9n))
    const { state } = await stateFor(chain, target())
    expect(
      getSliceWalletAccountTargetMarkers({
        state,
        targetHash: hashSliceWalletAccountTarget(target())
      })
    ).toEqual({ floor: 9n, holdsTarget: false, version: 9n })
  })

  test("reads nothing where the account has no code", async () => {
    const chain = chainWith([], false)
    const { state } = await stateFor(chain, target())
    expect(state.deployed).toBe(false)
    expect(state.installNonceFloor).toBe(0n)
    expect(
      getSliceWalletAccountTargetMarkers({
        state,
        targetHash: hashSliceWalletAccountTarget(target())
      })
    ).toEqual({ floor: 0n, holdsTarget: false, version: 0n })
  })

  test("leaves a scope without install-nonce keys read as before", async () => {
    const chain = chainWith([phone])
    const scope = getSliceWalletAccountTargetScope({ target: target() })
    const { installNonceKeys: _keys, ...bare } = scope
    const [withKeys, without] = [
      await read(chain, scope),
      await read(chain, bare)
    ]
    expect(without.installNonceFloor).toBeNull()
    expect(without.installNonces.size).toBe(0)
    // The markers never enter what configuration is compared by: only the
    // layout the digest starts with differs.
    expect(without.permissions).toEqual(withKeys.permissions)
    expect(() =>
      getSliceWalletAccountTargetMarkers({ state: without, targetHash: null })
    ).toThrow("read without the target's markers")
    // A version the chain takes does not move the digest of one scope.
    const before = (await read(chain, scope)).digest
    await apply(chain, target())
    expect((await read(chain, scope)).digest).toBe(before)
  })

  test("covers what the target touches, within one request's views", async () => {
    const stopped = [1, 2, 3, 4, 5, 6, 7, 8].map((requestKey) => ({
      permissionId: nextRecovery.permissionId,
      requestKey
    }))
    const removed = Array.from({ length: 16 }, (_, index) => ({
      approvalIndex: index % 2,
      credentialIdHash: toHex(index + 1, { size: 32 }),
      version: 2
    }))
    const scope = getSliceWalletAccountTargetScope({
      passkeys: [
        { credential: credentialOf(phone) },
        { approvals: [], credential: credentialOf(tablet) }
      ],
      proposals: stopped.map(({ permissionId, requestKey }) => ({
        callData: "0x1234" as Hex,
        nonce:
          (getSliceWalletRecoveryNonceKey({
            permissionId,
            requestKey: BigInt(requestKey)
          }) <<
            64n) |
          1n,
        permissionId
      })),
      recoveryMethods: [1, 2, 3, 4, 5, 6, 7].map((index) =>
        methodOf(toHex(index, { size: 20 }))
      ),
      target: target({ recovery: nextRecovery, removed, stopped, version: 2 })
    })
    // 16 removed, the root's own and two passkeys' device permissions; the
    // target's and seven other recovery methods.
    expect(scope.devicePermissionIds).toHaveLength(19)
    expect(scope.recoveryPermissionIds).toHaveLength(8)
    // The version, the target's key and each removed approval's key.
    expect(scope.installNonceKeys).toHaveLength(18)
    // The root's key, two passkeys' and eight requests'.
    expect(scope.keys).toHaveLength(11)
    // The widest target is still one request Slice's RPC relay takes.
    const chain = chainWith([phone])
    const state = await read(chain, scope)
    expect(chain.methods()).toEqual(["eth_call"])
    expect(state.installNonces.size).toBe(18)
    expect(state.permissions.size).toBe(27)
    expect(() =>
      getSliceWalletAccountTargetScope({
        recoveryMethods: [1, 2, 3, 4, 5, 6, 7, 8].map((index) =>
          methodOf(toHex(index, { size: 20 }))
        ),
        target: target({ recovery: nextRecovery, version: 2 })
      })
    ).toThrow("at most 8 recovery methods")
  })
})

describe("bringing a chain to the target", () => {
  test("calls only what differs, in the order given, and ends with the markers", async () => {
    const chain = chainWith([phone, tablet])
    const second = target({
      recovery: nextRecovery,
      removed: [
        {
          approvalIndex: 0,
          credentialIdHash: tablet.credentialIdHash,
          version: 2
        },
        {
          approvalIndex: 0,
          credentialIdHash: watch.credentialIdHash,
          version: 2
        }
      ],
      version: 2
    })
    const built = await apply(chain, second)
    expect(built.operations).toHaveLength(1)
    expect(built.operations[0]?.map(nameOf)).toEqual([
      // The removed device the chain held, then both approvals' keys: the
      // tablet was installed without its approval, which is still unused.
      ...deviceUninstall,
      "setNonce:deviceApproval",
      "setNonce:deviceApproval",
      ...recoveryUninstall,
      "installModule",
      ...markerNames
    ])
    expect(built.calls).toHaveLength(8)
    expect(built.operations[0]?.slice(-2)).toEqual([...built.markers])
    // The batch is one a reader finds the target in.
    expect(built.markers).toEqual(
      buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: hashSliceWalletAccountTarget(second),
        version: 2
      })
    )

    const { state } = await stateFor(chain, target({ ...second, version: 3 }), {
      passkeys: [{ credential: credentialOf(phone) }],
      targetHashes: [hashSliceWalletAccountTarget(second)]
    })
    expect(
      getSliceWalletAccountTargetMarkers({
        state,
        targetHash: hashSliceWalletAccountTarget(second)
      })
    ).toEqual({ floor: 0n, holdsTarget: true, version: 2n })
    const idOf = (passkey: Passkey) =>
      getSliceWalletDevicePermissionId(passkey.credentialIdHash)
    expect(state.permissions.get(idOf(tablet))?.installed).toBe(false)
    expect(state.permissions.get(idOf(phone))?.installed).toBe(true)
    expect(state.installNonces.get(deviceKeyOf(tablet))).toBe(1n)
    expect(state.installNonces.get(deviceKeyOf(watch))).toBe(1n)
    expect(state.permissions.get(nextRecovery.permissionId)?.installed).toBe(
      true
    )
    expect(state.permissions.get(firstRecovery.permissionId)?.installed).toBe(
      false
    )
  })

  test("is the markers alone where the chain already stands in the target's settings", async () => {
    const chain = chainWith([phone])
    const built = await apply(chain, target())
    expect(built.calls).toEqual([])
    expect(built.operations.map((operation) => operation.map(nameOf))).toEqual([
      markerNames
    ])
  })

  test("replaces the root, and removes the new root's own device permission", async () => {
    const chain = chainWith([phone])
    const promoted = target({ root: credentialOf(phone), version: 2 })
    const built = await apply(chain, promoted)
    expect(built.operations[0]?.map(nameOf)).toEqual([
      "onUninstall",
      "onInstall",
      ...deviceUninstall,
      ...markerNames
    ])
    expect(built.calls.slice(0, 2)).toEqual(
      buildRecoveryRotationCalls(credentialOf(phone), { chainId })
    )
    const { state } = await stateFor(chain, target({ ...promoted, version: 3 }))
    expect(
      getSliceWalletAccountTargetAuthority({
        account,
        creationRoot: credentialOf(main),
        credential: credentialOf(phone),
        idOrigin,
        state
      })
    ).toBe("root")
    expect(
      state.permissions.get(
        getSliceWalletDevicePermissionId(phone.credentialIdHash)
      )?.installed
    ).toBe(false)
  })

  test("ends a stopped request: its proposal's cancel where one is pending, and its key's two burns", async () => {
    const request = (requestKey: number) => {
      const key = getSliceWalletRecoveryNonceKey({
        permissionId: firstRecovery.permissionId,
        requestKey: BigInt(requestKey)
      })
      return {
        key,
        proposal: {
          callData: "0xc0ffee" as Hex,
          nonce: (key << 64n) | 1n,
          permissionId: firstRecovery.permissionId
        },
        stopped: { permissionId: firstRecovery.permissionId, requestKey }
      }
    }
    const [pending, unseen, ended] = [request(1), request(2), request(3)]
    const chain = chainWith()
    chain.model.mutate(({ nonces, setProposal }) => {
      // The first request's proposal ran here; the third's key is burned.
      nonces.set(pending.key, 1n)
      setProposal(pending.proposal, { epoch: 1n, status: 1 })
      nonces.set(ended.key, 2n)
    })
    const stopping = target({
      stopped: [pending.stopped, unseen.stopped, ended.stopped],
      version: 2
    })
    const proposals = [pending.proposal, unseen.proposal, ended.proposal]
    const { state } = await stateFor(chain, stopping, { proposals })
    expect(state.pendingProposals).toEqual([pending.proposal])
    const built = buildSliceWalletAccountTargetCalls({
      chainId,
      state,
      target: stopping
    })
    expect(built.operations[0]?.map(nameOf)).toEqual([
      "cancelProposal",
      "incrementNonce",
      "incrementNonce",
      "incrementNonce",
      "incrementNonce",
      ...markerNames
    ])
    expect(built.calls[0]).toEqual(
      buildRecoveryCancelCall({ account, ...pending.proposal })
    )
    expect(chain.execute(built.operations[0] ?? [])).toBe(true)
    const after = (
      await stateFor(chain, target({ ...stopping, version: 3 }), { proposals })
    ).state
    expect(after.pendingProposals).toEqual([])
    expect(after.nonces.get(pending.key)).toBe(3n)
    expect(after.nonces.get(unseen.key)).toBe(2n)
    expect(after.nonces.get(ended.key)).toBe(2n)
    // Nothing is left to do for them there.
    expect(
      buildSliceWalletAccountTargetCalls({
        chainId,
        state: after,
        target: target({ ...stopping, version: 3 })
      }).calls
    ).toEqual([])
  })

  test("takes a removal only on a chain below the version that made it", async () => {
    const chain = chainWith([phone, tablet])
    const removal = {
      approvalIndex: 0,
      credentialIdHash: tablet.credentialIdHash,
      version: 2
    }
    await apply(chain, target({ removed: [removal], version: 2 }))
    // The tablet is added again, under its next approval, and installed.
    expect(chain.execute([installOf(tablet)])).toBe(true)
    const later = target({ removed: [removal], version: 3 })
    const built = await apply(chain, later)
    expect(built.calls).toEqual([])
    const { state } = await stateFor(chain, target({ ...later, version: 4 }))
    expect(
      state.permissions.get(
        getSliceWalletDevicePermissionId(tablet.credentialIdHash)
      )?.installed
    ).toBe(true)

    // A chain that missed both removes the old install and burns the key.
    const behind = chainWith([phone, tablet])
    expect((await apply(behind, later)).calls.map(nameOf)).toEqual([
      ...deviceUninstall,
      "setNonce:deviceApproval"
    ])
  })

  test("uninstalls a passkey removed twice once, and burns each of its approvals", async () => {
    const chain = chainWith([tablet])
    const built = await apply(
      chain,
      target({
        removed: [
          {
            approvalIndex: 0,
            credentialIdHash: tablet.credentialIdHash,
            version: 2
          },
          {
            approvalIndex: 1,
            credentialIdHash: tablet.credentialIdHash,
            version: 4
          }
        ],
        version: 4
      })
    )
    expect(built.calls.map(nameOf)).toEqual([
      ...deviceUninstall,
      "setNonce:deviceApproval",
      "setNonce:deviceApproval"
    ])
  })

  test("burns no approval already used or burned, and removes no device the chain does not hold", async () => {
    const chain = chainWith([phone])
    chain.model.mutate(({ installNonces }) => {
      installNonces.set(deviceKeyOf(tablet), 1n)
    })
    const built = await apply(
      chain,
      target({
        removed: [
          {
            approvalIndex: 0,
            credentialIdHash: tablet.credentialIdHash,
            version: 2
          }
        ],
        version: 2
      })
    )
    expect(built.calls).toEqual([])
  })

  test("builds from the account's creation where it has no code", async () => {
    const chain = chainWith([], false)
    const wanted = target({
      recovery: nextRecovery,
      removed: [
        {
          approvalIndex: 0,
          credentialIdHash: tablet.credentialIdHash,
          version: 2
        }
      ],
      root: credentialOf(laterMain),
      version: 5
    })
    const { state } = await stateFor(chain, wanted)
    const built = buildSliceWalletAccountTargetCalls({
      chainId,
      creation: created,
      state,
      target: wanted
    })
    // Nothing is installed there, and no approval was ever used: the burn,
    // the creation's root and recovery replaced, the markers.
    expect(built.operations.map((operation) => operation.map(nameOf))).toEqual([
      [
        "setNonce:deviceApproval",
        "onUninstall",
        "onInstall",
        ...recoveryUninstall,
        "installModule",
        ...markerNames
      ]
    ])
    expect(() =>
      buildSliceWalletAccountTargetCalls({ chainId, state, target: wanted })
    ).toThrow("needs its creation")
    // The operation that deploys the account then runs them.
    chain.deploy()
    expect(chain.execute(built.operations[0] ?? [])).toBe(true)
    const after = (await stateFor(chain, target({ ...wanted, version: 6 })))
      .state
    expect(
      getSliceWalletAccountTargetAuthority({
        account,
        creationRoot: credentialOf(main),
        credential: credentialOf(laterMain),
        idOrigin,
        state: after
      })
    ).toBe("root")
  })

  const sixteen = async () => {
    const devices = await Promise.all(
      Array.from({ length: 16 }, (_, index) => newPasskey(0x40 + index))
    )
    return {
      devices,
      removed: devices.map(({ credentialIdHash }) => ({
        approvalIndex: 0,
        credentialIdHash,
        version: 2
      }))
    }
  }

  test("splits into several operations what one batch cannot hold, the markers in the last alone", async () => {
    const { devices, removed } = await sixteen()
    const installed = devices.slice(0, 5)
    const chain = chainWith([phone, ...installed])
    const wanted = target({
      recovery: nextRecovery,
      removed,
      root: credentialOf(laterMain),
      version: 2
    })
    // What the passkey was doing: a call of its own.
    const own = [
      {
        data: "0x",
        to: "0x0000000000000000000000000000000000008128",
        value: 0n
      }
    ] as const
    const { state } = await stateFor(chain, wanted)
    const built = buildSliceWalletAccountTargetCalls({
      chainId,
      own,
      recoveryMethods: [firstRecovery],
      state,
      target: wanted
    })
    // 5 uninstalls of 2, 16 burns, the root's 2, the recovery's 3 and 1.
    expect(built.calls).toHaveLength(32)
    expect(built.operations.map((operation) => operation.length)).toEqual([
      10, 10, 8, 7
    ])
    for (const operation of built.operations)
      expect(operation.length).toBeLessThanOrEqual(
        maxAcceptedSliceCallsPerBatch
      )
    const names = built.operations.map((operation) => operation.map(nameOf))
    // The order holds across operations, and no step is cut in two.
    expect(names.flat().slice(0, -3)).toEqual(built.calls.map(nameOf))
    expect(names[0]).toEqual([...Array(5).fill(deviceUninstall).flat()])
    expect(names[2]?.slice(-4)).toEqual([
      "setNonce:deviceApproval",
      "setNonce:deviceApproval",
      "onUninstall",
      "onInstall"
    ])
    expect(names[3]).toEqual([
      ...recoveryUninstall,
      "installModule",
      "other",
      ...markerNames
    ])
    // Only the last names the target: every earlier one is a plain change.
    const marked = built.operations.map((operation) =>
      operation.map(nameOf).some((name) => markerNames.includes(name))
    )
    expect(marked).toEqual([false, false, false, true])

    // Stopped after the first, the chain is behind, never wrong: the next
    // read builds what is left.
    expect(chain.execute(built.operations[0] ?? [])).toBe(true)
    const partway = (await stateFor(chain, wanted)).state
    expect(
      getSliceWalletAccountTargetMarkers({ state: partway, targetHash: null })
        .version
    ).toBe(0n)
    const rest = buildSliceWalletAccountTargetCalls({
      chainId,
      recoveryMethods: [firstRecovery],
      state: partway,
      target: wanted
    })
    expect(rest.calls).toHaveLength(22)
    for (const operation of rest.operations)
      expect(chain.execute(operation)).toBe(true)
    const done = (
      await stateFor(chain, target({ ...wanted, version: 3 }), {
        targetHashes: [hashSliceWalletAccountTarget(wanted)]
      })
    ).state
    expect(
      getSliceWalletAccountTargetMarkers({
        state: done,
        targetHash: hashSliceWalletAccountTarget(wanted)
      })
    ).toEqual({ floor: 0n, holdsTarget: true, version: 2n })
    expect(
      buildSliceWalletAccountTargetCalls({
        chainId,
        recoveryMethods: [firstRecovery],
        state: done,
        target: target({ ...wanted, version: 3 })
      }).calls
    ).toEqual([])
  })

  test("keeps a step whole when the batch has no room left for it", async () => {
    const { devices, removed } = await sixteen()
    const chain = chainWith(devices.slice(0, 5))
    const wanted = target({ removed: removed.slice(0, 5), version: 2 })
    const { state } = await stateFor(chain, wanted)
    const sizes = (limit: number, own = 0) =>
      buildSliceWalletAccountTargetCalls({
        chainId,
        limit,
        own: Array.from({ length: own }, () => ({
          data: "0x" as Hex,
          to: account,
          value: 0n
        })),
        state,
        target: wanted
      }).operations.map((operation) => operation.length)
    // 5 uninstalls of 2 and 5 burns: 15 calls and the 2 markers.
    expect(sizes(17)).toEqual([17])
    expect(sizes(16)).toEqual([15, 2])
    // An uninstall's two calls never straddle two operations.
    expect(sizes(9)).toEqual([8, 9])
    expect(sizes(3)).toEqual([2, 2, 2, 2, 3, 3, 3])
    // The passkey's own calls ride with the markers.
    expect(sizes(10, 3)).toEqual([10, 10])
    expect(sizes(10, 8)).toEqual([10, 5, 10])
    expect(() => sizes(10, 9)).toThrow("exceed a batch")
    expect(() => sizes(1)).toThrow("exceed a batch")
  })

  test("is refused for a chain that is not behind, a raised floor or a state that does not cover it", async () => {
    const chain = chainWith([phone])
    await apply(chain, target({ version: 4 }))
    for (const version of [3, 4]) {
      const stale = target({ version })
      const { state } = await stateFor(chain, stale)
      expect(() =>
        buildSliceWalletAccountTargetCalls({ chainId, state, target: stale })
      ).toThrow("not behind this target")
    }
    const raised = chainWith()
    raised.model.mutate(({ setInstallFloor }) => setInstallFloor(1n))
    const { state: floored } = await stateFor(raised, target({ version: 5 }))
    expect(() =>
      buildSliceWalletAccountTargetCalls({
        chainId,
        state: floored,
        target: target({ version: 5 })
      })
    ).toThrow("not behind this target")
    // A state read for another target says nothing of this one's removals.
    const { state } = await stateFor(chain, target({ version: 5 }))
    expect(() =>
      buildSliceWalletAccountTargetCalls({
        chainId,
        state,
        target: target({
          removed: [
            {
              approvalIndex: 0,
              credentialIdHash: tablet.credentialIdHash,
              version: 5
            }
          ],
          version: 5
        })
      })
    ).toThrow("read without")
  })

  test("leaves a recovery method the read was not told of", async () => {
    const chain = chainWith()
    const wanted = target({ recovery: nextRecovery, version: 2 })
    const scope = getSliceWalletAccountTargetScope({ target: wanted })
    const built = buildSliceWalletAccountTargetCalls({
      chainId,
      state: await read(chain, scope),
      target: wanted
    })
    // Nothing lists a Kernel account's permissions: the creation's method
    // must be named to be seen, and removed.
    expect(built.calls.map(nameOf)).toEqual(["installModule"])
  })
})

describe("whether a passkey applies a target to a chain", async () => {
  /** A change `by` signed once for every chain, leading to `of`. */
  const rowOf = async (
    of: SliceWalletAccountTarget,
    by: Passkey,
    kind: "device" | "root" = "root"
  ): Promise<SliceWalletAccountTargetRow> => {
    const unsigned = {
      callData: encodeKernelCalls([
        installOf(watch),
        ...buildSliceWalletAccountTargetMarkerCalls({
          account,
          targetHash: hashSliceWalletAccountTarget(of),
          version: of.version
        })
      ]),
      callGasLimit: 700_000n,
      maxFeePerGas: 2_000_000_000n,
      maxPriorityFeePerGas: 1_000_000n,
      nonce:
        (kind === "root"
          ? getKernelReplayableRootNonceKey()
          : getSliceWalletRotationNonceKey({
              kind: "permission",
              permissionId: getSliceWalletDevicePermissionId(
                by.credentialIdHash
              )
            })) << 64n,
      preVerificationGas: 150_000n,
      sender: account,
      signature: "0x" as Hex,
      verificationGasLimit: 3_000_000n
    }
    const assertion = await assert(
      by,
      getSliceWalletReplayableOperationHash(unsigned)
    )
    return {
      proof: buildSliceWalletAccountTargetProof({
        chainId: null,
        signer: { ...credentialOf(by), kind },
        userOperation: {
          ...unsigned,
          signature:
            kind === "root"
              ? assertion
              : encodeKernelPermissionSignature({
                  policySignatures: ["0x"],
                  signerSignature: assertion
                })
        }
      }),
      target: of
    }
  }
  const second = target({ recovery: nextRecovery, version: 2 })
  const byMain = await rowOf(second, main)
  const byTablet = await rowOf(second, tablet, "device")

  const decide = async (
    chain: Chain,
    row: SliceWalletAccountTargetRow,
    acting: SliceWalletAccountTargetPasskey,
    signerApprovals: readonly SliceWalletDeviceApproval[] = []
  ) => {
    const { signer } = row.proof
    const { state } = await stateFor(chain, row.target, {
      passkeys: [acting, { approvals: signerApprovals, credential: signer }]
    })
    return resolveSliceWalletAccountTargetAction({
      acting,
      creationRoot: credentialOf(main),
      idOrigin,
      row,
      signerApprovals,
      state
    })
  }
  const asPhone = { credential: credentialOf(phone) }

  test("applies a target its signer and the acting passkey both have a say over", async () => {
    const chain = chainWith([phone, tablet])
    expect(await decide(chain, byMain, asPhone)).toEqual({ apply: true })
    expect(await decide(chain, byTablet, asPhone)).toEqual({ apply: true })
    // The main passkey itself, acting.
    expect(
      await decide(chain, byTablet, { credential: credentialOf(main) })
    ).toEqual({ apply: true })
    // The proof read back from storage decides the same.
    const stored = JSON.parse(
      JSON.stringify({
        proof: serializeSliceWalletAccountTargetProof(byMain.proof),
        target: byMain.target
      })
    )
    expect(
      await decide(
        chain,
        {
          proof: parseSliceWalletAccountTargetProof(stored.proof),
          target: parseSliceWalletAccountTarget(stored.target)
        },
        asPhone
      )
    ).toEqual({ apply: true })
  })

  test("refuses a row whose proof is not its target's", async () => {
    const chain = chainWith([phone])
    const forged = { ...byMain, target: target({ version: 2 }) }
    expect(await decide(chain, forged, asPhone)).toEqual({
      apply: false,
      reason: "proof_invalid"
    })
    // A registry's own row: the right target under a signature of no one.
    expect(
      await decide(
        chain,
        {
          ...byMain,
          proof: {
            ...byMain.proof,
            signer: { ...credentialOf(phone), kind: "root" }
          }
        },
        asPhone
      )
    ).toEqual({ apply: false, reason: "proof_invalid" })
  })

  test("refuses a target not above the chain's version, and tells a chain in line", async () => {
    const chain = chainWith([phone])
    await apply(chain, second)
    expect(await decide(chain, byMain, asPhone)).toEqual({
      apply: false,
      inLine: true,
      reason: "not_above_version"
    })
    // The same version under another target: two passkeys signed apart.
    const fork = await rowOf(target({ version: 2 }), main)
    expect(await decide(chain, fork, asPhone)).toEqual({
      apply: false,
      inLine: false,
      reason: "not_above_version"
    })
    // An older row a registry serves again moves nothing back.
    await apply(chain, target({ recovery: nextRecovery, version: 3 }))
    expect(await decide(chain, byMain, asPhone)).toEqual({
      apply: false,
      inLine: false,
      reason: "not_above_version"
    })
  })

  test("refuses where Kernel's floor is raised", async () => {
    const chain = chainWith([phone])
    chain.model.mutate(({ setInstallFloor }) => setInstallFloor(1n))
    expect(await decide(chain, byMain, asPhone)).toEqual({
      apply: false,
      reason: "floor_raised"
    })
  })

  test("refuses a target whose signer has no say on that chain", async () => {
    // The tablet signed it, and this chain never held the tablet: a removed
    // passkey's target reaches no chain where it has no power, whatever the
    // registry serves.
    const chain = chainWith([phone])
    expect(await decide(chain, byTablet, asPhone)).toEqual({
      apply: false,
      reason: "signer_without_authority"
    })
    // A main passkey this chain no longer answers to.
    const rotated = chainWith([phone])
    expect(
      rotated.execute(
        buildRecoveryRotationCalls(credentialOf(laterMain), { chainId })
      )
    ).toBe(true)
    expect(await decide(rotated, byMain, asPhone)).toEqual({
      apply: false,
      reason: "signer_without_authority"
    })
    // It applies its own target where it is the root.
    const byLater = await rowOf(second, laterMain)
    expect(await decide(rotated, byLater, asPhone)).toEqual({ apply: true })
    expect(await decide(chain, byLater, asPhone)).toEqual({
      apply: false,
      reason: "signer_without_authority"
    })
  })

  test("refuses a passkey that has no say there itself", async () => {
    const chain = chainWith([tablet])
    expect(await decide(chain, byMain, asPhone)).toEqual({
      apply: false,
      reason: "acting_without_authority"
    })
  })

  test("counts an approval the chain's root signed, while it is unused there", async () => {
    const chain = chainWith([phone])
    const approval = await approve(main, tablet)
    // The signer holds only its approval: its next operation installs it.
    expect(await decide(chain, byTablet, asPhone, [approval])).toEqual({
      apply: true
    })
    // And so does the acting passkey.
    expect(
      await decide(chainWith([tablet]), byMain, {
        approvals: [await approve(main, phone)],
        credential: credentialOf(phone)
      })
    ).toEqual({ apply: true })
    // Burned there, another root's, another device's, or forged: no say.
    chain.model.mutate(({ installNonces }) => {
      installNonces.set(deviceKeyOf(tablet), 1n)
    })
    expect(await decide(chain, byTablet, asPhone, [approval])).toEqual({
      apply: false,
      reason: "signer_without_authority"
    })
    const fresh = chainWith([phone])
    for (const refused of [
      await approve(laterMain, tablet),
      { ...(await approve(main, watch)), index: 0 },
      { ...approval, root: credentialOf(laterMain) },
      { ...(await approve(laterMain, tablet)), root: credentialOf(main) }
    ])
      expect(await decide(fresh, byTablet, asPhone, [refused])).toEqual({
        apply: false,
        reason: "signer_without_authority"
      })
    // Of a row's approvals, the one the chain's root signed is taken.
    expect(
      await decide(fresh, byTablet, asPhone, [
        await approve(laterMain, tablet),
        approval
      ])
    ).toEqual({ apply: true })
    // A later approval of the same passkey, under its next index.
    const again = await approve(main, tablet, 1)
    expect(await decide(chain, byTablet, asPhone, [again])).toEqual({
      apply: true
    })
  })

  test("where the account has no code, only the creation's root and what it approved count", async () => {
    const chain = chainWith([], false)
    const asMain = { credential: credentialOf(main) }
    expect(await decide(chain, byMain, asMain)).toEqual({ apply: true })
    expect(
      await decide(chain, byMain, {
        approvals: [await approve(main, phone)],
        credential: credentialOf(phone)
      })
    ).toEqual({ apply: true })
    // A later main passkey's target, and a device only it approved.
    const byLater = await rowOf(second, laterMain)
    expect(await decide(chain, byLater, asMain)).toEqual({
      apply: false,
      reason: "signer_without_authority"
    })
    expect(
      await decide(chain, byMain, {
        approvals: [await approve(laterMain, phone)],
        credential: credentialOf(phone)
      })
    ).toEqual({ apply: false, reason: "acting_without_authority" })
    expect(await decide(chain, byMain, asPhone)).toEqual({
      apply: false,
      reason: "acting_without_authority"
    })
    // A later main passkey the creation's root approved as a device does.
    expect(
      await decide(chain, byLater, asMain, [await approve(main, laterMain)])
    ).toEqual({ apply: true })
  })

  test("reads a signed change's markers back from the proof it keeps", () => {
    expect(
      readSliceWalletAccountTargetMarkers({
        account,
        callData: byMain.proof.userOperation.callData
      })
    ).toEqual({
      targetKey: getSliceWalletAccountTargetKey(
        hashSliceWalletAccountTarget(second)
      ),
      version: 2
    })
  })

  test("needs a state that covers the signer and the acting passkey", async () => {
    const chain = chainWith([phone])
    const { state } = await stateFor(chain, second)
    expect(() =>
      resolveSliceWalletAccountTargetAction({
        acting: asPhone,
        creationRoot: credentialOf(main),
        idOrigin,
        row: byTablet,
        state
      })
    ).toThrow("read without a passkey's device permission")
  })
})

describe("the removed passkeys the next target lists", () => {
  const entry = (marker: number, version: number) => ({
    approvalIndex: 0,
    credentialIdHash: toHex(marker, { size: 32 }),
    version
  })
  const chain = (id: number, version: bigint | null, deployed = true) => ({
    chainId: id,
    deployed,
    version
  })

  test("drop an entry once every home chain is at or above its version", () => {
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [chain(1, 5n), chain(10, 3n), chain(8453, 4n)],
        removed: [entry(1, 2), entry(2, 3), entry(3, 4), entry(4, 6)]
      })
    ).toEqual({ removed: [entry(3, 4), entry(4, 6)] })
    // A chain that could not be read may still need every entry.
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [chain(1, 9n), chain(10, null)],
        removed: [entry(1, 2)]
      })
    ).toEqual({ removed: [entry(1, 2)] })
    // A chain without the account holds no version: the entry waits for it.
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [chain(1, 9n), chain(10, 0n, false)],
        removed: [entry(1, 2)]
      })
    ).toEqual({ removed: [entry(1, 2)] })
  })

  const many = (count: number, from = 1) =>
    Array.from({ length: count }, (_, index) => entry(from + index, index + 1))

  test("drop, when full, the oldest entries only chains without the account wait for", () => {
    const chains = [chain(1, 30n), chain(10, 0n, false)]
    const result = selectSliceWalletAccountTargetRemoved({
      chains,
      removed: many(18)
    })
    expect(result).toEqual({ removed: many(18).slice(2) })
    expect(
      selectSliceWalletAccountTargetRemoved({ chains, removed: many(16) })
    ).toEqual({ removed: many(16) })
  })

  test("refuse a removal while chains that have the account hold the list full", () => {
    const removed = many(17)
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [chain(1, 30n), chain(10, 0n), chain(8453, null, false)],
        removed
      })
    ).toEqual({ heldBy: [10, 8453] })
    // Entries a chain with the account needs are never the ones dropped.
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [chain(1, 30n), chain(10, 16n), chain(8453, 0n, false)],
        removed
      })
    ).toEqual({ removed: removed.slice(1) })
  })
})
