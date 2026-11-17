import { describe, expect, test } from "bun:test"
import {
  type Address,
  decodeFunctionData,
  getAddress,
  type Hex,
  isAddressEqual,
  pad,
  toHex,
  zeroAddress,
  zeroHash
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import {
  buildSliceWalletAccountTargetCalls,
  buildSliceWalletDeviceRemovalSteps,
  canSliceWalletAccountTargetRootBeSet,
  getSliceWalletAccountTargetAuthority,
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetRootStanding,
  getSliceWalletAccountTargetScope,
  getSliceWalletAccountTargetSettings,
  holdsSliceWalletAccountTarget,
  isSliceWalletAccountTargetBehindChain,
  resolveSliceWalletAccountTargetAction,
  selectSliceWalletAccountTargetRemoved
} from "./accountTarget"
import { getSliceWalletDeviceApprovalChallenge } from "./deviceApproval"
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
  kernelValidatorLifecycleAbi
} from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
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
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootOperationApprovalHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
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
import {
  getSliceWalletAccountStateWithoutCode,
  readSliceWalletAccountState
} from "./rotation/state"
import { createAccountChain } from "./rotation/test/accountChain"
import { signTestPasskeyApproval } from "./test/passkeyApproval"
import type { SliceWalletAccountTargetPasskey } from "./types/accountTarget"
import type { SliceWalletDeviceApproval } from "./types/device"
import type {
  SliceWalletAccountChangeScope,
  SliceWalletAccountState
} from "./types/rotation"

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

/**
 * A passkey's WebAuthn assertion of `challenge`, as a target's proof carries
 * a signed operation's.
 */
const assert = (passkey: Passkey, challenge: Hex) =>
  encodeSliceWalletSyntheticWebAuthnSignature({
    chainId,
    challenge,
    key: passkey.key,
    origin: idOrigin,
    rpId: new URL(idOrigin).hostname
  })

/**
 * The salt a main passkey's root is installed under in these tests: the
 * creation's for the passkey the account is created with, one fixed salt for
 * any later main passkey.
 */
const promotionSalt = `0x${"5a".repeat(32)}` as const
const rootSaltOf = (passkey: { publicKey: Hex }) =>
  passkey.publicKey === main.publicKey
    ? sliceWalletRootCreationSalt
    : promotionSalt
/** The configuration hash of `passkey`'s root, under its salt. */
const configurationOf = (passkey: { publicKey: Hex }) =>
  getSliceWalletRootConfigurationHash({
    publicKey: passkey.publicKey,
    salt: rootSaltOf(passkey)
  })
/** The calls that make `passkey` the root under its salt. */
const rotationTo = (passkey: Passkey) =>
  buildRecoveryRotationCalls(
    { credential: credentialOf(passkey), salt: rootSaltOf(passkey) },
    { chainId }
  )

/**
 * `by`'s approval of `device`, as the device's registry row keeps it: signed
 * under `by`'s root configuration unless another is given.
 */
const approve = async (
  by: Passkey,
  device: Passkey,
  index = 0,
  configuration: Hex = configurationOf(by)
): Promise<SliceWalletDeviceApproval> => ({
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
  rootSalt: rootSaltOf(overrides.root ?? main),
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
  if (isAddressEqual(call.to, sliceWalletKernelAddresses.weightedValidator))
    return decodeFunctionData({
      abi: kernelValidatorLifecycleAbi,
      data: call.data
    }).functionName
  if (isAddressEqual(call.to, entryPoint09Address))
    return decodeFunctionData({ abi: entryPoint09Abi, data: call.data })
      .functionName
  return isAddressEqual(call.to, sliceWalletKernelAddresses.timelockPolicy)
    ? "cancelProposal"
    : "other"
}
const deviceUninstall = ["uninstall:devicePolicy", "uninstall:webAuthnSigner"]
const deviceBurns = (count = 4) =>
  Array.from({ length: count }, () => "setNonce:deviceApproval")
const recoveryUninstall = [
  "uninstall:timelockPolicy",
  "uninstall:scopedCallPolicy",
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

/**
 * Brings `chain` to `of`, as a passkey with a say there would: what one
 * batch cannot hold goes first as plain operations, and the batch with the
 * markers is built from the read that follows them. Answers the first
 * build.
 */
const apply = async (
  chain: Chain,
  of: SliceWalletAccountTarget,
  given: Partial<Parameters<typeof getSliceWalletAccountTargetScope>[0]> = {},
  /** The passkey that acts: the target's own root unless another is named. */
  acting: SliceWalletRegisteredRootCredential = of.root
) => {
  const build = async () =>
    buildSliceWalletAccountTargetCalls({
      acting,
      chainId,
      creation: created,
      recoveryMethods: [firstRecovery, nextRecovery],
      state: (await stateFor(chain, of, given)).state,
      target: of
    })
  const first = await build()
  for (let built = first; ; built = await build()) {
    for (const operation of built.operations)
      if (!chain.execute(operation)) throw new Error("A batch reverted.")
    if (built.final) return first
  }
}

describe("an account without code", () => {
  test("reads, digest aside, as its state is known without a read, Slice's modules there or not", async () => {
    const of = target({
      removed: [{ credentialIdHash: tablet.credentialIdHash, version: 1 }]
    })
    const scope = getSliceWalletAccountTargetScope({
      passkeys: [
        { approvals: [], credential: credentialOf(phone) },
        { approvals: [], credential: credentialOf(watch) }
      ],
      recoveryMethods: [firstRecovery, nextRecovery],
      target: of
    })
    for (const noModules of [false, true]) {
      const chain = chainWith([], false)
      chain.faults.noModules = noModules
      const {
        digest: _digest,
        funds: _funds,
        ...read
      } = await readSliceWalletAccountState({
        account,
        chainId,
        client: chain.client,
        scope
      })
      expect(getSliceWalletAccountStateWithoutCode({ chainId, scope })).toEqual(
        read
      )
    }
  })
})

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

  test("tells a stored target behind the one a chain holds", async () => {
    const chain = chainWith([phone])
    const first = target()
    const next = target({ removed: [], version: 2 })
    // Another target at version 1: what a registry could answer instead.
    const other = target({ recovery: null })
    const behind = async (stored: SliceWalletAccountTarget | null) =>
      isSliceWalletAccountTargetBehindChain({
        state: (await stateFor(chain, stored ?? first)).state,
        target: stored
      })

    expect(await behind(null)).toBe(false)
    expect(await behind(first)).toBe(false)
    await apply(chain, first)
    // The chain holds version 1: the same target, or a later one, is not
    // behind it; none, or another at version 1, is.
    expect(await behind(first)).toBe(false)
    expect(await behind(next)).toBe(false)
    expect(await behind(null)).toBe(true)
    expect(await behind(other)).toBe(true)
    await apply(chain, next, {
      targetHashes: [hashSliceWalletAccountTarget(first)]
    })
    expect(await behind(first)).toBe(true)
    expect(await behind(next)).toBe(false)
    // A chain without the account shows nothing.
    expect(
      isSliceWalletAccountTargetBehindChain({
        state: (await stateFor(chainWith([], false), first)).state,
        target: null
      })
    ).toBe(false)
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
    const stops = [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n].map((requestKey) => ({
      permissionId: nextRecovery.permissionId,
      requestKey
    }))
    const removed = Array.from({ length: 16 }, (_, index) => ({
      credentialIdHash: toHex(index + 1, { size: 32 }),
      version: 2
    }))
    const scope = getSliceWalletAccountTargetScope({
      passkeys: [
        { credential: credentialOf(phone) },
        { approvals: [], credential: credentialOf(tablet) }
      ],
      proposals: stops.map(({ permissionId, requestKey }) => ({
        callData: "0x1234" as Hex,
        nonce:
          (getSliceWalletRecoveryNonceKey({ permissionId, requestKey }) <<
            64n) |
          1n,
        permissionId
      })),
      recoveryMethods: [1, 2, 3, 4, 5, 6, 7].map((index) =>
        methodOf(toHex(index, { size: 20 }))
      ),
      stops,
      target: target({ recovery: nextRecovery, removed, version: 2 })
    })
    // 16 removed, the root's own and two passkeys' device permissions; the
    // target's and seven other recovery methods.
    expect(scope.devicePermissionIds).toHaveLength(19)
    expect(scope.recoveryPermissionIds).toHaveLength(8)
    // The version, the target's key, and all four approval keys of every
    // removed passkey, independent of any approval list.
    expect(scope.installNonceKeys).toHaveLength(66)
    // The root's key, two passkeys' and eight requests'.
    expect(scope.keys).toHaveLength(11)
    // The widest target is still one request Slice's RPC relay takes.
    const chain = chainWith([phone])
    const state = await read(chain, scope)
    expect(chain.methods()).toEqual(["eth_call"])
    expect(state.installNonces.size).toBe(66)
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
          credentialIdHash: tablet.credentialIdHash,
          version: 2
        },
        {
          credentialIdHash: watch.credentialIdHash,
          version: 2
        }
      ],
      version: 2
    })
    const built = await apply(chain, second)
    expect(built.operations).toHaveLength(2)
    expect(built.operations.flat().map(nameOf)).toEqual([
      // The installed device, then all eight unused approval keys. This
      // needs plain operations before a later read can add the markers.
      ...deviceUninstall,
      ...deviceBurns(8),
      ...recoveryUninstall,
      "installModule"
    ])
    expect(built.calls).toHaveLength(14)
    expect(built.final).toBe(false)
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

  test("uninstalls a promoted main passkey's device permission after changing the root, so guardian recovery leaves it no authority", async () => {
    const chain = chainWith([phone])
    chain.model.mutate(({ installNonces }) => {
      installNonces.set(deviceKeyOf(phone), 1n)
    })
    const promoted = target({ root: credentialOf(phone), version: 2 })
    const built = await apply(chain, promoted)
    expect(built.operations[0]?.map(nameOf)).toEqual([
      "onUninstall",
      "onInstall",
      ...deviceUninstall,
      ...markerNames
    ])
    expect(built.calls.slice(0, 2)).toEqual(rotationTo(phone))
    const authority = async () => {
      const { state } = await stateFor(
        chain,
        target({ ...promoted, version: 3 })
      )
      expect(
        state.permissions.get(
          getSliceWalletDevicePermissionId(phone.credentialIdHash)
        )?.installed
      ).toBe(false)
      return getSliceWalletAccountTargetAuthority({
        account,
        approvals: [await approve(main, phone)],
        creationRoot: credentialOf(main),
        credential: credentialOf(phone),
        idOrigin,
        state
      })
    }
    expect(await authority()).toBe("root")
    // Guardians change only the root. The replaced main passkey has no
    // device permission to fall back to, and its old approval is spent.
    expect(chain.execute(rotationTo(laterMain))).toBe(true)
    expect(await authority()).toBe(null)
  })

  test("uninstalls a root's redundant device permission even when its root is already set", async () => {
    const chain = chainWith([phone])
    expect(chain.execute(rotationTo(phone))).toBe(true)
    const promoted = target({ root: credentialOf(phone), version: 2 })
    expect(await inLine(chain, promoted)).toBe(false)
    const built = await apply(chain, promoted)
    expect(built.operations[0]?.map(nameOf)).toEqual([
      ...deviceUninstall,
      ...markerNames
    ])
    expect(await inLine(chain, promoted)).toBe(true)
  })

  test.each([true, false])(
    "removes a main passkey installed before its first target operation, atomically with its root change (code: %s)",
    async (deployed) => {
      const chain = chainWith([], deployed)
      const promoted = target({ root: credentialOf(phone), version: 2 })
      const state = (await stateFor(chain, promoted)).state
      const build = (limit = 10) =>
        buildSliceWalletAccountTargetCalls({
          acting: credentialOf(phone),
          chainId,
          creation: created,
          installsActing: true,
          limit,
          state,
          target: promoted
        })
      expect(build().operations[0]?.map(nameOf)).toEqual([
        "onUninstall",
        "onInstall",
        ...deviceUninstall,
        ...markerNames
      ])
      // No room for markers: the root and uninstall are still one indivisible
      // four-call step, and no plain batch can leave a redundant permission.
      const partial = build(4)
      expect(partial.final).toBe(false)
      expect(partial.operations.map((calls) => calls.map(nameOf))).toEqual([
        ["onUninstall", "onInstall", ...deviceUninstall]
      ])
      expect(() => build(3)).toThrow("A step exceeds one batch.")
      if (!deployed) chain.deploy()
      expect(chain.execute([installOf(phone)])).toBe(true)
      expect(chain.execute(partial.operations[0] ?? [])).toBe(true)
      const after = (await stateFor(chain, promoted)).state
      expect(
        after.permissions.get(
          getSliceWalletDevicePermissionId(phone.credentialIdHash)
        )?.installed
      ).toBe(false)
      expect(
        getSliceWalletAccountTargetAuthority({
          account,
          credential: credentialOf(phone),
          creationRoot: created.root,
          idOrigin,
          state: after
        })
      ).toBe("root")
    }
  )

  test("an installation of another acting passkey never invents a device permission for the target's root", async () => {
    const chain = chainWith()
    const wanted = target()
    const built = buildSliceWalletAccountTargetCalls({
      acting: credentialOf(phone),
      chainId,
      installsActing: true,
      state: (await stateFor(chain, wanted)).state,
      target: wanted
    })
    expect(built.calls).toEqual([])
    expect(built.operations[0]?.map(nameOf)).toEqual(markerNames)
  })

  test("ends a stopped request: its proposal's cancel where one is pending, and its key's two burns", async () => {
    const request = (requestKey: bigint) => {
      const key = getSliceWalletRecoveryNonceKey({
        permissionId: firstRecovery.permissionId,
        requestKey
      })
      return {
        key,
        proposal: {
          callData: "0xc0ffee" as Hex,
          nonce: (key << 64n) | 1n,
          permissionId: firstRecovery.permissionId
        },
        stop: { permissionId: firstRecovery.permissionId, requestKey }
      }
    }
    const [pending, unseen, ended] = [request(1n), request(2n), request(3n)]
    const chain = chainWith()
    chain.model.mutate(({ nonces, setProposal }) => {
      // The first request's proposal ran here; the third's key is burned.
      nonces.set(pending.key, 1n)
      setProposal(pending.proposal, { epoch: 1n, status: 1 })
      nonces.set(ended.key, 2n)
    })
    // A stop is no part of the target: the caller verified the stops it
    // holds and names the requests they end.
    const stopping = target({ version: 2 })
    const stops = [pending.stop, unseen.stop, ended.stop]
    const proposals = [pending.proposal, unseen.proposal, ended.proposal]
    const { state } = await stateFor(chain, stopping, { proposals, stops })
    expect(state.pendingProposals).toEqual([pending.proposal])
    const built = buildSliceWalletAccountTargetCalls({
      chainId,
      state,
      stops,
      target: stopping
    })
    // Without them, the target alone ends no request.
    expect(
      buildSliceWalletAccountTargetCalls({ chainId, state, target: stopping })
        .calls
    ).toEqual([])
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
      await stateFor(chain, target({ ...stopping, version: 3 }), {
        proposals,
        stops
      })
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
        stops,
        target: target({ ...stopping, version: 3 })
      }).calls
    ).toEqual([])
  })

  test("one passkey removal, a stopped request's two burns and markers fit one operation", async () => {
    const chain = chainWith([tablet])
    const wanted = target({
      removed: [{ credentialIdHash: tablet.credentialIdHash, version: 2 }],
      version: 2
    })
    const stops = [
      { permissionId: firstRecovery.permissionId, requestKey: 44n }
    ]
    const { state } = await stateFor(chain, wanted, { stops })
    const built = buildSliceWalletAccountTargetCalls({
      chainId,
      state,
      stops,
      target: wanted
    })
    expect(built.final).toBe(true)
    expect(built.operations).toHaveLength(1)
    expect(built.operations[0]?.map(nameOf)).toEqual([
      ...deviceUninstall,
      ...deviceBurns(),
      "incrementNonce",
      "incrementNonce",
      ...markerNames
    ])
    expect(built.operations[0]).toHaveLength(maxAcceptedSliceCallsPerBatch)
    expect(chain.execute(built.operations[0] ?? [])).toBe(true)
  })

  test("holds a removal only once every approval key is spent", async () => {
    const wanted = target({
      removed: [{ credentialIdHash: watch.credentialIdHash, version: 1 }]
    })
    for (let unused = 0; unused < 4; unused++) {
      const chain = chainWith()
      chain.model.mutate(({ installNonces }) => {
        for (let index = 0; index < 4; index++)
          installNonces.set(
            deviceKeyOf(watch, index),
            index === unused ? 0n : 1n
          )
      })
      expect(
        holdsSliceWalletAccountTarget({
          state: (await stateFor(chain, wanted)).state,
          target: wanted
        })
      ).toBe(false)
      await apply(chain, wanted)
      expect(
        holdsSliceWalletAccountTarget({
          state: (await stateFor(chain, wanted)).state,
          target: wanted
        })
      ).toBe(true)
    }
  })

  const tabletRemoved = {
    credentialIdHash: tablet.credentialIdHash,
    version: 2
  }
  /** Whether the chain is in line with `of`, as its state says. */
  const inLine = async (chain: Chain, of: SliceWalletAccountTarget) =>
    holdsSliceWalletAccountTarget({
      creation: created,
      recoveryMethods: [firstRecovery, nextRecovery],
      state: (await stateFor(chain, of)).state,
      target: of
    })
  const markersOf = (of: SliceWalletAccountTarget) =>
    buildSliceWalletAccountTargetMarkerCalls({
      account,
      targetHash: hashSliceWalletAccountTarget(of),
      version: of.version
    })
  /** The tablet's approval as a chain that installed it through it keeps it. */
  const spend = (chain: Chain, device: Passkey, approvalIndex = 0) =>
    chain.model.mutate(({ installNonces }) => {
      installNonces.set(deviceKeyOf(device, approvalIndex), 1n)
    })

  test("gives a chain marked with the target by another chain's batch its missing steps, with no markers, and reads it in line after", async () => {
    const second = target({ removed: [tabletRemoved], version: 2 })
    // The tablet is installed here, through its approval. Somebody sends
    // this chain a batch built for a chain that never held the tablet: the
    // two markers alone. It runs, and removes nothing.
    const chain = chainWith([phone, tablet])
    spend(chain, tablet)
    expect(chain.execute([...markersOf(second)])).toBe(true)
    const { state } = await stateFor(chain, second)
    expect(
      getSliceWalletAccountTargetMarkers({
        state,
        targetHash: hashSliceWalletAccountTarget(second)
      })
    ).toEqual({ floor: 0n, holdsTarget: true, version: 2n })
    // The markers say nothing: the chain still holds the tablet.
    expect(await inLine(chain, second)).toBe(false)
    // An entry applies wherever the chain holds what it removes, at or
    // above the version that made it too.
    const built = buildSliceWalletAccountTargetCalls({
      chainId,
      creation: created,
      state,
      target: second
    })
    expect(built.marked).toBe(true)
    // Set again, the markers would revert the batch: the steps go without.
    expect(built.operations.map((operation) => operation.map(nameOf))).toEqual([
      [...deviceUninstall, ...deviceBurns(3)]
    ])
    expect(chain.execute(built.operations[0] ?? [])).toBe(true)
    expect(await inLine(chain, second)).toBe(true)
    // In line: nothing is left to send.
    expect(
      buildSliceWalletAccountTargetCalls({
        chainId,
        creation: created,
        state: (await stateFor(chain, second)).state,
        target: second
      })
    ).toMatchObject({ calls: [], final: true, marked: true, operations: [] })
  })

  test("copes with a marker that appears between the read and the send: the batch reverts, and the next read sends the steps alone", async () => {
    const second = target({ removed: [tabletRemoved], version: 2 })
    const chain = chainWith([phone, tablet])
    const read = async () =>
      buildSliceWalletAccountTargetCalls({
        chainId,
        creation: created,
        state: (await stateFor(chain, second)).state,
        target: second
      })
    const built = await read()
    expect(built.operations.map((operation) => operation.map(nameOf))).toEqual([
      [...deviceUninstall, ...deviceBurns(), ...markerNames]
    ])
    // Somebody marks the chain before the batch lands.
    expect(chain.execute([...markersOf(second)])).toBe(true)
    // Kernel refuses to set a marker again: the whole batch reverts, and
    // nothing of it is applied.
    expect(chain.execute(built.operations[0] ?? [])).toBe(false)
    expect(await inLine(chain, second)).toBe(false)
    const again = await read()
    expect(again.marked).toBe(true)
    expect(again.operations.map((operation) => operation.map(nameOf))).toEqual([
      [...deviceUninstall, ...deviceBurns()]
    ])
    expect(chain.execute(again.operations[0] ?? [])).toBe(true)
    expect(await inLine(chain, second)).toBe(true)
  })

  test("a removed passkey has no unused approval and remains removed after a direct reinstall", async () => {
    const later = target({ removed: [tabletRemoved], version: 3 })
    const chain = chainWith([phone, tablet])
    spend(chain, tablet)
    await apply(chain, target({ removed: [tabletRemoved], version: 2 }))
    const again = await approve(main, tablet, 1)
    const { state } = await stateFor(chain, later, {
      passkeys: [{ approvals: [again], credential: credentialOf(tablet) }]
    })
    expect(
      getSliceWalletAccountTargetAuthority({
        account,
        approvals: [again],
        creationRoot: credentialOf(main),
        credential: credentialOf(tablet),
        idOrigin,
        state
      })
    ).toBeNull()
    for (let index = 0; index < 4; index++)
      expect(state.installNonces.get(deviceKeyOf(tablet, index))).toBe(1n)
    // A direct install cannot evade an existing removal target either.
    expect(chain.execute([installOf(tablet)])).toBe(true)
    expect(await inLine(chain, later)).toBe(false)
    expect((await apply(chain, later)).calls.map(nameOf)).toEqual(
      deviceUninstall
    )
    expect(await inLine(chain, later)).toBe(true)
  })

  test("removes a directly installed passkey and exhausts all its approval keys", async () => {
    const chain = chainWith([phone, watch])
    const removal = {
      credentialIdHash: watch.credentialIdHash,
      version: 2
    }
    const second = target({ removed: [removal], version: 2 })
    expect((await apply(chain, second)).calls.map(nameOf)).toEqual([
      ...deviceUninstall,
      ...deviceBurns()
    ])
    const after = (await stateFor(chain, second)).state
    for (let index = 0; index < 4; index++)
      expect(after.installNonces.get(deviceKeyOf(watch, index))).toBe(1n)
    expect(await inLine(chain, second)).toBe(true)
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
            credentialIdHash: tablet.credentialIdHash,
            version: 2
          }
        ],
        version: 2
      })
    )
    expect(built.calls.map(nameOf)).toEqual(deviceBurns(3))
    const after = (
      await stateFor(
        chain,
        target({
          removed: [
            {
              credentialIdHash: tablet.credentialIdHash,
              version: 2
            }
          ],
          version: 2
        })
      )
    ).state
    for (let index = 0; index < 4; index++)
      expect(after.installNonces.get(deviceKeyOf(tablet, index))).toBe(1n)
  })

  test("builds from the account's creation where it has no code", async () => {
    const chain = chainWith([], false)
    const wanted = target({
      recovery: nextRecovery,
      removed: [
        {
          credentialIdHash: tablet.credentialIdHash,
          version: 2
        }
      ],
      root: credentialOf(laterMain),
      version: 5
    })
    const { state } = await stateFor(chain, wanted)
    const built = buildSliceWalletAccountTargetCalls({
      acting: credentialOf(laterMain),
      chainId,
      creation: created,
      state,
      target: wanted
    })
    // Nothing is installed there, and no approval was ever used: the burn,
    // the creation's root and recovery replaced, the markers.
    expect(built.operations.map((operation) => operation.map(nameOf))).toEqual([
      [
        ...deviceBurns(),
        "onUninstall",
        "onInstall",
        ...recoveryUninstall,
        "installModule"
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
        credentialIdHash,
        version: 2
      }))
    }
  }

  test("sends what one batch cannot hold as plain operations, and no markers before a read shows them applied", async () => {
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
    const build = async () =>
      buildSliceWalletAccountTargetCalls({
        acting: credentialOf(laterMain),
        chainId,
        creation: created,
        own,
        recoveryMethods: [firstRecovery],
        state: (await stateFor(chain, wanted)).state,
        target: wanted
      })
    const built = await build()
    // Five uninstalls of two, 64 burns, two root calls and four recovery calls.
    expect(built.calls).toHaveLength(80)
    expect(built.final).toBe(false)
    expect(built.operations.map((operation) => operation.length)).toEqual([
      10, 10, 10, 10, 10, 10, 10, 10
    ])
    for (const operation of built.operations)
      expect(operation.length).toBeLessThanOrEqual(
        maxAcceptedSliceCallsPerBatch
      )
    const names = built.operations.map((operation) => operation.map(nameOf))
    // The order holds across operations, and no step is cut in two.
    expect(names.flat()).toEqual(built.calls.map(nameOf))
    expect(names[0]).toEqual([...Array(5).fill(deviceUninstall).flat()])
    expect(names[7]?.slice(-6)).toEqual([
      "onUninstall",
      "onInstall",
      ...recoveryUninstall,
      "installModule"
    ])
    // None names the target, nor carries the passkey's own call: every one
    // is a plain change.
    expect(
      names.flat().filter((name) => [...markerNames, "other"].includes(name))
    ).toEqual([])

    // Stopped after the first, the chain is behind, never wrong: the next
    // read builds what is left.
    expect(chain.execute(built.operations[0] ?? [])).toBe(true)
    const partway = (await stateFor(chain, wanted)).state
    expect(
      getSliceWalletAccountTargetMarkers({ state: partway, targetHash: null })
        .version
    ).toBe(0n)
    const rest = await build()
    expect(rest.calls).toHaveLength(70)
    expect(rest.final).toBe(false)
    for (const operation of rest.operations)
      expect(chain.execute(operation)).toBe(true)
    // The read after them shows the steps applied: only now the markers,
    // with the passkey's own call.
    const last = await build()
    expect(last.final).toBe(true)
    expect(last.operations.map((operation) => operation.map(nameOf))).toEqual([
      ["other", ...markerNames]
    ])
    expect(chain.execute(last.operations[0] ?? [])).toBe(true)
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
    // Five uninstalls of two and twenty burns, then two markers.
    expect(sizes(32)).toEqual([32])
    // One call short of one batch: the calls alone, the markers later.
    expect(sizes(31)).toEqual([30])
    // An uninstall's two calls never straddle two operations.
    expect(sizes(9)).toEqual([8, 9, 9, 4])
    expect(sizes(3)).toEqual([2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 1])
    // The passkey's own calls ride with the markers, in the batch built
    // from the next read.
    expect(sizes(10, 3)).toEqual([10, 10, 10])
    expect(sizes(10, 8)).toEqual([10, 10, 10])
    expect(() => sizes(10, 9)).toThrow("exceed a batch")
    expect(() => sizes(1)).toThrow("exceed a batch")
  })

  test("writes no marker when a step reverts: a removed passkey that installed itself since the read", async () => {
    const { devices, removed } = await sixteen()
    // Six removed passkeys are installed and the watch holds an unused
    // approval: more than one batch, with the markers.
    const chain = chainWith([phone, ...devices.slice(0, 6)])
    const wanted = target({
      removed: [
        ...removed.slice(0, 6),
        {
          credentialIdHash: watch.credentialIdHash,
          version: 2
        }
      ],
      version: 2
    })
    const build = async () =>
      buildSliceWalletAccountTargetCalls({
        chainId,
        creation: created,
        state: (await stateFor(chain, wanted)).state,
        target: wanted
      })
    const built = await build()
    expect(built.final).toBe(false)
    expect(built.operations.map((operation) => operation.length)).toEqual([
      10, 10, 10, 10
    ])
    // Between the read and the send the watch uses its approval: it is
    // installed, and its key stands past the burn.
    expect(chain.execute([installOf(watch)])).toBe(true)
    chain.model.mutate(({ installNonces }) => {
      installNonces.set(deviceKeyOf(watch), 1n)
    })
    const first = built.operations[0]
    const second = built.operations.at(-1)
    expect(chain.execute(first ?? [])).toBe(true)
    // The batch with the watch's burn reverts whole.
    expect(chain.execute(second ?? [])).toBe(false)
    // Nothing was sent that names the target: the chain reads as behind,
    // and the next build removes the watch where it now sits.
    const after = (await stateFor(chain, wanted)).state
    expect(
      getSliceWalletAccountTargetMarkers({ state: after, targetHash: null })
        .version
    ).toBe(0n)
    const next = await build()
    expect(next.calls.map(nameOf).slice(0, 4)).toEqual([
      ...deviceUninstall,
      ...deviceUninstall
    ])
    for (let again = next; ; again = await build()) {
      for (const operation of again.operations)
        expect(chain.execute(operation)).toBe(true)
      if (again.final) break
    }
    const done = (await stateFor(chain, target({ ...wanted, version: 3 })))
      .state
    expect(
      done.permissions.get(
        getSliceWalletDevicePermissionId(watch.credentialIdHash)
      )?.installed
    ).toBe(false)
  })

  test("lets only the target's root build the root step: a device applies the rest and leaves the root, which that passkey then sets with no markers", async () => {
    const promoted = target({
      removed: [
        {
          credentialIdHash: watch.credentialIdHash,
          version: 2
        }
      ],
      root: credentialOf(phone),
      version: 2
    })
    // The chain missed a change of main passkey: its root is the one the
    // account was created with.
    const chain = chainWith([phone, tablet, watch])
    const build = async (acting?: Passkey, creation = true) =>
      buildSliceWalletAccountTargetCalls({
        ...(acting === undefined ? {} : { acting: credentialOf(acting) }),
        chainId,
        ...(creation ? { creation: created } : {}),
        state: (await stateFor(chain, promoted)).state,
        target: promoted
      })
    const standing = async (acting: Passkey) =>
      getSliceWalletAccountTargetRootStanding({
        acting: credentialOf(acting),
        creationRoot: created.root,
        state: (await stateFor(chain, promoted)).state,
        targetRoot: promoted.root,
        targetRootSalt: promoted.rootSalt
      })
    expect(await standing(tablet)).toBe("left")
    expect(await standing(phone)).toBe("set")
    // Nothing tells the creation's root from any other without it.
    await expect(build(tablet, false)).rejects.toThrow(
      "Only the target's main passkey"
    )
    // The tablet applies the watch's removal and the markers, and leaves
    // the root.
    const byDevice = await build(tablet)
    expect(byDevice.rootLeft).toBe(true)
    expect(
      byDevice.operations.map((operation) => operation.map(nameOf))
    ).toEqual([[...deviceUninstall, ...deviceBurns(), ...markerNames]])
    expect(chain.execute(byDevice.operations[0] ?? [])).toBe(true)
    // Marked with the target, and behind on the main passkey.
    expect(await inLine(chain, promoted)).toBe(false)
    expect(
      canSliceWalletAccountTargetRootBeSet({
        acting: credentialOf(tablet),
        creationRoot: created.root,
        state: (await stateFor(chain, promoted)).state,
        targetRoot: promoted.root,
        targetRootSalt: promoted.rootSalt
      })
    ).toBe(false)
    expect(await build(tablet)).toMatchObject({
      calls: [],
      marked: true,
      operations: [],
      rootLeft: true
    })
    // The target's root sets it and uninstalls its device permission, with
    // no markers.
    const byRoot = await build(phone)
    expect(byRoot).toMatchObject({ marked: true, rootLeft: false })
    expect(byRoot.operations.map((operation) => operation.map(nameOf))).toEqual(
      [["onUninstall", "onInstall", ...deviceUninstall]]
    )
    expect(byRoot.calls.slice(0, 2)).toEqual(rotationTo(phone))
    expect(chain.execute(byRoot.operations[0] ?? [])).toBe(true)
    expect(await inLine(chain, promoted)).toBe(true)
    expect(await standing(tablet)).toBe("same")

    // The account's guardians recovered it elsewhere: that chain's root is a
    // passkey the target does not name. Nobody but the target's root
    // applies anything there.
    const recovered = chainWith([phone, tablet])
    expect(recovered.execute(rotationTo(laterMain))).toBe(true)
    const stale = target({ version: 2 })
    const state = (await stateFor(recovered, stale)).state
    expect(
      getSliceWalletAccountTargetRootStanding({
        acting: credentialOf(tablet),
        creationRoot: created.root,
        state,
        targetRoot: stale.root,
        targetRootSalt: stale.rootSalt
      })
    ).toBe("replaced")
    for (const acting of [credentialOf(tablet), undefined])
      expect(() =>
        buildSliceWalletAccountTargetCalls({
          ...(acting === undefined ? {} : { acting }),
          chainId,
          creation: created,
          state,
          target: stale
        })
      ).toThrow("Only the target's main passkey")
    expect(
      buildSliceWalletAccountTargetCalls({
        acting: credentialOf(phone),
        chainId,
        creation: created,
        state: (await stateFor(recovered, promoted)).state,
        target: promoted
      }).calls.map(nameOf)
    ).toEqual([
      ...deviceBurns(),
      "onUninstall",
      "onInstall",
      ...deviceUninstall
    ])
  })

  test("lets the target's root set itself again where the chain holds that passkey under another salt", async () => {
    // A recovery made the phone the root under its own salt; the target
    // names the phone under another.
    const recoverySalt = `0x${"1c".repeat(32)}` as const
    const targetSalt = `0x${"2d".repeat(32)}` as const
    const chain = chainWith([phone, tablet])
    expect(
      chain.execute(
        buildRecoveryRotationCalls(
          { credential: credentialOf(phone), salt: recoverySalt },
          { chainId }
        )
      )
    ).toBe(true)
    const resalted = target({
      root: credentialOf(phone),
      rootSalt: targetSalt,
      version: 2
    })
    const standing = async (acting: Passkey) =>
      getSliceWalletAccountTargetRootStanding({
        acting: credentialOf(acting),
        creationRoot: created.root,
        state: (await stateFor(chain, resalted)).state,
        targetRoot: resalted.root,
        targetRootSalt: resalted.rootSalt
      })
    // The same passkey under another configuration: its own holder sets
    // it, a device leaves it.
    expect(await standing(phone)).toBe("set")
    expect(await standing(tablet)).toBe("left")
    expect(await inLine(chain, resalted)).toBe(false)
    const byRoot = buildSliceWalletAccountTargetCalls({
      acting: credentialOf(phone),
      chainId,
      creation: created,
      state: (await stateFor(chain, resalted)).state,
      target: resalted
    })
    expect(byRoot.calls.slice(0, 2)).toEqual(
      buildRecoveryRotationCalls(
        { credential: credentialOf(phone), salt: targetSalt },
        { chainId }
      )
    )
    for (const operation of byRoot.operations)
      expect(chain.execute(operation)).toBe(true)
    expect(await inLine(chain, resalted)).toBe(true)
  })

  test("builds a removal alone, with no target: the uninstall where installed and the burn where unused", async () => {
    const chain = chainWith([phone, tablet])
    const removed = [
      { credentialIdHash: tablet.credentialIdHash },
      { credentialIdHash: watch.credentialIdHash },
      // No evidence is needed to exhaust this passkey's approval keys.
      { credentialIdHash: phone.credentialIdHash }
    ]
    const { state } = await stateFor(
      chain,
      target({
        removed: removed.map((entry) => ({
          ...entry,
          version: 1
        }))
      })
    )
    const steps = buildSliceWalletDeviceRemovalSteps({
      account,
      removed,
      state
    })
    expect(steps.map((step) => step.map(nameOf))).toEqual([
      deviceUninstall,
      deviceUninstall,
      ...deviceBurns(12).map((name) => [name])
    ])
    expect(chain.execute(steps.flat())).toBe(true)
    // Done there: the same removal builds nothing more.
    expect(
      buildSliceWalletDeviceRemovalSteps({
        account,
        removed,
        state: (
          await stateFor(
            chain,
            target({
              removed: removed.map((entry) => ({
                ...entry,
                version: 1
              }))
            })
          )
        ).state
      })
    ).toEqual([])
    // Where the account has no code nothing is installed, and a key can
    // only be burned by the operation that deploys it.
    const absent = chainWith([], false)
    expect(
      buildSliceWalletDeviceRemovalSteps({
        account,
        removed: [removed[0] ?? { credentialIdHash: tablet.credentialIdHash }],
        state: (await stateFor(absent, target())).state
      }).map((step) => step.map(nameOf))
    ).toEqual(deviceBurns().map((name) => [name]))
  })

  test("a removal with no known approval burns every unused key", async () => {
    const chain = chainWith([tablet])
    const removal = {
      credentialIdHash: tablet.credentialIdHash,
      version: 1
    } as const
    const of = target({ removed: [removal] })
    const before = await stateFor(chain, of)
    for (let index = 0; index < 4; index++)
      expect(before.scope.installNonceKeys).toContain(
        deviceKeyOf(tablet, index)
      )
    const steps = buildSliceWalletDeviceRemovalSteps({
      account,
      removed: [{ credentialIdHash: tablet.credentialIdHash }],
      state: before.state
    })
    expect(steps.map((step) => step.map(nameOf))).toEqual([
      deviceUninstall,
      ...deviceBurns().map((name) => [name])
    ])
    expect(chain.execute(steps.flat())).toBe(true)
    expect(
      buildSliceWalletDeviceRemovalSteps({
        account,
        removed: [removal],
        state: (await stateFor(chain, of)).state
      })
    ).toEqual([])
  })

  test("a removal with no index burns exactly unused keys zero to three and no spent key", async () => {
    const chain = chainWith([tablet])
    const removal = {
      credentialIdHash: tablet.credentialIdHash,
      version: 1
    }
    const of = target({ removed: [removal] })
    spend(chain, tablet, 1)
    const before = await stateFor(chain, of)
    for (let index = 0; index < 4; index++)
      expect(before.scope.installNonceKeys).toContain(
        deviceKeyOf(tablet, index)
      )
    expect(before.scope.installNonceKeys).toHaveLength(6)
    const steps = buildSliceWalletDeviceRemovalSteps({
      account,
      removed: [removal],
      state: before.state
    })
    expect(steps.map((step) => step.map(nameOf))).toEqual([
      deviceUninstall,
      ...deviceBurns(3).map((name) => [name])
    ])
    const burned = steps
      .flat()
      .filter((call) => nameOf(call) === "setNonce:deviceApproval")
      .map((call) => {
        const decoded = decodeFunctionData({
          abi: kernelValidationManagementAbi,
          data: call.data
        })
        if (decoded.functionName !== "setNonce")
          throw new Error("Expected approval burn")
        return decoded.args[0]
      })
    expect(burned).toEqual([0, 2, 3].map((index) => deviceKeyOf(tablet, index)))
    expect(chain.execute(steps.flat())).toBe(true)
    expect(
      buildSliceWalletDeviceRemovalSteps({
        account,
        removed: [removal],
        state: (await stateFor(chain, of)).state
      })
    ).toEqual([])
  })

  test("reads the settings a first target starts from: the chain's root and the methods it holds", async () => {
    const chain = chainWith([phone])
    const { state } = await stateFor(chain, target())
    expect(
      getSliceWalletAccountTargetSettings({
        recoveryMethods: [nextRecovery, firstRecovery],
        state
      })
    ).toEqual({
      recovery: [firstRecovery],
      rootOwner: getAddress(getSliceWalletP256SignerId(main.publicKey))
    })
    // Without code, the account stands as it is created.
    const absent = (await stateFor(chainWith([], false), target())).state
    expect(
      getSliceWalletAccountTargetSettings({
        creation: created,
        recoveryMethods: [nextRecovery],
        state: absent
      })
    ).toEqual({
      recovery: [firstRecovery],
      rootOwner: getSliceWalletP256SignerId(main.publicKey)
    })
    expect(
      getSliceWalletAccountTargetSettings({
        recoveryMethods: [],
        state: absent
      })
    ).toEqual({ recovery: [], rootOwner: null })
  })

  test("builds nothing for a chain in line, and is refused for a stale row, a raised floor or a state that does not cover it", async () => {
    const chain = chainWith([phone])
    const held = target({ version: 4 })
    await apply(chain, held)
    // Marked with exactly this target, every field applied: nothing to send.
    expect(
      buildSliceWalletAccountTargetCalls({
        chainId,
        creation: created,
        state: (await stateFor(chain, held)).state,
        target: held
      })
    ).toMatchObject({ calls: [], final: true, marked: true, operations: [] })
    // A row below the chain's version marker is stale, and so is another
    // target at the version the chain is marked with.
    for (const stale of [
      target({ version: 3 }),
      target({ recovery: nextRecovery, version: 4 })
    ]) {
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
    const hash = getSliceWalletReplayableOperationHash(unsigned)
    const configuration = configurationOf(by)
    return {
      proof: buildSliceWalletAccountTargetProof({
        chainId: null,
        signer:
          kind === "root"
            ? { ...credentialOf(by), configuration, kind }
            : { ...credentialOf(by), kind },
        userOperation: {
          ...unsigned,
          signature:
            kind === "root"
              ? await signTestPasskeyApproval({
                  challenge: getSliceWalletRootOperationApprovalHash({
                    chainId,
                    configuration,
                    replayable: true,
                    userOperationHash: hash,
                    validator: sliceWalletKernelAddresses.weightedValidator
                  }),
                  key: by.key,
                  origin: idOrigin,
                  publicKey: by.publicKey
                })
              : encodeKernelPermissionSignature({
                  policySignatures: ["0x"],
                  signerSignature: await assert(by, hash)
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
    expect(await decide(chain, byMain, asPhone)).toEqual({
      apply: true,
      marked: false
    })
    expect(await decide(chain, byTablet, asPhone)).toEqual({
      apply: true,
      marked: false
    })
    // The main passkey itself, acting.
    expect(
      await decide(chain, byTablet, { credential: credentialOf(main) })
    ).toEqual({ apply: true, marked: false })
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
    ).toEqual({ apply: true, marked: false })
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
            signer: {
              ...credentialOf(phone),
              configuration: configurationOf(phone),
              kind: "root"
            }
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

  test("applies a row to a chain marked with it whose settings are not applied, with no markers, and never a row below the chain's marker", async () => {
    const markersOf = (of: SliceWalletAccountTarget) =>
      buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: hashSliceWalletAccountTarget(of),
        version: of.version
      })
    // Somebody marked the chain with the row's target; nothing of it is
    // applied (the recovery method is still the earlier one).
    const chain = chainWith([phone, tablet])
    expect(chain.execute([...markersOf(second)])).toBe(true)
    expect(await decide(chain, byMain, asPhone)).toEqual({
      apply: true,
      marked: true
    })
    // The chain is marked above the row: the row is stale there.
    const ahead = chainWith([phone, tablet])
    expect(
      ahead.execute([
        ...markersOf(target({ recovery: nextRecovery, version: 5 }))
      ])
    ).toBe(true)
    expect(await decide(ahead, byMain, asPhone)).toEqual({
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
    expect(rotated.execute(rotationTo(laterMain))).toBe(true)
    expect(await decide(rotated, byMain, asPhone)).toEqual({
      apply: false,
      reason: "signer_without_authority"
    })
    // Its own target, naming it the root, applies where it is the root.
    const byLater = await rowOf(
      target({ ...second, root: credentialOf(laterMain) }),
      laterMain
    )
    expect(await decide(rotated, byLater, asPhone)).toEqual({
      apply: true,
      marked: false
    })
    expect(await decide(chain, byLater, asPhone)).toEqual({
      apply: false,
      reason: "signer_without_authority"
    })
  })

  test("never lets a device put back a root the account's guardians replaced", async () => {
    // The chain holds version 1, with the phone and the tablet installed.
    // The row is version 2, signed by the tablet, and names the main
    // passkey as the root.
    const recovered = chainWith([phone, tablet])
    await apply(recovered, target())
    // The guardians recover the account here: a new root, no marker, and
    // every device still installed.
    expect(recovered.execute(rotationTo(laterMain))).toBe(true)
    // The version, the signer and the acting passkey all pass: the root
    // alone holds the row back, for the phone and for the signer itself.
    expect(await decide(recovered, byTablet, asPhone)).toEqual({
      apply: false,
      reason: "root_replaced"
    })
    expect(
      await decide(recovered, byTablet, { credential: credentialOf(tablet) })
    ).toEqual({ apply: false, reason: "root_replaced" })
    // The recovered passkey itself is not the target's root either: it
    // signs the next target, naming itself.
    expect(
      await decide(recovered, byTablet, {
        credential: credentialOf(laterMain)
      })
    ).toEqual({ apply: false, reason: "root_replaced" })

    // A change of main passkey this chain missed is another matter: its
    // root is still the one the account was created with.
    const promoted = await rowOf(
      target({ root: credentialOf(tablet), version: 2 }),
      tablet,
      "device"
    )
    const behind = chainWith([phone, tablet])
    expect(await decide(behind, promoted, asPhone)).toEqual({
      apply: true,
      marked: false
    })
    // Two changes of main passkey behind, only the target's root applies:
    // the chain's root is neither the creation's nor the target's.
    const twice = await rowOf(
      target({ root: credentialOf(phone), version: 3 }),
      phone,
      "device"
    )
    const older = chainWith([phone, tablet, watch])
    await apply(older, promoted.target)
    expect(
      await decide(older, twice, { credential: credentialOf(watch) })
    ).toEqual({ apply: false, reason: "root_replaced" })
    expect(await decide(older, twice, asPhone)).toEqual({
      apply: true,
      marked: false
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
      apply: true,
      marked: false
    })
    // And so does the acting passkey.
    expect(
      await decide(chainWith([tablet]), byMain, {
        approvals: [await approve(main, phone)],
        credential: credentialOf(phone)
      })
    ).toEqual({ apply: true, marked: false })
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
    // The chain's root passkey, but under another configuration than the
    // chain's: Kernel would refuse it, so it gives no say.
    expect(
      await decide(fresh, byTablet, asPhone, [
        await approve(main, tablet, 0, configurationOf(laterMain))
      ])
    ).toEqual({ apply: false, reason: "signer_without_authority" })
    // Of a row's approvals, the one the chain's root signed is taken.
    expect(
      await decide(fresh, byTablet, asPhone, [
        await approve(laterMain, tablet),
        approval
      ])
    ).toEqual({ apply: true, marked: false })
    // A later approval of the same passkey, under its next index.
    const again = await approve(main, tablet, 1)
    expect(await decide(chain, byTablet, asPhone, [again])).toEqual({
      apply: true,
      marked: false
    })
  })

  test("where the account has no code, only the creation's root and what it approved count", async () => {
    const chain = chainWith([], false)
    const asMain = { credential: credentialOf(main) }
    expect(await decide(chain, byMain, asMain)).toEqual({
      apply: true,
      marked: false
    })
    expect(
      await decide(chain, byMain, {
        approvals: [await approve(main, phone)],
        credential: credentialOf(phone)
      })
    ).toEqual({ apply: true, marked: false })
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
    ).toEqual({ apply: true, marked: false })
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
  type Entry = {
    credentialIdHash: Hex
    version: number
  }
  const entry = (marker: number, version: number): Entry => ({
    credentialIdHash: toHex(marker, { size: 32 }),
    version
  })
  const keyOf = ({ credentialIdHash }: Entry, approvalIndex: number) =>
    getSliceWalletDeviceInstallNonceKey({
      approvalIndex,
      permissionId: getSliceWalletDevicePermissionId(credentialIdHash)
    })
  /**
   * A chain's state for these entries, written out by hand: `spent` are the
   * ones whose approval is spent there, `held` the ones it still holds as a
   * device. Without the account, nothing is held or spent.
   */
  const stateOf = (
    entries: readonly Entry[],
    {
      deployed = true,
      held = [],
      spent = entries
    }: {
      deployed?: boolean
      held?: readonly Entry[]
      spent?: readonly Entry[]
    } = {}
  ): SliceWalletAccountState => ({
    chainId,
    deployed,
    digest: zeroHash,
    installNonceFloor: 0n,
    installNonces: new Map(
      entries.flatMap((item) =>
        Array.from(
          { length: 4 },
          (_, index) =>
            [
              keyOf(item, index),
              deployed && spent.includes(item) ? 1n : 0n
            ] as const
        )
      )
    ),
    nonces: new Map(),
    pendingProposals: [],
    permissions: new Map(
      entries.map((item) => [
        getSliceWalletDevicePermissionId(item.credentialIdHash).toLowerCase(),
        deployed && held.includes(item)
          ? {
              installed: true,
              policies: [sliceWalletKernelAddresses.devicePolicy],
              publicKey: { x: 1n, y: 2n },
              signer: sliceWalletKernelAddresses.webAuthnSigner
            }
          : {
              installed: false,
              policies: [],
              publicKey: null,
              signer: zeroAddress
            }
      ])
    ),
    root: { configuration: zeroHash, owner: null, validationId: null }
  })

  test("drop an entry once no chain's state still needs it", () => {
    const removed = [entry(1, 2), entry(2, 3), entry(3, 4), entry(4, 6)]
    const [first, second, third, fourth] = removed
    if (
      first === undefined ||
      second === undefined ||
      third === undefined ||
      fourth === undefined
    )
      throw new Error("No entries.")
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [
          { chainId: 1, state: stateOf(removed) },
          { chainId: 10, state: stateOf(removed, { spent: [first, second] }) },
          // Its approval is spent, and the chain still holds the passkey.
          {
            chainId: 8453,
            state: stateOf(removed, { held: [fourth], spent: removed })
          }
        ],
        removed
      })
    ).toEqual({ removed: [third, fourth] })
    // A chain that could not be read may still need every entry.
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [
          { chainId: 1, state: stateOf(removed) },
          { chainId: 10, state: null }
        ],
        removed: [first]
      })
    ).toEqual({ removed: [first] })
    // A chain without the account has every approval unused: it waits.
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [
          { chainId: 1, state: stateOf(removed) },
          { chainId: 10, state: stateOf(removed, { deployed: false }) }
        ],
        removed: [first]
      })
    ).toEqual({ removed: [first] })
  })

  test("retains a new no-approval removal for its write and an older one on an undeployed chain", () => {
    const removal = entry(1, 2)
    const deployed = { chainId: 1, state: stateOf([removal]) }
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [deployed],
        removed: [removal],
        retainingVersion: 2
      })
    ).toEqual({ removed: [removal] })
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [deployed],
        removed: [removal]
      })
    ).toEqual({ removed: [] })
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [
          { chainId: 1, state: stateOf([removal], { deployed: false }) }
        ],
        removed: [removal]
      })
    ).toEqual({ removed: [removal] })
  })

  test("retains an entry while any one approval key is unused on any home chain", () => {
    const removal = entry(1, 1)
    for (let unused = 0; unused < 4; unused++) {
      const initial = stateOf([removal])
      const behind = {
        ...initial,
        installNonces: new Map(initial.installNonces)
      }
      behind.installNonces.set(keyOf(removal, unused), 0n)
      expect(
        selectSliceWalletAccountTargetRemoved({
          chains: [
            { chainId: 1, state: stateOf([removal]) },
            { chainId: 10, state: behind }
          ],
          removed: [removal]
        })
      ).toEqual({ removed: [removal] })
    }
  })

  test("never drops the version being recorded when the list is full", () => {
    const removed = many(17)
    const chains = [
      { chainId: 1, state: stateOf(removed, { deployed: false }) }
    ]
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains,
        removed,
        retainingVersion: 1
      })
    ).toEqual({ removed: [removed[0], ...removed.slice(2)] })
    const allNew = removed.map((item) => ({
      ...item,

      version: 18
    }))
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [{ chainId: 1, state: stateOf(allNew) }],
        removed: allNew,
        retainingVersion: 18
      })
    ).toEqual({ heldBy: [] })
  })

  const many = (count: number, from = 1) =>
    Array.from({ length: count }, (_, index) => entry(from + index, index + 1))

  test("allows a seventeenth removal when only a chain without the account retains older entries", () => {
    const chainsFor = (removed: readonly Entry[]) => [
      { chainId: 1, state: stateOf(removed) },
      { chainId: 10, state: stateOf(removed, { deployed: false }) }
    ]
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: chainsFor(many(17)),
        removed: many(17),
        retainingVersion: 17
      })
    ).toEqual({ removed: many(17).slice(1) })
    // Prune by version even when the list arrives in another order.
    const shuffled = [entry(99, 18), ...many(17).reverse()]
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: chainsFor(shuffled),
        removed: shuffled,
        retainingVersion: 1
      })
    ).toEqual({
      removed: shuffled.filter(({ version }) => version !== 2 && version !== 3)
    })
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: chainsFor(many(16)),
        removed: many(16)
      })
    ).toEqual({ removed: many(16) })
  })

  test("refuse a removal while chains that have the account hold the list full", () => {
    const removed = many(17)
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [
          { chainId: 1, state: stateOf(removed) },
          { chainId: 10, state: stateOf(removed, { spent: [] }) },
          { chainId: 8453, state: null }
        ],
        removed
      })
    ).toEqual({ heldBy: [10, 8453] })
    // Entries a chain with the account needs are never the ones dropped.
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [
          { chainId: 1, state: stateOf(removed) },
          {
            chainId: 10,
            state: stateOf(removed, { spent: removed.slice(0, 16) })
          },
          { chainId: 8453, state: stateOf(removed, { deployed: false }) }
        ],
        removed
      })
    ).toEqual({ removed: removed.slice(1) })
  })
})
