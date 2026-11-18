import { describe, expect, test } from "bun:test"
import {
  type Address,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  toHex
} from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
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
  serializeSliceWalletAccountTarget,
  serializeSliceWalletAccountTargetProof,
  sliceWalletAccountTargetRemovedLimit,
  verifySliceWalletAccountTargetProof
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
  getSliceWalletDevicePermissionData
} from "./protocol/devicePermission"
import {
  encodeKernelEnableSignature,
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionSignature,
  getKernelChainAgnosticUserOperationHash,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  kernelAccountAbi,
  kernelEntryPoint
} from "./protocol/kernel"
import { createRecoveryPermission } from "./protocol/recovery"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetProof,
  SliceWalletAccountTargetUserOperation
} from "./protocol/types/accountTarget"
import { getSliceWalletRootOperationApprovalHash } from "./protocol/weightedRoot"
import { signTestPasskeyApproval } from "./test/passkeyApproval"

const idOrigin = "https://id.slice.so"
/** The account, root and lists of the vectors shared with the contract tests. */
const account = "0x2222222222222222222222222222222222222222" as const
const root = {
  credentialIdHash: `0x${"aa".repeat(32)}`,
  publicKey: `0x04${"00".repeat(31)}03${"00".repeat(31)}04`
} as const
const recoveryGuardians = {
  guardians: [
    { address: "0x5555555555555555555555555555555555555555", weight: 1 },
    { address: "0x4444444444444444444444444444444444444444", weight: 2 }
  ],
  threshold: 2
} as const
const recovery = {
  permissionId: createRecoveryPermission({ recoveryGuardians }).id,
  recoveryGuardians
}
const bare: SliceWalletAccountTarget = {
  account,
  recovery: null,
  removed: [],
  root,
  rootSalt: `0x${"00".repeat(32)}`,
  version: 1
}
/** As a writer may list it: no list in its canonical order. */
const full: SliceWalletAccountTarget = {
  account,
  recovery,
  removed: [
    { credentialIdHash: `0x${"12".repeat(32)}`, version: 6 },
    { credentialIdHash: `0x${"11".repeat(32)}`, version: 3 },
    { credentialIdHash: `0x${"0f".repeat(32)}`, version: 5 }
  ],
  root,
  rootSalt: `0x${"5a".repeat(32)}`,
  version: 7
}
const bareHash =
  "0xc6f052c0b7635f0463b53c78f195d90ff4b412860a62406d475e797656ae7eff"
const fullHash =
  "0x1cf6cd808ac067551133643897fe62ba73df3817dfdd1b32fc7963aced5bc079"

describe("an account's target", () => {
  test("hashes as the contract tests hash it", () => {
    expect(recovery.permissionId).toBe("0xda0d3af5")
    expect(hashSliceWalletAccountTarget(bare)).toBe(bareHash)
    expect(hashSliceWalletAccountTarget(full)).toBe(fullHash)
    // The root's salt is part of what a target names.
    expect(
      hashSliceWalletAccountTarget({ ...bare, rootSalt: full.rootSalt })
    ).not.toBe(bareHash)
  })

  test("refuses a root salt that isn't 32 bytes", () => {
    for (const rootSalt of ["0x1234", undefined])
      expect(() =>
        parseSliceWalletAccountTarget({ ...bare, rootSalt })
      ).toThrow("root salt")
  })

  test("refuses a nullable approval index", () => {
    expect(() =>
      parseSliceWalletAccountTarget({
        ...bare,
        removed: [
          {
            approvalIndex: null,
            credentialIdHash: `0x${"11".repeat(32)}`,
            version: 1
          }
        ]
      })
    ).toThrow("is not an object of")
  })

  test("has one canonical form, whatever order and case it is given in", () => {
    const canonical = parseSliceWalletAccountTarget(full)
    expect(canonical).toEqual({
      account,
      recovery: {
        permissionId: "0xda0d3af5",
        recoveryGuardians: {
          guardians: [
            {
              address: "0x4444444444444444444444444444444444444444",
              weight: 2
            },
            {
              address: "0x5555555555555555555555555555555555555555",
              weight: 1
            }
          ],
          threshold: 2
        }
      },
      removed: [
        {
          credentialIdHash: `0x${"0f".repeat(32)}`,
          version: 5
        },
        {
          credentialIdHash: `0x${"11".repeat(32)}`,
          version: 3
        },
        {
          credentialIdHash: `0x${"12".repeat(32)}`,
          version: 6
        }
      ],
      root,
      rootSalt: `0x${"5a".repeat(32)}`,
      version: 7
    })
    // Plain JSON, and the same target after a round trip or in upper case.
    const stored = JSON.parse(
      JSON.stringify(serializeSliceWalletAccountTarget(full))
    )
    expect(parseSliceWalletAccountTarget(stored)).toEqual(canonical)
    expect(
      hashSliceWalletAccountTarget({
        ...full,
        account: account.toUpperCase().replace("0X", "0x") as Address,
        root: {
          credentialIdHash: root.credentialIdHash
            .toUpperCase()
            .replace("0X", "0x") as Hex,
          publicKey: root.publicKey
        }
      })
    ).toBe(fullHash)
    const lower = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"
    expect(
      parseSliceWalletAccountTarget({ ...bare, account: lower }).account
    ).toBe("0xABcdEFABcdEFabcdEfAbCdefabcdeFABcDEFabCD")
  })

  test("names its version, account, root, recovery and each list in its hash", () => {
    const other = `0x04${"00".repeat(31)}05${"00".repeat(31)}06` as const
    const hashes = [
      full,
      { ...full, version: 8 },
      { ...full, account: "0x3333333333333333333333333333333333333333" },
      { ...full, root: { ...root, publicKey: other } },
      { ...full, root: { ...root, credentialIdHash: `0x${"ab".repeat(32)}` } },
      { ...full, recovery: null },
      { ...full, removed: full.removed.slice(1) },
      {
        ...full,
        removed: [{ ...full.removed[0], version: 7 }, ...full.removed.slice(1)]
      }
    ].map((target) =>
      hashSliceWalletAccountTarget(target as SliceWalletAccountTarget)
    )
    expect(new Set(hashes).size).toBe(hashes.length)
  })

  test("refuses anything that is not one, and every bound", () => {
    const refuses = (target: unknown, message: string) =>
      expect(() => parseSliceWalletAccountTarget(target)).toThrow(message)
    refuses(null, "not an object")
    refuses([], "not an object")
    refuses({ ...bare, devices: [] }, "not an object of")
    refuses({ account, root, version: 1 }, "not an object of")
    refuses({ ...bare, account: "0x1234" }, "not an address")
    for (const version of [0, -1, 1.5, "1", 2 ** 53, Number.NaN])
      refuses({ ...bare, version }, "version")
    refuses({ ...bare, root: { ...root, extra: 1 } }, "root is not an object")
    refuses(
      { ...bare, root: { ...root, credentialIdHash: "0x1234" } },
      "not 32 bytes"
    )
    refuses(
      { ...bare, root: { ...root, publicKey: `0x02${"00".repeat(64)}` } },
      "uncompressed P-256"
    )
    refuses(
      { ...bare, root: { ...root, publicKey: `0x04${"00".repeat(63)}` } },
      "not 65 bytes"
    )
    // A recovery: its guardians in the SDK's form, its id one of their setups.
    refuses({ ...full, recovery: { ...recovery, extra: 1 } }, "recovery")
    refuses(
      { ...full, recovery: { ...recovery, permissionId: "0x12345678" } },
      "no setup of its guardians"
    )
    refuses(
      {
        ...full,
        recovery: {
          ...recovery,
          recoveryGuardians: { guardians: [], threshold: 1 }
        }
      },
      "between 1 and 16 guardians"
    )
    // A stop is no part of the target: a list of stopped requests is
    // another key, refused like any other.
    refuses({ ...full, stopped: [] }, "is not an object of")
    refuses(
      {
        ...full,
        stopped: [{ permissionId: recovery.permissionId, requestKey: 1 }]
      },
      "is not an object of"
    )
    // Removed passkeys: at most sixteen, an approval once, never from later.
    const removals = (count: number) =>
      Array.from({ length: count }, (_, index) => ({
        credentialIdHash: toHex(index + 1, { size: 32 }),
        version: 1
      }))
    expect(
      parseSliceWalletAccountTarget({
        ...bare,
        removed: removals(sliceWalletAccountTargetRemovedLimit)
      }).removed
    ).toHaveLength(16)
    refuses({ ...bare, removed: removals(17) }, "at most 16")
    refuses(
      { ...bare, removed: [{ ...removals(1)[0], version: 2 }] },
      "removed by a later target"
    )
    refuses(
      { ...bare, removed: [{ ...removals(1)[0], version: 0 }] },
      "version"
    )
    for (const approvalIndex of [null, 0, 3, 4])
      refuses(
        { ...bare, removed: [{ ...removals(1)[0], approvalIndex }] },
        "is not an object of"
      )
    refuses(
      { ...bare, removed: [removals(1)[0], removals(1)[0]] },
      "same passkey twice"
    )
    refuses(
      { ...bare, removed: [{ ...removals(1)[0], publicKey: root.publicKey }] },
      "not an object of"
    )
    // A duplicate credential is refused even with another removal version.
    refuses(
      {
        ...full,
        removed: [full.removed[0], { ...full.removed[0], version: 1 }]
      },
      "same passkey twice"
    )
  })
})

describe("a target's markers", () => {
  test("are the keys and calls the contract tests write", () => {
    expect(toHex(sliceWalletAccountTargetVersionKey, { size: 24 })).toBe(
      "0x020000000000000000000000000000000000000000000000"
    )
    expect(toHex(getSliceWalletAccountTargetKey(bareHash), { size: 24 })).toBe(
      "0x03c6f052c0b7635f0463b53c78f195d90ff4b412860a6240"
    )
    expect(toHex(getSliceWalletAccountTargetKey(fullHash), { size: 24 })).toBe(
      "0x031cf6cd808ac067551133643897fe62ba73df3817dfdd1b"
    )
    expect(
      buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: bareHash,
        version: 1
      })
    ).toEqual([
      {
        data: "0x7adc576e00000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
        to: account,
        value: 0n
      },
      {
        data: "0x7adc576e000000000000000003c6f052c0b7635f0463b53c78f195d90ff4b412860a62400000000000000000000000000000000000000000000000000000000000000001",
        to: account,
        value: 0n
      }
    ])
    expect(
      buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: fullHash,
        version: 7
      }).map(({ data }) => data)
    ).toEqual([
      "0x7adc576e00000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007",
      "0x7adc576e0000000000000000031cf6cd808ac067551133643897fe62ba73df3817dfdd1b0000000000000000000000000000000000000000000000000000000000000001"
    ])
    expect(() => getSliceWalletAccountTargetKey("0x1234")).toThrow("32 bytes")
    expect(() =>
      buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: bareHash,
        version: 0
      })
    ).toThrow("version")
  })

  test("tell each kind of install-nonce key by its first byte", () => {
    expect(readSliceWalletInstallNonceKey(0n)).toEqual({ kind: "grants" })
    expect(
      readSliceWalletInstallNonceKey(sliceWalletAccountTargetVersionKey)
    ).toEqual({ kind: "targetVersion" })
    expect(
      readSliceWalletInstallNonceKey(getSliceWalletAccountTargetKey(fullHash))
    ).toEqual({ kind: "target" })
    expect(
      readSliceWalletInstallNonceKey(
        getSliceWalletDeviceInstallNonceKey({
          approvalIndex: 3,
          permissionId: "0xf2fd7058"
        })
      )
    ).toEqual({
      approvalIndex: 3,
      kind: "deviceApproval",
      permissionId: "0xf2fd7058"
    })
    for (const key of [
      // Another first byte, a version key with anything after it, a device
      // key with a byte between its id and its index, and no key at all.
      1n,
      4n << 184n,
      0xffn << 184n,
      sliceWalletAccountTargetVersionKey | 1n,
      getSliceWalletDeviceInstallNonceKey({ permissionId: "0xf2fd7058" }) |
        (1n << 32n),
      -1n,
      1n << 192n
    ])
      expect(readSliceWalletInstallNonceKey(key)).toBeNull()
  })

  const change = {
    data: encodeKernelInstallPackagesCall(
      getKernelPermissionInstalls(
        getSliceWalletDevicePermissionData({
          credentialIdHash: `0x${"c1".repeat(32)}`,
          publicKey: root.publicKey
        })
      )
    ),
    to: account,
    value: 0n
  } as const
  const markers = buildSliceWalletAccountTargetMarkerCalls({
    account,
    targetHash: fullHash,
    version: 7
  })
  const read = (calls: readonly { data: Hex; to: Address; value: bigint }[]) =>
    readSliceWalletAccountTargetMarkers({
      account,
      callData: encodeKernelCalls(calls)
    })

  test("are read from the end of a change's batch", () => {
    const expected = {
      targetKey: getSliceWalletAccountTargetKey(fullHash),
      version: 7
    }
    expect(read([change, ...markers])).toEqual(expected)
    // The markers alone: a chain already in the target's settings.
    expect(read([...markers])).toEqual(expected)
    expect(
      readSliceWalletAccountTargetMarkers({
        account,
        callData: encodeKernelCalls([change, ...markers])
          .toUpperCase()
          .replace("0X", "0x") as Hex
      })
    ).toEqual(expected)
  })

  test("are nothing anywhere else, or in any other shape", () => {
    const [version, target] = markers
    const setNonce = (key: bigint, sequence: bigint) => ({
      data: encodeFunctionData({
        abi: kernelAccountAbi,
        args: [key, sequence],
        functionName: "setNonce"
      }),
      to: account as Address,
      value: 0n
    })
    const targetKey = getSliceWalletAccountTargetKey(fullHash)
    for (const calls of [
      // Not last, in the other order, one missing, or a single call.
      [...markers, change],
      [change, target, version],
      [change, version],
      [change, target],
      [version],
      // To another address, or with value.
      [
        change,
        { ...version, to: root.publicKey.slice(0, 42) as Address },
        target
      ],
      [change, version, { ...target, value: 1n }],
      // The version at 0, the target's key at anything but 1, another key.
      [change, setNonce(sliceWalletAccountTargetVersionKey, 0n), target],
      [change, version, setNonce(targetKey, 2n)],
      [change, version, setNonce(0n, 1n)],
      [change, setNonce(sliceWalletAccountTargetVersionKey | 1n, 7n), target],
      // A second target, or a second version, in the same batch.
      [setNonce(getSliceWalletAccountTargetKey(bareHash), 1n), version, target],
      [setNonce(sliceWalletAccountTargetVersionKey, 6n), version, target],
      // A marker with bytes after its arguments.
      [change, version, { ...target, data: `${target.data}00` as Hex }]
    ])
      expect(read(calls)).toBeNull()
    expect(
      readSliceWalletAccountTargetMarkers({ account, callData: "0x1234" })
    ).toBeNull()
    // The account's own setNonce, sent directly and not through execute.
    expect(
      readSliceWalletAccountTargetMarkers({ account, callData: target.data })
    ).toBeNull()
    // Another account's batch.
    expect(
      readSliceWalletAccountTargetMarkers({
        account: "0x3333333333333333333333333333333333333333",
        callData: encodeKernelCalls([change, ...markers])
      })
    ).toBeNull()
    // The same batch in an encoding Kernel would read but the SDK never writes.
    const executions = encodeAbiParameters(
      [
        {
          components: [
            { name: "to", type: "address" },
            { name: "value", type: "uint256" },
            { name: "data", type: "bytes" }
          ],
          type: "tuple[]"
        }
      ],
      [[change, ...markers]]
    )
    expect(
      readSliceWalletAccountTargetMarkers({
        account,
        callData: encodeFunctionData({
          abi: kernelAccountAbi,
          args: [
            "0x0100000000000000000000000000000000000000000000000000000000000000",
            `${executions}${"00".repeat(32)}`
          ],
          functionName: "execute"
        })
      })
    ).toBeNull()
  })
})

describe("a target's proof", async () => {
  const rootKey = await generateSliceWalletP256KeyPair()
  const deviceKey = await generateSliceWalletP256KeyPair()
  const signerRoot = {
    configuration: `0x${"c0".repeat(32)}`,
    credentialIdHash: `0x${"a1".repeat(32)}`,
    kind: "root",
    publicKey: rootKey.publicKeyHex
  } as const
  const signerDevice = {
    credentialIdHash: `0x${"d1".repeat(32)}`,
    kind: "device",
    publicKey: deviceKey.publicKeyHex
  } as const
  const devicePermission = getSliceWalletDevicePermissionData(signerDevice)
  const target: SliceWalletAccountTarget = {
    ...full,
    root: {
      credentialIdHash: signerRoot.credentialIdHash,
      publicKey: signerRoot.publicKey
    }
  }
  const targetHash = hashSliceWalletAccountTarget(target)
  const callDataOf = (of: SliceWalletAccountTarget = target) =>
    encodeKernelCalls([
      {
        data: encodeKernelInstallPackagesCall(
          getKernelPermissionInstalls(devicePermission)
        ),
        to: account,
        value: 0n
      },
      ...buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: hashSliceWalletAccountTarget(of),
        version: of.version
      })
    ])
  const operation = (
    nonce: bigint,
    overrides: Partial<SliceWalletAccountTargetUserOperation> = {}
  ): SliceWalletAccountTargetUserOperation => ({
    callData: callDataOf(),
    callGasLimit: 700_000n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 1_000_000n,
    nonce,
    preVerificationGas: 150_000n,
    sender: account,
    signature: "0x",
    verificationGasLimit: 3_000_000n,
    ...overrides
  })
  const assert = (key: CryptoKey, challenge: Hex, origin = idOrigin) =>
    encodeSliceWalletSyntheticWebAuthnSignature({
      chainId: 8453,
      challenge,
      key,
      origin,
      rpId: new URL(origin).hostname
    })
  const hashOf = (
    userOperation: SliceWalletAccountTargetUserOperation,
    chainId: number | null
  ) =>
    chainId === null
      ? getKernelChainAgnosticUserOperationHash({
          entryPointAddress: kernelEntryPoint.address,
          userOperation
        })
      : getUserOperationHash({
          chainId,
          entryPointAddress: kernelEntryPoint.address,
          entryPointVersion: "0.9",
          userOperation
        })
  /** The root's packed approval of an operation under its configuration. */
  const rootApproval = (
    unsigned: SliceWalletAccountTargetUserOperation,
    chainId: number | null,
    origin = idOrigin,
    configuration: Hex = signerRoot.configuration
  ) =>
    signTestPasskeyApproval({
      challenge: getSliceWalletRootOperationApprovalHash({
        chainId: chainId ?? 0,
        configuration,
        replayable: chainId === null,
        userOperationHash: hashOf(unsigned, chainId),
        validator: sliceWalletKernelAddresses.weightedValidator
      }),
      key: rootKey.privateKey,
      origin,
      publicKey: rootKey.publicKeyHex
    })
  const asDevice = (signerSignature: Hex) =>
    encodeKernelPermissionSignature({
      policySignatures: ["0x"],
      signerSignature
    })
  const proofOf = async ({
    chainId,
    key,
    signer,
    unsigned,
    wrap = (assertion: Hex) => assertion
  }: {
    chainId: number | null
    key: CryptoKey
    signer: SliceWalletAccountTargetProof["signer"]
    unsigned: SliceWalletAccountTargetUserOperation
    wrap?: (assertion: Hex) => Hex
  }) =>
    buildSliceWalletAccountTargetProof({
      chainId,
      signer,
      userOperation: {
        ...unsigned,
        signature:
          signer.kind === "root"
            ? await rootApproval(unsigned, chainId)
            : wrap(await assert(key, hashOf(unsigned, chainId)))
      }
    })
  const verifies = (
    proof: SliceWalletAccountTargetProof,
    of: SliceWalletAccountTarget = target
  ) => verifySliceWalletAccountTargetProof({ idOrigin, proof, target: of })

  const rootReplayable = await proofOf({
    chainId: null,
    key: rootKey.privateKey,
    signer: signerRoot,
    unsigned: operation(getKernelReplayableRootNonceKey() << 64n)
  })
  const rootBound = await proofOf({
    chainId: 8453,
    key: rootKey.privateKey,
    signer: signerRoot,
    unsigned: operation(5n)
  })
  const deviceReplayable = await proofOf({
    chainId: null,
    key: deviceKey.privateKey,
    signer: signerDevice,
    unsigned: operation(
      (getKernelPermissionNonceKey({
        permissionId: devicePermission.id,
        replayable: true
      }) <<
        64n) |
        2n
    ),
    wrap: asDevice
  })
  const deviceBound = await proofOf({
    chainId: 10,
    key: deviceKey.privateKey,
    signer: signerDevice,
    unsigned: operation(
      getKernelPermissionNonceKey({ permissionId: devicePermission.id }) << 64n
    ),
    wrap: asDevice
  })
  const enablingNonce =
    getKernelPermissionNonceKey({
      enable: true,
      enableReplayable: true,
      permissionId: devicePermission.id
    }) << 64n
  const envelope = (
    assertion: Hex,
    permission = devicePermission,
    installKey = getSliceWalletDeviceInstallNonceKey({
      permissionId: permission.id
    })
  ) =>
    encodeKernelEnableSignature({
      // The root's approval: Kernel's to check, not the proof's.
      enableSignature: "0xa11ce0",
      installNonce: installKey << 64n,
      packages: getKernelPermissionInstalls(permission),
      userOperationSignature: asDevice(assertion)
    })
  /** A device's first operation: it deploys the account and a paymaster pays. */
  const enablingOperation = operation(enablingNonce, {
    factory: "0x3000000000000000000000000000000000000003",
    factoryData: "0x1234abcd",
    paymaster: "0x4000000000000000000000000000000000000004",
    paymasterData: "0xfeed",
    paymasterPostOpGasLimit: 30_000n,
    paymasterVerificationGasLimit: 60_000n
  })
  const enabling = await proofOf({
    chainId: 31_337,
    key: deviceKey.privateKey,
    signer: signerDevice,
    unsigned: enablingOperation,
    wrap: envelope
  })

  test("shows who signed the target, for each way a change is signed", () => {
    for (const proof of [
      rootReplayable,
      rootBound,
      deviceReplayable,
      deviceBound,
      enabling
    ])
      expect(verifies(proof)).toBe(true)
    expect(rootReplayable.chainId).toBeNull()
    expect(enabling.userOperation.factory).toBe(
      "0x3000000000000000000000000000000000000003"
    )
  })

  test("is plain JSON, read back to the same proof", () => {
    for (const proof of [rootReplayable, enabling]) {
      const stored = JSON.parse(
        JSON.stringify(serializeSliceWalletAccountTargetProof(proof))
      )
      const read = parseSliceWalletAccountTargetProof(stored)
      expect(read).toEqual(proof)
      expect(verifies(read)).toBe(true)
    }
    expect(serializeSliceWalletAccountTargetProof(rootBound)).toEqual({
      chainId: 8453,
      signer: signerRoot,
      userOperation: {
        callData: rootBound.userOperation.callData,
        callGasLimit: "0xaae60",
        maxFeePerGas: "0x77359400",
        maxPriorityFeePerGas: "0xf4240",
        nonce: "0x5",
        preVerificationGas: "0x249f0",
        sender: account,
        signature: rootBound.userOperation.signature,
        verificationGasLimit: "0x2dc6c0"
      }
    })
    expect(
      Object.keys(
        serializeSliceWalletAccountTargetProof(enabling).userOperation
      )
    ).toHaveLength(15)
  })

  test("serves one target: its version, its hash and its account", () => {
    expect(verifies(rootReplayable, { ...target, version: 8 })).toBe(false)
    expect(
      verifies(rootReplayable, { ...target, removed: target.removed.slice(1) })
    ).toBe(false)
    expect(verifies(rootReplayable, { ...target, recovery: null })).toBe(false)
    expect(
      verifies(rootReplayable, {
        ...target,
        account: "0x3333333333333333333333333333333333333333"
      })
    ).toBe(false)
    // A target that is not one proves nothing, and throws nothing.
    expect(verifies(rootReplayable, { ...target, version: 0 })).toBe(false)
    // An operation whose batch does not end with the markers.
    const unmarked = operation(getKernelReplayableRootNonceKey() << 64n, {
      callData: encodeKernelCalls([
        { data: "0x", to: account, value: 0n },
        { data: "0x", to: account, value: 0n }
      ])
    })
    expect(targetHash).toBe(hashSliceWalletAccountTarget(target))
    return proofOf({
      chainId: null,
      key: rootKey.privateKey,
      signer: signerRoot,
      unsigned: unmarked
    }).then((proof) => expect(verifies(proof)).toBe(false))
  })

  test("is refused when anything its hash covers changed", () => {
    const changed = (
      proof: SliceWalletAccountTargetProof,
      userOperation: Partial<SliceWalletAccountTargetUserOperation>
    ) =>
      verifies({
        ...proof,
        userOperation: { ...proof.userOperation, ...userOperation }
      })
    for (const proof of [rootReplayable, rootBound, enabling]) {
      expect(changed(proof, { callGasLimit: 700_001n })).toBe(false)
      expect(changed(proof, { maxFeePerGas: 1n })).toBe(false)
      expect(changed(proof, { nonce: proof.userOperation.nonce + 1n })).toBe(
        false
      )
    }
    // A deployment or a paymaster the device did not sign.
    expect(changed(enabling, { factoryData: "0x1234abce" })).toBe(false)
    expect(changed(enabling, { paymasterData: "0xfeee" })).toBe(false)
    expect(changed(enabling, { paymasterPostOpGasLimit: 30_001n })).toBe(false)
    const { factory, factoryData, ...undeploying } = enabling.userOperation
    expect(factory === undefined || factoryData === undefined).toBe(false)
    expect(verifies({ ...enabling, userOperation: undeploying })).toBe(false)
    // A chain-bound signature is its chain's, and no replayable one.
    expect(verifies({ ...rootBound, chainId: 10 })).toBe(false)
    expect(verifies({ ...rootBound, chainId: null })).toBe(false)
    expect(verifies({ ...enabling, chainId: 8453 })).toBe(false)
    expect(verifies({ ...rootReplayable, chainId: 8453 })).toBe(false)
    expect(verifies({ ...deviceReplayable, chainId: 8453 })).toBe(false)
  })

  test("is refused for another signer, or another way of signing", async () => {
    const stranger = await generateSliceWalletP256KeyPair()
    // Another key behind the same name.
    expect(
      verifies({
        ...rootReplayable,
        signer: { ...signerRoot, publicKey: stranger.publicKeyHex }
      })
    ).toBe(false)
    expect(
      verifies({
        ...deviceBound,
        signer: { ...signerDevice, publicKey: stranger.publicKeyHex }
      })
    ).toBe(false)
    // A device under another credential: its permission is not the nonce's.
    expect(
      verifies({
        ...deviceBound,
        signer: { ...signerDevice, credentialIdHash: `0x${"d2".repeat(32)}` }
      })
    ).toBe(false)
    expect(
      verifies({
        ...enabling,
        signer: { ...signerDevice, credentialIdHash: `0x${"d2".repeat(32)}` }
      })
    ).toBe(false)
    // A root's signature named a device's, and a device's a root's.
    expect(
      verifies({ ...rootBound, signer: { ...signerRoot, kind: "device" } })
    ).toBe(false)
    expect(
      verifies({
        ...deviceBound,
        signer: {
          ...signerDevice,
          configuration: signerRoot.configuration,
          kind: "root"
        }
      })
    ).toBe(false)
    // The root's approval named under another configuration.
    expect(
      verifies({
        ...rootReplayable,
        signer: { ...signerRoot, configuration: `0x${"c1".repeat(32)}` }
      })
    ).toBe(false)
    // The right passkey at another origin.
    const unsigned = operation(getKernelReplayableRootNonceKey() << 64n)
    expect(
      verifies(
        buildSliceWalletAccountTargetProof({
          chainId: null,
          signer: signerRoot,
          userOperation: {
            ...unsigned,
            signature: await rootApproval(
              unsigned,
              null,
              "https://evil.example"
            )
          }
        })
      )
    ).toBe(false)
    // Nonces that name another validation: an enable mode Slice never
    // sends, a validator, a non-canonical root key.
    for (const nonce of [
      getKernelPermissionNonceKey({
        enable: true,
        permissionId: devicePermission.id
      }) << 64n,
      getKernelPermissionNonceKey({
        enable: true,
        enableReplayable: true,
        permissionId: devicePermission.id,
        replayable: true
      }) << 64n,
      (1n << 240n) | 1n,
      1n << 100n
    ]) {
      const other = operation(nonce)
      for (const [signer, key] of [
        [signerRoot, rootKey.privateKey],
        [signerDevice, deviceKey.privateKey]
      ] as const)
        for (const chainId of [null, 8453])
          expect(
            verifies(
              buildSliceWalletAccountTargetProof({
                chainId,
                signer,
                userOperation: {
                  ...other,
                  signature:
                    signer.kind === "root"
                      ? await rootApproval(other, chainId)
                      : asDevice(await assert(key, hashOf(other, chainId)))
                }
              })
            )
          ).toBe(false)
    }
    // An enabling operation that installs another passkey than its signer.
    const otherPermission = getSliceWalletDevicePermissionData({
      credentialIdHash: signerDevice.credentialIdHash,
      publicKey: stranger.publicKeyHex
    })
    expect(
      verifies(
        buildSliceWalletAccountTargetProof({
          chainId: 31_337,
          signer: signerDevice,
          userOperation: {
            ...enablingOperation,
            signature: envelope(
              await assert(
                deviceKey.privateKey,
                hashOf(enablingOperation, 31_337)
              ),
              otherPermission
            )
          }
        })
      )
    ).toBe(false)
    // A device's signature with a second policy slot.
    expect(
      verifies(
        buildSliceWalletAccountTargetProof({
          chainId: 10,
          signer: signerDevice,
          userOperation: {
            ...deviceBound.userOperation,
            signature: encodeKernelPermissionSignature({
              policySignatures: ["0x", "0x"],
              signerSignature: await assert(
                deviceKey.privateKey,
                hashOf({ ...deviceBound.userOperation, signature: "0x" }, 10)
              )
            })
          }
        })
      )
    ).toBe(false)
  })

  test("is read from JSON in one shape only", () => {
    const stored = () =>
      JSON.parse(
        JSON.stringify(serializeSliceWalletAccountTargetProof(enabling))
      )
    const refuses = (
      change: (proof: ReturnType<typeof stored>) => void,
      message: string
    ) => {
      const proof = stored()
      change(proof)
      expect(() => parseSliceWalletAccountTargetProof(proof)).toThrow(message)
    }
    expect(() => parseSliceWalletAccountTargetProof(null)).toThrow(
      "not an object"
    )
    refuses((proof) => {
      proof.extra = 1
    }, "not an object of")
    for (const chainId of [0, -1, 1.5, "8453"])
      refuses((proof) => {
        proof.chainId = chainId
      }, "chain id or null")
    refuses((proof) => {
      delete proof.chainId
    }, "not an object of")
    refuses((proof) => {
      proof.signer.kind = "guardian"
    }, "a root or a device")
    refuses((proof) => {
      proof.signer.publicKey = "0x04"
    }, "not 65 bytes")
    refuses((proof) => {
      proof.signer.name = "phone"
    }, "not an object of")
    refuses((proof) => {
      proof.userOperation = []
    }, "not an object")
    refuses((proof) => {
      proof.userOperation.initCode = "0x"
    }, "not an object of")
    refuses((proof) => {
      proof.userOperation.paymasterSignature = "0x12"
    }, "not an object of")
    refuses((proof) => {
      delete proof.userOperation.signature
    }, "not an object of")
    // A deployment or a paymaster comes whole or not at all.
    refuses((proof) => {
      delete proof.userOperation.factoryData
    }, "not an object of")
    refuses((proof) => {
      delete proof.userOperation.paymasterPostOpGasLimit
    }, "not an object of")
    // A replayable operation carries neither.
    refuses((proof) => {
      proof.chainId = null
    }, "deploys and is paid by nothing")
    // Quantities in their one spelling, within their fields.
    for (const nonce of ["5", "0x05", "0X5", 5, "0x", `0x1${"0".repeat(64)}`])
      refuses(
        (proof) => {
          proof.userOperation.nonce = nonce
        },
        nonce === `0x1${"0".repeat(64)}` ? "too large" : "not a hex quantity"
      )
    refuses((proof) => {
      proof.userOperation.callGasLimit = `0x1${"0".repeat(32)}`
    }, "too large")
    refuses((proof) => {
      proof.userOperation.sender = "0x1234"
    }, "not an address")
    refuses((proof) => {
      proof.userOperation.callData = "0x123"
    }, "not hex")
    for (const [field, bytes] of [
      ["callData", 32_769],
      ["signature", 8_193],
      ["factoryData", 8_193],
      ["paymasterData", 2_049]
    ] as const)
      refuses((proof) => {
        proof.userOperation[field] = `0x${"00".repeat(bytes)}`
      }, "too long")
  })

  test("is not built from an operation it cannot carry", () => {
    for (const field of [
      "authorization",
      "eip7702Auth",
      "initCode",
      "paymasterAndData",
      "paymasterSignature"
    ])
      expect(() =>
        buildSliceWalletAccountTargetProof({
          chainId: 8453,
          signer: signerRoot,
          userOperation: {
            ...rootBound.userOperation,
            [field]: "0x12"
          } as SliceWalletAccountTargetUserOperation
        })
      ).toThrow(`cannot carry an operation's ${field}`)
    // What a bundler's client leaves beside an operation that neither
    // deploys nor is paid for is left out: EntryPoint hashes none of it.
    expect(
      buildSliceWalletAccountTargetProof({
        chainId: 8453,
        signer: { ...signerRoot, name: "main" } as never,
        userOperation: {
          ...rootBound.userOperation,
          factory: undefined,
          factoryData: "0x1234",
          paymaster: null,
          paymasterPostOpGasLimit: 0n,
          paymasterVerificationGasLimit: 0n
        } as never
      })
    ).toEqual(rootBound)
    // A paymaster named without its other fields is hashed with them empty.
    const { paymasterData, paymasterPostOpGasLimit, ...partial } =
      enabling.userOperation
    expect(paymasterData).toBe("0xfeed")
    expect(paymasterPostOpGasLimit).toBe(30_000n)
    expect(
      buildSliceWalletAccountTargetProof({
        chainId: 31_337,
        signer: signerDevice,
        userOperation: partial
      }).userOperation
    ).toMatchObject({ paymasterData: "0x", paymasterPostOpGasLimit: 0n })
  })
})
