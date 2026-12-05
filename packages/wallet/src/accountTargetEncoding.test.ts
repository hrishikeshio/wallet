import { describe, expect, test } from "bun:test"
import {
  type Address,
  concat,
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  keccak256,
  slice,
  toHex
} from "viem"
import { getUserOperationHash } from "viem/account-abstraction"
import { encodeKernelCalls } from "./kernel/execution"
import { generateSliceWalletP256KeyPair } from "./p256"
import {
  buildSliceWalletAccountTargetProof,
  hashSliceWalletAccountTarget,
  parseSliceWalletAccountTarget,
  parseSliceWalletAccountTargetProof,
  serializeSliceWalletAccountTarget,
  serializeSliceWalletAccountTargetProof,
  sliceWalletAccountTargetOwnerLimit,
  sliceWalletAccountTargetRemovedLimit,
  verifySliceWalletAccountTargetProof,
  verifySliceWalletSignedOperation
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
  getKernelChainAgnosticUserOperationHash,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey,
  kernelAccountAbi,
  kernelEntryPoint
} from "./protocol/kernel"
import {
  getSliceWalletOwnerId,
  sliceWalletOwnerVerifiers
} from "./protocol/ownerKey"
import { createRecoveryPermission } from "./protocol/recovery"
import {
  getSliceWalletAccountChangeCopyNonce,
  sliceWalletChainRotationNonceKey
} from "./protocol/rotationNonce"
import { testOwnerKey } from "./protocol/test/testOwnerKey"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetProof,
  SliceWalletAccountTargetSigner,
  SliceWalletAccountTargetUserOperation
} from "./protocol/types/accountTarget"
import {
  encodeSliceWalletRootOperationsSignature,
  getSliceWalletRootOperationsApprovalHash,
  getSliceWalletRootOperationsTree
} from "./protocol/weightedOperations"
import {
  getSliceWalletRootOperationApprovalHash,
  getSliceWalletRootProposalHash
} from "./protocol/weightedRoot"
import { createTestOwner, signTestOwnerApproval } from "./test/testOwner"

const idOrigin = "https://id.slice.so"
/** The account, owners and lists of these vectors. */
const account = "0x2222222222222222222222222222222222222222" as const
/**
 * An owner's key: a passkey's `0x04 ‖ x ‖ y`, then a leanSPHINCS key, each a
 * 32-byte word ending in the byte given.
 */
const ownerKeyOf = (x: string, y: string, leanSphincs: string) =>
  `0x04${"00".repeat(31)}${x}${"00".repeat(31)}${y}${"00".repeat(31)}${leanSphincs}` as const
const root = {
  credentialIdHash: `0x${"aa".repeat(32)}`,
  publicKey: ownerKeyOf("03", "04", "05")
} as const
const second = {
  credentialIdHash: `0x${"bb".repeat(32)}`,
  publicKey: ownerKeyOf("05", "06", "07")
} as const
const keyOf = (byte: string) => ownerKeyOf(byte, byte, byte)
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
  owners: [root],
  recovery: null,
  removed: [],
  version: 1
}
/** As a writer may list it: no list in its canonical order. */
const full: SliceWalletAccountTarget = {
  account,
  owners: [second, root],
  recovery,
  removed: [
    {
      credentialIdHash: `0x${"12".repeat(32)}`,
      publicKey: keyOf("12"),
      version: 6
    },
    {
      credentialIdHash: `0x${"11".repeat(32)}`,
      publicKey: keyOf("11"),
      version: 3
    },
    {
      credentialIdHash: `0x${"0f".repeat(32)}`,
      publicKey: keyOf("0f"),
      version: 5
    }
  ],
  version: 7
}
const bareHash =
  "0xa43083268f65ed7608596ebdc665cbd0415bc32dcb31fcfce205d08256ec309b"
const fullHash =
  "0x2f84dd183cfb548ced6149e2389c02c8a65d6f39feb2cf41a9006d85a34e17fd"

describe("an account's target", () => {
  test("hashes its encoding as written out here", () => {
    // The recovery permission's id for these guardians' first setup, under
    // the modules the manifest pins.
    expect(recovery.permissionId).toBe("0xc177f99e")
    expect(hashSliceWalletAccountTarget(bare)).toBe(bareHash)
    expect(hashSliceWalletAccountTarget(full)).toBe(fullHash)
    // The bare hash, rebuilt from its parts.
    const passkeys = [
      {
        components: [
          { name: "credentialIdHash", type: "bytes32" },
          { name: "publicKey", type: "bytes" }
        ],
        type: "tuple[]"
      }
    ] as const
    expect(
      keccak256(
        encodeAbiParameters(
          [
            { type: "string" },
            { type: "address" },
            { type: "uint64" },
            { type: "bytes32" },
            { type: "bytes32" },
            { type: "bytes32" }
          ],
          [
            "slice-id-account-target-v1",
            account,
            1n,
            keccak256(encodeAbiParameters(passkeys, [[root]])),
            `0x${"00".repeat(32)}`,
            keccak256(
              encodeAbiParameters(
                [
                  {
                    components: [
                      { name: "credentialIdHash", type: "bytes32" },
                      { name: "publicKey", type: "bytes" },
                      { name: "version", type: "uint64" }
                    ],
                    type: "tuple[]"
                  }
                ],
                [[]]
              )
            )
          ]
        )
      )
    ).toBe(bareHash)
    // The full hash, rebuilt from its parts: owners by owner id (root's is
    // the lower), guardians ascending with their weights, removals by
    // credential.
    const removals = [
      {
        components: [
          { name: "credentialIdHash", type: "bytes32" },
          { name: "publicKey", type: "bytes" },
          { name: "version", type: "uint64" }
        ],
        type: "tuple[]"
      }
    ] as const
    expect(
      keccak256(
        encodeAbiParameters(
          [
            { type: "string" },
            { type: "address" },
            { type: "uint64" },
            { type: "bytes32" },
            { type: "bytes32" },
            { type: "bytes32" }
          ],
          [
            "slice-id-account-target-v1",
            account,
            7n,
            keccak256(encodeAbiParameters(passkeys, [[root, second]])),
            keccak256(
              encodeAbiParameters(
                [
                  { type: "bytes4" },
                  { type: "address[]" },
                  { type: "uint24[]" },
                  { type: "uint24" }
                ],
                [
                  recovery.permissionId,
                  [
                    "0x4444444444444444444444444444444444444444",
                    "0x5555555555555555555555555555555555555555"
                  ],
                  [2, 1],
                  2
                ]
              )
            ),
            keccak256(
              encodeAbiParameters(removals, [
                [
                  {
                    credentialIdHash: `0x${"0f".repeat(32)}`,
                    publicKey: keyOf("0f"),
                    version: 5n
                  },
                  {
                    credentialIdHash: `0x${"11".repeat(32)}`,
                    publicKey: keyOf("11"),
                    version: 3n
                  },
                  {
                    credentialIdHash: `0x${"12".repeat(32)}`,
                    publicKey: keyOf("12"),
                    version: 6n
                  }
                ]
              ])
            )
          ]
        )
      )
    ).toBe(fullHash)
  })

  test("has one canonical form, whatever order and case it is given in", () => {
    const canonical = parseSliceWalletAccountTarget(full)
    // Owners in ascending owner id (the low 20 bytes of the keccak of
    // CompositeKeyVerifier ‖ its composite key: threshold 2, two members,
    // P256KeyVerifier ‖ x ‖ y and its leanSPHINCS verifier ‖ key, each after
    // its length), removals in ascending credential.
    const ownerIdOf = (publicKey: Hex) =>
      slice(
        keccak256(
          concat([
            sliceWalletOwnerVerifiers.composite,
            "0x02020054",
            sliceWalletOwnerVerifiers.passkey,
            slice(publicKey, 1, 65),
            "0x0034",
            sliceWalletOwnerVerifiers.leanSphincs,
            slice(publicKey, 65)
          ])
        ),
        12
      )
    expect(ownerIdOf(root.publicKey)).toBe(
      "0x366dc85c10d8195863e6ef5eaf22466924a40f0b"
    )
    expect(getSliceWalletOwnerId(root.publicKey).toLowerCase()).toBe(
      "0x366dc85c10d8195863e6ef5eaf22466924a40f0b"
    )
    expect(ownerIdOf(second.publicKey)).toBe(
      "0x4292109389e9c2d6e2829ddf08f9548d4dd79ec3"
    )
    expect(getSliceWalletOwnerId(second.publicKey).toLowerCase()).toBe(
      "0x4292109389e9c2d6e2829ddf08f9548d4dd79ec3"
    )
    expect(canonical).toEqual({
      account,
      owners: [root, second],
      recovery: {
        permissionId: "0xc177f99e",
        recoveryGuardians: {
          guardians: [
            {
              address: "0x4444444444444444444444444444444444444444",
              weight: 2
            },
            { address: "0x5555555555555555555555555555555555555555", weight: 1 }
          ],
          threshold: 2
        }
      },
      removed: [
        {
          credentialIdHash: `0x${"0f".repeat(32)}`,
          publicKey: keyOf("0f"),
          version: 5
        },
        {
          credentialIdHash: `0x${"11".repeat(32)}`,
          publicKey: keyOf("11"),
          version: 3
        },
        {
          credentialIdHash: `0x${"12".repeat(32)}`,
          publicKey: keyOf("12"),
          version: 6
        }
      ],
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
        owners: [
          {
            credentialIdHash: root.credentialIdHash
              .toUpperCase()
              .replace("0X", "0x") as Hex,
            publicKey: root.publicKey
          },
          second
        ]
      })
    ).toBe(fullHash)
    const lower = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"
    expect(
      parseSliceWalletAccountTarget({ ...bare, account: lower }).account
    ).toBe("0xABcdEFABcdEFabcdEfAbCdefabcdeFABcDEFabCD")
  })

  test("names its version, account, owners, recovery and removals in its hash", () => {
    const other = keyOf("07")
    const hashes = [
      full,
      { ...full, version: 8 },
      { ...full, account: "0x3333333333333333333333333333333333333333" },
      { ...full, owners: [root] },
      { ...full, owners: [root, { ...second, publicKey: other }] },
      {
        ...full,
        owners: [root, { ...second, credentialIdHash: `0x${"ab".repeat(32)}` }]
      },
      { ...full, recovery: null },
      { ...full, removed: full.removed.slice(1) },
      {
        ...full,
        removed: [{ ...full.removed[0], version: 7 }, ...full.removed.slice(1)]
      },
      {
        ...full,
        removed: [
          { ...full.removed[0], publicKey: keyOf("13") },
          ...full.removed.slice(1)
        ]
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
    // What a target named before it named an owner set.
    refuses(
      { ...bare, root, rootSalt: `0x${"00".repeat(32)}` },
      "not an object of"
    )
    refuses({ account, owners: [root], version: 1 }, "not an object of")
    refuses({ ...bare, account: "0x1234" }, "not an address")
    for (const version of [0, -1, 1.5, "1", 2 ** 53, Number.NaN])
      refuses({ ...bare, version }, "version")
    // Owners: one at least, sixteen at most, each a passkey once.
    refuses({ ...bare, owners: [] }, "names an owner")
    refuses({ ...bare, owners: root }, "at most 16")
    const owners = (count: number) =>
      Array.from({ length: count }, (_, index) => ({
        credentialIdHash: toHex(index + 1, { size: 32 }),
        publicKey: keyOf(toHex(index + 1, { size: 1 }).slice(2))
      }))
    expect(
      parseSliceWalletAccountTarget({
        ...bare,
        owners: owners(sliceWalletAccountTargetOwnerLimit)
      }).owners
    ).toHaveLength(16)
    refuses({ ...bare, owners: owners(17) }, "at most 16")
    refuses({ ...bare, owners: [{ ...root, extra: 1 }] }, "not an object of")
    refuses(
      { ...bare, owners: [{ ...root, credentialIdHash: "0x1234" }] },
      "not 32 bytes"
    )
    refuses(
      { ...bare, owners: [{ ...root, publicKey: `0x02${"00".repeat(64)}` }] },
      "uncompressed P-256"
    )
    refuses(
      { ...bare, owners: [{ ...root, publicKey: `0x04${"00".repeat(63)}` }] },
      "not 97 bytes"
    )
    refuses({ ...bare, owners: [root, root] }, "same passkey twice")
    // The same key under another credential, and the same credential
    // with another key.
    refuses(
      {
        ...bare,
        owners: [root, { ...root, credentialIdHash: `0x${"ab".repeat(32)}` }]
      },
      "same passkey twice"
    )
    refuses(
      {
        ...bare,
        owners: [root, { ...second, credentialIdHash: root.credentialIdHash }]
      },
      "same passkey twice"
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
    // A stop is no part of the target.
    refuses({ ...full, stopped: [] }, "is not an object of")
    // Removed passkeys: at most sixteen, each with its key, never from later.
    const removals = (count: number) =>
      owners(count).map((passkey) => ({
        ...passkey,
        credentialIdHash: toHex(0x100 + count + 1, { size: 32 }),
        version: 1
      }))
    const many = Array.from({ length: 17 }, (_, index) => ({
      credentialIdHash: toHex(0x200 + index, { size: 32 }),
      publicKey: keyOf(toHex(0x40 + index, { size: 1 }).slice(2)),
      version: 1
    }))
    expect(
      parseSliceWalletAccountTarget({
        ...bare,
        removed: many.slice(0, sliceWalletAccountTargetRemovedLimit)
      }).removed
    ).toHaveLength(16)
    refuses({ ...bare, removed: many }, "at most 16")
    const [removal] = removals(1)
    if (removal === undefined) throw new Error("Missing removal.")
    refuses(
      { ...bare, removed: [{ ...removal, version: 2 }] },
      "removed by a later target"
    )
    refuses({ ...bare, removed: [{ ...removal, version: 0 }] }, "version")
    refuses(
      {
        ...bare,
        removed: [{ credentialIdHash: removal.credentialIdHash, version: 1 }]
      },
      "not an object of"
    )
    refuses({ ...bare, removed: [removal, removal] }, "same passkey twice")
    // A passkey is never an owner and removed at once.
    refuses(
      { ...bare, removed: [{ ...root, version: 1 }] },
      "same passkey twice"
    )
  })
})

describe("a target's markers", () => {
  test("are the keys and calls written out here", () => {
    expect(toHex(sliceWalletAccountTargetVersionKey, { size: 24 })).toBe(
      "0x020000000000000000000000000000000000000000000000"
    )
    expect(toHex(getSliceWalletAccountTargetKey(bareHash), { size: 24 })).toBe(
      "0x03a43083268f65ed7608596ebdc665cbd0415bc32dcb31fc"
    )
    expect(toHex(getSliceWalletAccountTargetKey(fullHash), { size: 24 })).toBe(
      "0x032f84dd183cfb548ced6149e2389c02c8a65d6f39feb2cf"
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
        data: "0x7adc576e000000000000000003a43083268f65ed7608596ebdc665cbd0415bc32dcb31fc0000000000000000000000000000000000000000000000000000000000000001",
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
      "0x7adc576e0000000000000000032f84dd183cfb548ced6149e2389c02c8a65d6f39feb2cf0000000000000000000000000000000000000000000000000000000000000001"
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
    for (const key of [
      // Another first byte (0x01 included: no key kind of Slice's has it),
      // a version key with anything after it, and no key at all.
      1n,
      1n << 184n,
      (1n << 184n) | 3n,
      4n << 184n,
      0xffn << 184n,
      sliceWalletAccountTargetVersionKey | 1n,
      -1n,
      1n << 192n
    ])
      expect(readSliceWalletInstallNonceKey(key)).toBeNull()
  })

  const change = {
    data: encodeFunctionData({
      abi: [
        {
          inputs: [
            { name: "owner", type: "address" },
            { name: "weight", type: "uint24" }
          ],
          name: "addOwner",
          outputs: [],
          stateMutability: "nonpayable",
          type: "function"
        }
      ],
      args: [getSliceWalletOwnerId(second.publicKey), 1],
      functionName: "addOwner"
    }),
    to: sliceWalletKernelAddresses.weightedValidator,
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
        { ...version, to: second.publicKey.slice(0, 42) as Address },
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
  const owner = await createTestOwner("signer")
  const installHash = `0x${"c0".repeat(32)}` as const
  const signer: SliceWalletAccountTargetSigner = {
    credentialIdHash: `0x${"a1".repeat(32)}`,
    installHash,
    publicKey: owner.publicKey
  }
  const target: SliceWalletAccountTarget = {
    ...full,
    owners: [
      second,
      { credentialIdHash: signer.credentialIdHash, publicKey: signer.publicKey }
    ]
  }
  const targetHash = hashSliceWalletAccountTarget(target)
  const callDataOf = (of: SliceWalletAccountTarget = target) =>
    encodeKernelCalls([
      change,
      ...buildSliceWalletAccountTargetMarkerCalls({
        account,
        targetHash: hashSliceWalletAccountTarget(of),
        version: of.version
      })
    ])
  const change = {
    data: "0x12345678" as Hex,
    to: sliceWalletKernelAddresses.weightedValidator,
    value: 0n
  }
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
  const hashOf = (
    userOperation: SliceWalletAccountTargetUserOperation,
    chainId: number | null
  ) =>
    chainId === null
      ? getKernelChainAgnosticUserOperationHash({
          entryPointAddress: kernelEntryPoint.address,
          userOperation: { ...userOperation, signature: "0x" }
        })
      : getUserOperationHash({
          chainId,
          entryPointAddress: kernelEntryPoint.address,
          entryPointVersion: "0.9",
          userOperation: { ...userOperation, signature: "0x" }
        })
  /** An operation's final hash, what the root checks, under `bound`. */
  const leafOf = (
    unsigned: SliceWalletAccountTargetUserOperation,
    chainId: number | null,
    bound: Hex = installHash
  ) =>
    getSliceWalletRootOperationApprovalHash({
      chainId: chainId ?? 0,
      installHash: bound,
      replayable: chainId === null,
      userOperationHash: hashOf(unsigned, chainId),
      validator: sliceWalletKernelAddresses.weightedValidator
    })
  /** An operation's proposal hash: the proposals' root its one approval names. */
  const proposalOf = (
    unsigned: SliceWalletAccountTargetUserOperation,
    chainId: number | null
  ) => ({
    proof: [],
    root: getSliceWalletRootProposalHash({
      chainId: chainId ?? 0,
      installHash,
      replayable: chainId === null,
      userOperation: unsigned,
      validator: sliceWalletKernelAddresses.weightedValidator
    })
  })
  const approve = (hash: Hex, origin = idOrigin) =>
    signTestOwnerApproval({ hash, origin, owner })
  const proofOf = async (
    chainId: number | null,
    unsigned: SliceWalletAccountTargetUserOperation
  ) =>
    buildSliceWalletAccountTargetProof({
      chainId,
      signer,
      userOperation: {
        ...unsigned,
        signature: await approve(leafOf(unsigned, chainId))
      }
    })
  const verifies = (
    proof: SliceWalletAccountTargetProof,
    of: SliceWalletAccountTarget = target
  ) => verifySliceWalletAccountTargetProof({ idOrigin, proof, target: of })

  /** A catch-up copy: replayable, no fee, at the change's index. */
  const copyOperation = operation(getSliceWalletAccountChangeCopyNonce(7), {
    maxFeePerGas: 0n,
    maxPriorityFeePerGas: 0n
  })
  /** A chain's own operation that deploys the account and a paymaster pays. */
  const ownOperation = operation(sliceWalletChainRotationNonceKey << 64n, {
    factory: "0x3000000000000000000000000000000000000003",
    factoryData: "0x1234abcd",
    paymaster: "0x4000000000000000000000000000000000000004",
    paymasterData: "0xfeed",
    paymasterPostOpGasLimit: 30_000n,
    paymasterVerificationGasLimit: 60_000n
  })
  /** Another chain's own operation, at its own fees. */
  const otherOperation = operation(
    (sliceWalletChainRotationNonceKey << 64n) | 4n,
    {
      maxFeePerGas: 9_000_000n
    }
  )
  const replayable = await proofOf(null, copyOperation)
  const bound = await proofOf(8453, operation(5n))
  /** One approval of the copy and two chains' operations. */
  const tree = getSliceWalletRootOperationsTree([
    leafOf(copyOperation, null),
    leafOf(ownOperation, 31_337),
    leafOf(otherOperation, 10)
  ])
  const approval = await approve(
    getSliceWalletRootOperationsApprovalHash({
      root: tree.root,
      validator: sliceWalletKernelAddresses.weightedValidator
    })
  )
  const several = [
    [null, copyOperation],
    [31_337, ownOperation],
    [10, otherOperation]
  ].map(([chainId, unsigned], index) =>
    buildSliceWalletAccountTargetProof({
      chainId: chainId as number | null,
      signer,
      userOperation: {
        ...(unsigned as SliceWalletAccountTargetUserOperation),
        signature: encodeSliceWalletRootOperationsSignature({
          approvals: approval,
          proof: tree.proofs[index] ?? [],
          proposal: proposalOf(
            unsigned as SliceWalletAccountTargetUserOperation,
            chainId as number | null
          ),
          root: tree.root
        })
      }
    })
  )

  test("shows who signed the target, alone or with one approval of several operations", () => {
    for (const proof of [replayable, bound, ...several])
      expect(verifies(proof)).toBe(true)
    expect(replayable.chainId).toBeNull()
    // Each operation of several carries its own proof to the one root.
    expect(
      several.map(({ userOperation }) => userOperation.signature.slice(0, 68))
    ).toEqual(several.map(() => `0xff${tree.root.slice(2)}`))
    expect(tree.proofs.map((proof) => proof.length)).toEqual([2, 2, 1])
    expect(several[1]?.userOperation.factory).toBe(
      "0x3000000000000000000000000000000000000003"
    )
  })

  test("is plain JSON, read back to the same proof", () => {
    for (const proof of [replayable, ...several]) {
      const stored = JSON.parse(
        JSON.stringify(serializeSliceWalletAccountTargetProof(proof))
      )
      const read = parseSliceWalletAccountTargetProof(stored)
      expect(read).toEqual(proof)
      expect(verifies(read)).toBe(true)
    }
    expect(serializeSliceWalletAccountTargetProof(bound)).toEqual({
      chainId: 8453,
      signer,
      userOperation: {
        callData: bound.userOperation.callData,
        callGasLimit: "0xaae60",
        maxFeePerGas: "0x77359400",
        maxPriorityFeePerGas: "0xf4240",
        nonce: "0x5",
        preVerificationGas: "0x249f0",
        sender: account,
        signature: bound.userOperation.signature,
        verificationGasLimit: "0x2dc6c0"
      }
    })
    expect(
      Object.keys(
        serializeSliceWalletAccountTargetProof(
          several[1] as SliceWalletAccountTargetProof
        ).userOperation
      )
    ).toHaveLength(15)
  })

  test("serves one target: its version, its hash and its account", async () => {
    expect(verifies(replayable, { ...target, version: 8 })).toBe(false)
    expect(
      verifies(replayable, { ...target, removed: target.removed.slice(1) })
    ).toBe(false)
    expect(verifies(replayable, { ...target, recovery: null })).toBe(false)
    expect(verifies(replayable, { ...target, owners: [second] })).toBe(false)
    expect(
      verifies(replayable, {
        ...target,
        account: "0x3333333333333333333333333333333333333333"
      })
    ).toBe(false)
    // A target that is not one proves nothing, and throws nothing.
    expect(verifies(replayable, { ...target, version: 0 })).toBe(false)
    // An operation whose batch does not end with the markers.
    const unmarked = operation(getKernelReplayableRootNonceKey() << 64n, {
      callData: encodeKernelCalls([change, change])
    })
    expect(targetHash).toBe(hashSliceWalletAccountTarget(target))
    expect(verifies(await proofOf(null, unmarked))).toBe(false)
    // The signed operation of a change is its signer's whatever it does.
    expect(
      verifySliceWalletSignedOperation({
        idOrigin,
        operation: await proofOf(null, unmarked)
      })
    ).toBe(true)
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
    for (const proof of [replayable, bound, ...several]) {
      expect(changed(proof, { callGasLimit: 700_001n })).toBe(false)
      expect(changed(proof, { maxFeePerGas: 1n })).toBe(false)
      expect(changed(proof, { nonce: proof.userOperation.nonce + 1n })).toBe(
        false
      )
    }
    const [, own] = several
    if (own === undefined) throw new Error("Missing operation.")
    // A deployment or a paymaster the owner did not sign.
    expect(changed(own, { factoryData: "0x1234abce" })).toBe(false)
    expect(changed(own, { paymasterData: "0xfeee" })).toBe(false)
    expect(changed(own, { paymasterPostOpGasLimit: 30_001n })).toBe(false)
    const { factory, factoryData, ...undeploying } = own.userOperation
    expect(factory === undefined || factoryData === undefined).toBe(false)
    expect(verifies({ ...own, userOperation: undeploying })).toBe(false)
    // A chain-bound signature is its chain's, and no replayable one.
    expect(verifies({ ...bound, chainId: 10 })).toBe(false)
    expect(verifies({ ...bound, chainId: null })).toBe(false)
    expect(verifies({ ...own, chainId: 8453 })).toBe(false)
    expect(verifies({ ...replayable, chainId: 8453 })).toBe(false)
  })

  test("is refused for another signer, another install, another root or another way of signing", async () => {
    const stranger = await generateSliceWalletP256KeyPair()
    // Another key behind the same name.
    for (const proof of [replayable, ...several])
      expect(
        verifies({
          ...proof,
          signer: {
            ...signer,
            publicKey: testOwnerKey(stranger.publicKeyHex, "stranger")
          }
        })
      ).toBe(false)
    // The approval named under another install: after a recovery, every
    // earlier signature is void.
    for (const proof of [replayable, bound, ...several])
      expect(
        verifies({
          ...proof,
          signer: { ...signer, installHash: `0x${"c1".repeat(32)}` }
        })
      ).toBe(false)
    // The right passkey at another origin.
    const unsigned = operation(getKernelReplayableRootNonceKey() << 64n)
    expect(
      verifies(
        buildSliceWalletAccountTargetProof({
          chainId: null,
          signer,
          userOperation: {
            ...unsigned,
            signature: await approve(
              leafOf(unsigned, null),
              "https://evil.example"
            )
          }
        })
      )
    ).toBe(false)
    // A proof that leads elsewhere, an approval of another root, a root
    // the approval signs that no proof reaches, and the leaf approved as
    // if alone under the prefix.
    const [copy, own] = several
    if (copy === undefined || own === undefined)
      throw new Error("Missing operations.")
    const withSignature = (
      proof: SliceWalletAccountTargetProof,
      signature: Hex
    ) =>
      verifies({
        ...proof,
        userOperation: { ...proof.userOperation, signature }
      })
    expect(
      withSignature(
        own,
        encodeSliceWalletRootOperationsSignature({
          approvals: approval,
          proof: tree.proofs[0] ?? [],
          proposal: proposalOf(ownOperation, 31_337),
          root: tree.root
        })
      )
    ).toBe(false)
    // The right proof, under a proposals' root its own proposal hash
    // doesn't reach.
    expect(
      withSignature(
        own,
        encodeSliceWalletRootOperationsSignature({
          approvals: approval,
          proof: tree.proofs[1] ?? [],
          proposal: proposalOf(otherOperation, 10),
          root: tree.root
        })
      )
    ).toBe(false)
    const otherRoot = `0x${"99".repeat(32)}` as const
    expect(
      withSignature(
        own,
        encodeSliceWalletRootOperationsSignature({
          approvals: await approve(
            getSliceWalletRootOperationsApprovalHash({
              root: otherRoot,
              validator: sliceWalletKernelAddresses.weightedValidator
            })
          ),
          proof: tree.proofs[1] ?? [],
          proposal: proposalOf(ownOperation, 31_337),
          root: otherRoot
        })
      )
    ).toBe(false)
    expect(
      withSignature(
        copy,
        encodeSliceWalletRootOperationsSignature({
          approvals: await approve(leafOf(copyOperation, null)),
          proof: [],
          proposal: proposalOf(copyOperation, null),
          root: leafOf(copyOperation, null)
        })
      )
    ).toBe(false)
    // A truncated prefix, and two approvals where one is.
    expect(
      withSignature(copy, copy.userOperation.signature.slice(0, 70) as Hex)
    ).toBe(false)
    expect(
      withSignature(
        copy,
        encodeSliceWalletRootOperationsSignature({
          approvals: `${approval}${approval.slice(2)}`,
          proof: tree.proofs[0] ?? [],
          proposal: proposalOf(copyOperation, null),
          root: tree.root
        })
      )
    ).toBe(false)
    // Nonces that name another validation, or the root in another mode:
    // a permission's, an enable mode Slice never sends, a validator's, and a
    // chain-bound root key signed as replayable.
    for (const [nonce, chainId] of [
      [
        getKernelPermissionNonceKey({ permissionId: "0x0a0b0c0d" }) << 64n,
        8453
      ],
      [
        getKernelPermissionNonceKey({
          permissionId: "0x0a0b0c0d",
          replayable: true
        }) << 64n,
        null
      ],
      [
        getKernelPermissionNonceKey({
          enable: true,
          enableReplayable: true,
          permissionId: "0x0a0b0c0d"
        }) << 64n,
        8453
      ],
      [(1n << 240n) | 1n, 8453],
      [getKernelRootNonceKey(1n) << 64n, null],
      [getKernelReplayableRootNonceKey() << 64n, 8453]
    ] as const) {
      const other = operation(nonce)
      expect(verifies(await proofOf(chainId, other))).toBe(false)
    }
  })

  test("is read from JSON in one shape only", () => {
    const stored = () =>
      JSON.parse(
        JSON.stringify(
          serializeSliceWalletAccountTargetProof(
            several[1] as SliceWalletAccountTargetProof
          )
        )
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
    // A signer is a passkey and the install hash it signed under, no more.
    refuses((proof) => {
      proof.signer.kind = "root"
    }, "not an object of")
    refuses((proof) => {
      delete proof.signer.installHash
    }, "not an object of")
    refuses((proof) => {
      proof.signer.installHash = "0x1234"
    }, "not 32 bytes")
    refuses((proof) => {
      proof.signer.publicKey = "0x04"
    }, "not 97 bytes")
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
      // A signature holds a leanSPHINCS approval: twice a factory's room.
      ["signature", 16_385],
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
          signer,
          userOperation: {
            ...bound.userOperation,
            [field]: "0x12"
          } as SliceWalletAccountTargetUserOperation
        })
      ).toThrow(`cannot carry an operation's ${field}`)
    // What a bundler's client leaves beside an operation that neither
    // deploys nor is paid for is left out: EntryPoint hashes none of it.
    expect(
      buildSliceWalletAccountTargetProof({
        chainId: 8453,
        signer: { ...signer, name: "main" } as never,
        userOperation: {
          ...bound.userOperation,
          factory: undefined,
          factoryData: "0x1234",
          paymaster: null,
          paymasterPostOpGasLimit: 0n,
          paymasterVerificationGasLimit: 0n
        } as never
      })
    ).toEqual(bound)
    // A paymaster named without its other fields is hashed with them empty.
    const { paymasterData, paymasterPostOpGasLimit, ...partial } = (
      several[1] as SliceWalletAccountTargetProof
    ).userOperation
    expect(paymasterData).toBe("0xfeed")
    expect(paymasterPostOpGasLimit).toBe(30_000n)
    expect(
      buildSliceWalletAccountTargetProof({
        chainId: 31_337,
        signer,
        userOperation: partial
      }).userOperation
    ).toMatchObject({ paymasterData: "0x", paymasterPostOpGasLimit: 0n })
  })
})
