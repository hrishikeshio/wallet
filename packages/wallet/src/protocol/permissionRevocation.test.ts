import { describe, expect, test } from "bun:test"
import { decodeFunctionData, type Hex, parseAbi } from "viem"
import { base } from "viem/chains"
import { sliceWalletPermit2Address } from "./constants"
import { kernelAccountAbi } from "./kernel/abi"
import {
  areSliceWalletPermissionRevocationCalls,
  buildSliceWalletPermissionRevocationCalls
} from "./permission"
import {
  createNativeTransferCallRule,
  createPermit2AllowanceCallRules
} from "./policy"
import type { SliceWalletFrameSession } from "./types/frame"
import type { SliceKernelClient } from "./types/kernel"

const account = "0x2222222222222222222222222222222222222222" as const
const recipient = "0x1111111111111111111111111111111111111111" as const

/** A generic session; `byte` tells two permissions of the account apart. */
const sessionFor = (
  byte: string,
  calls: SliceWalletFrameSession["policy"]["calls"] = [
    createNativeTransferCallRule({ recipient })
  ]
) =>
  ({
    account,
    chainId: base.id,
    expiresAt: 2_000_000_000,
    grantKind: "generic",
    permissionId: `0x${byte.repeat(4)}`,
    policy: {
      account,
      calls,
      chainId: base.id,
      feeLimit: { allowance: 10n ** 15n, periodSec: 604_800 },
      grantKind: "generic",
      rateLimit: { count: 1, intervalSec: 60 },
      spendingLimits: [],
      validAfter: 1_999_996_400,
      validUntil: 2_000_000_000,
      version: 1
    },
    publicKey: `0x04${byte.repeat(64)}`,
    signerId: `0x${byte.repeat(20)}`
  }) satisfies SliceWalletFrameSession

/**
 * A deployed account whose install nonce is `installNonce`, with each listed
 * permission's modules installed or not: Kernel's own reads, answered.
 */
const accountState = (installNonce: bigint, installed: boolean) =>
  ({
    getCode: async () => "0x01",
    multicall: async ({ contracts }: { contracts: readonly unknown[] }) => [
      installNonce,
      ...contracts.slice(1).map(() => installed)
    ]
  }) as unknown as SliceKernelClient

const revocationOf = (
  byte: string,
  {
    enableNonce,
    installNonce,
    installed
  }: { enableNonce: bigint; installNonce: bigint; installed: boolean }
) =>
  buildSliceWalletPermissionRevocationCalls({
    account,
    client: accountState(installNonce, installed),
    enableNonce,
    session: sessionFor(byte)
  })

describe("revoking a permission", () => {
  test("uninstalls one installed through its approval, which is then spent", async () => {
    const revocation = await revocationOf("a1", {
      enableNonce: 3n,
      installNonce: 4n,
      installed: true
    })
    expect(revocation).toMatchObject({
      installed: true,
      needsCheckpoint: false,
      revoked: false
    })
    expect(revocation.calls).toEqual(revocation.alternatives.uninstall)
  })

  test("also burns the approval of one the root installed, whose approval is unspent", async () => {
    const revocation = await revocationOf("a2", {
      enableNonce: 0n,
      installNonce: 0n,
      installed: true
    })
    expect(revocation).toMatchObject({
      installed: true,
      needsCheckpoint: true,
      revoked: false
    })
    expect(revocation.calls).toEqual(revocation.alternatives.uninstall)
    const [checkpoint] = revocation.alternatives.checkpoint
    expect(
      decodeFunctionData({
        abi: kernelAccountAbi,
        data: checkpoint?.data ?? "0x"
      })
    ).toMatchObject({ args: [0n, 1n], functionName: "setNonce" })
  })

  test("only burns the approval of one never installed, and knows one already revoked", async () => {
    const enabled = await revocationOf("a3", {
      enableNonce: 2n,
      installNonce: 2n,
      installed: false
    })
    expect(enabled).toMatchObject({
      installed: false,
      needsCheckpoint: true,
      revoked: false
    })
    expect(enabled.calls).toEqual([...enabled.alternatives.checkpoint])
    const revoked = await revocationOf("a4", {
      enableNonce: 2n,
      installNonce: 3n,
      installed: false
    })
    expect(revoked).toMatchObject({
      calls: [],
      needsCheckpoint: false,
      revoked: true
    })
  })
})

describe("revoking an app grant that sets Permit2 allowances", () => {
  // Base's USDC, checksummed as calldata decodes it.
  const token = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as const
  const spender = "0x3333333333333333333333333333333333333333" as const
  const lockdownAbi = parseAbi([
    "struct TokenSpenderPair { address token; address spender; }",
    "function lockdown(TokenSpenderPair[] approvals)"
  ])

  test("sets them to zero in the operation that uninstalls it", async () => {
    const revocation = await buildSliceWalletPermissionRevocationCalls({
      account,
      client: accountState(4n, true),
      enableNonce: 3n,
      session: sessionFor("b1", [
        createNativeTransferCallRule({ recipient }),
        ...createPermit2AllowanceCallRules({
          spender,
          token,
          validUntil: 2_000_000_000
        })
      ])
    })
    const lockdown = revocation.calls.at(-1)
    expect(lockdown?.to).toBe(sliceWalletPermit2Address)
    expect(
      decodeFunctionData({ abi: lockdownAbi, data: lockdown?.data ?? "0x" })
        .args
    ).toEqual([[{ spender, token }]])
    expect(revocation.calls).toEqual(revocation.alternatives.uninstall)
    // A revocation is the uninstall and the lockdown together.
    expect(
      areSliceWalletPermissionRevocationCalls({
        calls: revocation.calls,
        revocations: [revocation]
      })
    ).toBe(true)
    expect(
      areSliceWalletPermissionRevocationCalls({
        calls: revocation.calls.slice(0, -1),
        revocations: [revocation]
      })
    ).toBe(false)
  })

  test("adds nothing for a grant that sets none", async () => {
    const revocation = await revocationOf("b2", {
      enableNonce: 3n,
      installNonce: 4n,
      installed: true
    })
    expect(
      revocation.calls.some(({ to }) => to === sliceWalletPermit2Address)
    ).toBe(false)
  })
})

describe("one operation revoking several permissions", () => {
  const states = async () => {
    // One account, read at one block: every permission shares its nonce.
    const installNonce = 5n
    const [first, second, unused] = await Promise.all([
      revocationOf("b1", { enableNonce: 4n, installNonce, installed: true }),
      revocationOf("b2", { enableNonce: 0n, installNonce, installed: true }),
      revocationOf("b3", { enableNonce: 5n, installNonce, installed: false })
    ])
    if (!first || !second || !unused) throw new Error("Missing revocation.")
    return { first, second, unused }
  }
  const unrelated = {
    data: "0x12345678" as Hex,
    to: account,
    value: 0n
  }

  test("admits the installed ones' uninstalls in order, then one shared checkpoint", async () => {
    const { first, second, unused } = await states()
    const checkpoint = first.alternatives.checkpoint
    expect(
      areSliceWalletPermissionRevocationCalls({
        calls: [
          ...first.alternatives.uninstall,
          ...second.alternatives.uninstall
        ],
        revocations: [first, second]
      })
    ).toBe(true)
    // The root-installed one's approval burns with the never-installed one's.
    expect(
      areSliceWalletPermissionRevocationCalls({
        calls: [
          ...first.alternatives.uninstall,
          ...second.alternatives.uninstall,
          ...checkpoint
        ],
        revocations: [first, second, unused]
      })
    ).toBe(true)
    // One alone, as each permission's own removal sends it.
    for (const revocation of [first, second, unused])
      expect(
        areSliceWalletPermissionRevocationCalls({
          calls: revocation.calls,
          revocations: [revocation]
        })
      ).toBe(true)
  })

  test("admits the checkpoint before a permission too, as one removal per permission sends it", async () => {
    const { first, second, unused } = await states()
    const checkpoint = first.alternatives.checkpoint
    // An app replacing its predecessors sends each one's own revocation.
    for (const [calls, revocations] of [
      [
        [...checkpoint, ...first.alternatives.uninstall],
        [unused, first]
      ],
      [
        [...first.alternatives.uninstall, ...checkpoint],
        [first, unused]
      ],
      [
        [...checkpoint, ...second.alternatives.uninstall],
        [unused, second]
      ]
    ] as const)
      expect(
        areSliceWalletPermissionRevocationCalls({ calls, revocations })
      ).toBe(true)
  })

  test("refuses another order, a missing checkpoint, and any other call", async () => {
    const { first, second, unused } = await states()
    const checkpoint = first.alternatives.checkpoint
    for (const calls of [
      // Out of the listed order.
      [
        ...second.alternatives.uninstall,
        ...first.alternatives.uninstall,
        ...checkpoint
      ],
      // The never-installed one needs the checkpoint.
      [...first.alternatives.uninstall, ...second.alternatives.uninstall],
      [...first.alternatives.uninstall, unrelated, ...checkpoint],
      [...first.alternatives.uninstall, ...checkpoint, unrelated],
      [
        ...first.alternatives.uninstall,
        ...second.alternatives.uninstall,
        ...checkpoint,
        ...first.alternatives.uninstall
      ]
    ])
      expect(
        areSliceWalletPermissionRevocationCalls({
          calls,
          revocations: [first, second, unused]
        })
      ).toBe(false)
    expect(
      areSliceWalletPermissionRevocationCalls({ calls: [], revocations: [] })
    ).toBe(false)
  })

  test("refuses permissions read at different install nonces", async () => {
    const { first } = await states()
    const later = await revocationOf("b4", {
      enableNonce: 6n,
      installNonce: 6n,
      installed: false
    })
    expect(
      areSliceWalletPermissionRevocationCalls({
        calls: [
          ...first.alternatives.uninstall,
          ...later.alternatives.checkpoint
        ],
        revocations: [first, later]
      })
    ).toBe(false)
  })
})
