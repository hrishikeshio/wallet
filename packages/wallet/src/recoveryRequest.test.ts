import { describe, expect, it } from "bun:test"
import {
  type Address,
  decodeFunctionData,
  getAddress,
  parseAbi,
  recoverTypedDataAddress,
  toHex
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { decodeKernelCalls } from "./kernel/execution"
import { encodeSliceWalletRecoveryGuardianSignature } from "./protocol/index"
import {
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import {
  assembleSliceWalletRecoverySignerSignatures,
  assertSliceWalletRecoveryApprover,
  checkSliceWalletRecoveryRequest,
  decodeSliceWalletRecoveryFinish,
  decodeSliceWalletRecoveryRequest,
  encodeSliceWalletRecoveryApprovalCode,
  encodeSliceWalletRecoveryFinish,
  encodeSliceWalletRecoveryRequest,
  getSliceWalletRecoveryApprovalTypedDatas,
  getSliceWalletRecoveryFinalizationTypedDatas,
  getSliceWalletRecoveryRequestCode,
  getSliceWalletRecoveryRequestLink,
  getSliceWalletRecoveryRequestOperations,
  parseSliceWalletRecoveryApprovalCode,
  readSliceWalletRecoveryRequestState,
  signSliceWalletRecoveryApproval,
  tallySliceWalletRecoveryApprovals
} from "./recoveryRequest"
import type {
  SliceWalletRecoveryRequest,
  SliceWalletRecoveryRequestChainState
} from "./types/recoveryRequest"

// Foundry's private keys 0xA11CE, 0xB0B, 0xC0C and an outsider.
const alice = privateKeyToAccount(toHex(0xa11cen, { size: 32 }))
const bob = privateKeyToAccount(toHex(0xb0bn, { size: 32 }))
const carol = privateKeyToAccount(toHex(0xc0cn, { size: 32 }))
const mallory = privateKeyToAccount(toHex(0xbadn, { size: 32 }))

const permissionId = "0x5ec0e7ed" as const
const twoOfThree = {
  guardians: [alice, bob, carol].map(({ address }) => ({ address, weight: 1 })),
  threshold: 2
}
const request: SliceWalletRecoveryRequest = {
  account: getAddress("0x000000000000000000000000000000000000acc0"),
  accountIndex: 0,
  chainIds: [1, 8453],
  configurationEpoch: 3n,
  factoryVersion: "slice-kernel-v4-ep09-r1",
  finalizer: alice.address,
  nonce: (getSliceWalletRecoveryNonceKey(permissionId) << 64n) | 4n,
  permissionId,
  replacement: {
    credentialIdHash: `0x${"11".repeat(32)}`,
    publicKey: `0x04${"22".repeat(64)}`
  }
}
const createProposalAbi = parseAbi([
  "function createProposal(bytes32 id, bytes proposalCallData, uint256 proposalNonce)"
])
const approve = (signer: typeof bob, target = request) =>
  signSliceWalletRecoveryApproval({
    guardian: signer.address,
    request: target,
    signTypedData: (typedData) => signer.signTypedData(typedData)
  })

describe("recovery request link", () => {
  it("carries the request whole in its fragment", () => {
    const link = getSliceWalletRecoveryRequestLink({
      page: "https://id.slice.so/recover/approve",
      request
    })
    const url = new URL(link)
    expect(url.origin + url.pathname).toBe(
      "https://id.slice.so/recover/approve"
    )
    // Short enough for a message or a QR code.
    expect(url.hash.length).toBeLessThan(340)
    expect(decodeSliceWalletRecoveryRequest(url.hash)).toEqual(request)
  })

  it("shows a request code both people can compare", () => {
    expect(getSliceWalletRecoveryRequestCode(request)).toMatch(
      /^[0-9A-F]{4}-[0-9A-F]{4}$/
    )
    expect(
      getSliceWalletRecoveryRequestCode({
        ...request,
        nonce: request.nonce + 1n
      })
    ).not.toBe(getSliceWalletRecoveryRequestCode(request))
  })

  it("refuses a damaged or foreign link", () => {
    const fragment = encodeSliceWalletRecoveryRequest(request)
    const damaged = `${fragment.slice(0, 40)}${fragment[40] === "A" ? "B" : "A"}${fragment.slice(41)}`
    for (const input of [damaged, fragment.slice(0, -2), "", "not!base64"])
      expect(() => decodeSliceWalletRecoveryRequest(input)).toThrow(
        "This recovery link is damaged."
      )
    // A nonce on another permission's sequence is never this recovery's.
    expect(() =>
      encodeSliceWalletRecoveryRequest({ ...request, nonce: 4n })
    ).toThrow("isn't its permission's")
  })
})

describe("recovery request operations", () => {
  it("rebuilds only a root rotation and its proposal, one operation for every chain", () => {
    const operations = getSliceWalletRecoveryRequestOperations(request)
    expect(operations.proposal).toEqual({
      callData: operations.execution.userOperation.callData,
      nonce: request.nonce + 1n
    })
    expect(
      decodeKernelCalls(operations.execution.userOperation.callData)
    ).toEqual(
      buildRecoveryRotationCalls(request.replacement, { chainId: 8453 })
    )
    const [create] = decodeKernelCalls(
      operations.creation.userOperation.callData
    )
    expect(
      decodeFunctionData({ abi: createProposalAbi, data: create?.data ?? "0x" })
        .args
    ).toEqual([
      `${permissionId}${"00".repeat(28)}`,
      operations.proposal.callData,
      operations.proposal.nonce
    ])
    for (const operation of [operations.creation, operations.execution]) {
      expect(operation.chainIds).toEqual([1, 8453])
      // Zero fee: the account is charged nothing, on any chain.
      expect(operation.userOperation.maxFeePerGas).toBe(0n)
    }
    expect(operations.creation.userOperation.nonce).toBe(request.nonce)
  })
})

describe("approval codes", () => {
  it("refuses a wallet that doesn't sign with its own key", async () => {
    await expect(
      signSliceWalletRecoveryApproval({
        guardian: bob.address,
        request,
        signTypedData: (typedData) => carol.signTypedData(typedData)
      })
    ).rejects.toThrow("didn’t sign with its own key")
    // An ERC-1271 or ERC-6492 answer isn't a signature `ecrecover` takes.
    await expect(
      signSliceWalletRecoveryApproval({
        guardian: bob.address,
        request,
        signTypedData: async () => `0x${"ab".repeat(200)}`
      })
    ).rejects.toThrow("didn’t sign with its own key")
  })

  it("carries a guardian's two approvals, recovered and checked locally", async () => {
    const code = await approve(bob)
    expect(code).toMatch(/^SLA1-[A-Za-z0-9_-]{176}$/)
    const approval = await parseSliceWalletRecoveryApprovalCode({
      // Pasted from a message: spaces and line breaks don't matter.
      code: `  ${code.slice(0, 60)}\n${code.slice(60)} `,
      recoveryGuardians: twoOfThree,
      request
    })
    expect(approval.guardian).toBe(bob.address)
    expect(approval.weight).toBe(1)
    const typedData = getSliceWalletRecoveryApprovalTypedDatas(request)
    expect(
      await recoverTypedDataAddress({
        ...typedData.execution,
        signature: approval.execution
      })
    ).toBe(bob.address)
  })

  it("refuses a code that isn't this request's, a typo, or a stranger's", async () => {
    const code = await approve(bob)
    const parse = (input: string) =>
      parseSliceWalletRecoveryApprovalCode({
        code: input,
        recoveryGuardians: twoOfThree,
        request
      })
    await expect(parse("hello")).rejects.toThrow("That isn’t an approval code.")
    await expect(parse(code.slice(0, -4))).rejects.toThrow("incomplete")
    await expect(
      parse(
        `${code.slice(0, 30)}${code[30] === "A" ? "B" : "A"}${code.slice(31)}`
      )
    ).rejects.toThrow("another recovery request, or has a typo")
    // Another request: another passkey.
    await expect(
      parse(
        await approve(bob, {
          ...request,
          replacement: {
            ...request.replacement,
            credentialIdHash: `0x${"33".repeat(32)}`
          }
        })
      )
    ).rejects.toThrow("another recovery request")
    // The same approvals, but the link names another guardian as asking.
    await expect(
      parseSliceWalletRecoveryApprovalCode({
        code,
        recoveryGuardians: twoOfThree,
        request: { ...request, finalizer: carol.address }
      })
    ).rejects.toThrow("another recovery request")
    await expect(parse(await approve(mallory))).rejects.toThrow(
      "can’t recover this account"
    )
    await expect(parse(await approve(alice))).rejects.toThrow(
      "your own approval"
    )
  })

  it("refuses two wallets' signatures mixed in one code", async () => {
    const typedData = getSliceWalletRecoveryApprovalTypedDatas(request)
    const code = encodeSliceWalletRecoveryApprovalCode({
      creation: await bob.signTypedData(typedData.creation),
      execution: await carol.signTypedData(typedData.execution),
      request
    })
    await expect(
      parseSliceWalletRecoveryApprovalCode({
        code,
        recoveryGuardians: twoOfThree,
        request
      })
    ).rejects.toThrow("mixes two wallets")
  })
})

describe("finishing a request", () => {
  it("counts each guardian once, the finalizer included", async () => {
    const bobs = await parseSliceWalletRecoveryApprovalCode({
      code: await approve(bob),
      recoveryGuardians: twoOfThree,
      request
    })
    expect(
      tallySliceWalletRecoveryApprovals({
        approvals: [],
        recoveryGuardians: twoOfThree,
        request
      })
    ).toEqual({
      approvers: [],
      complete: false,
      missing: 1,
      threshold: 2,
      weight: 1
    })
    expect(
      tallySliceWalletRecoveryApprovals({
        approvals: [bobs, bobs],
        recoveryGuardians: twoOfThree,
        request
      })
    ).toEqual({
      approvers: [bob.address],
      complete: true,
      missing: 0,
      threshold: 2,
      weight: 2
    })
  })

  it("assembles each operation's signer signature, the finalizer last", async () => {
    const bobs = await parseSliceWalletRecoveryApprovalCode({
      code: await approve(bob),
      recoveryGuardians: twoOfThree,
      request
    })
    const finalization = getSliceWalletRecoveryFinalizationTypedDatas(request)
    const finalizations = {
      creation: {
        guardian: alice.address,
        signature: await alice.signTypedData(finalization.creation)
      },
      execution: {
        guardian: alice.address,
        signature: await alice.signTypedData(finalization.execution)
      }
    }
    const signatures = await assembleSliceWalletRecoverySignerSignatures({
      approvals: [bobs],
      finalizations,
      recoveryGuardians: twoOfThree,
      request
    })
    const approval = getSliceWalletRecoveryApprovalTypedDatas(request)
    for (const operation of ["creation", "execution"] as const)
      expect(signatures[operation]).toBe(
        await encodeSliceWalletRecoveryGuardianSignature({
          approvalTypedData: approval[operation],
          approvals: [{ guardian: bob.address, signature: bobs[operation] }],
          finalization: finalizations[operation],
          finalizationTypedData: finalization[operation],
          recoveryGuardians: twoOfThree
        })
      )
    // The fallback: the finalizer comes back after the delay for the
    // execution alone.
    expect(
      Object.keys(
        await assembleSliceWalletRecoverySignerSignatures({
          approvals: [bobs],
          finalizations: { execution: finalizations.execution },
          recoveryGuardians: twoOfThree,
          request
        })
      )
    ).toEqual(["execution"])
    await expect(
      assembleSliceWalletRecoverySignerSignatures({
        approvals: [],
        finalizations,
        recoveryGuardians: twoOfThree,
        request
      })
    ).rejects.toThrow("doesn’t have enough approvals")
    // Another guardian can't sign last in the asker's place.
    const carols = {
      guardian: carol.address,
      signature: await carol.signTypedData(finalization.creation)
    }
    await expect(
      assembleSliceWalletRecoverySignerSignatures({
        approvals: [bobs],
        finalizations: { creation: carols },
        recoveryGuardians: twoOfThree,
        request
      })
    ).rejects.toThrow("Only the guardian who asked signs last.")
    await expect(
      assembleSliceWalletRecoverySignerSignatures({
        approvals: [bobs],
        finalizations: {
          creation: { guardian: alice.address, signature: carols.signature }
        },
        recoveryGuardians: twoOfThree,
        request
      })
    ).rejects.toThrow("is not this operation's")
  })
})

describe("a request's chain state", () => {
  const signerModule =
    getSliceWalletRecoveryRequestOperations(request).signerModule
  /** A chain where the account's sequence stands at `sequence`. */
  const chain = ({
    epoch = request.configurationEpoch,
    proposal = 0,
    sequence
  }: {
    epoch?: bigint
    proposal?: number
    sequence: bigint
  }) =>
    ({
      readContract: async ({
        address,
        args,
        functionName
      }: {
        address: Address
        args: readonly unknown[]
        functionName: string
      }) => {
        if (functionName === "getNonce") {
          expect(args).toEqual([request.account, request.nonce >> 64n])
          return ((request.nonce >> 64n) << 64n) | sequence
        }
        if (functionName === "getProposal") return [proposal, 0n, 0n]
        expect(address).toBe(signerModule)
        if (functionName === "configurationEpoch") return epoch
        if (functionName === "weightedStorage") return [2, 1, alice.address]
        if (functionName === "guardian") {
          const index = [alice, bob].findIndex(
            ({ address }) => address === args[0]
          )
          return [1, index === 0 ? bob.address : request.account]
        }
        throw new Error(`Unexpected ${functionName}`)
      }
    }) as never
  const state = (client: never) =>
    readSliceWalletRecoveryRequestState({ chainId: 1, client, request })

  it("tells waiting, proposed, executed and cancelled apart", async () => {
    const waiting = await state(chain({ sequence: 4n }))
    expect(waiting).toMatchObject({
      epochMatches: true,
      proposal: "none",
      status: "requested"
    })
    expect(
      waiting.recoveryGuardians?.guardians.map(({ address }) => address)
    ).toEqual([alice.address, bob.address].sort())
    // A chain behind the account's other changes still takes the request.
    expect((await state(chain({ sequence: 2n }))).status).toBe("requested")
    expect((await state(chain({ proposal: 1, sequence: 5n }))).status).toBe(
      "proposed"
    )
    expect((await state(chain({ proposal: 2, sequence: 6n }))).status).toBe(
      "executed"
    )
    expect((await state(chain({ proposal: 3, sequence: 6n }))).status).toBe(
      "cancelled"
    )
    // The nonce burned before any proposal: cancelled from a passkey.
    expect((await state(chain({ sequence: 5n }))).status).toBe("cancelled")
    // The guardians changed since the request.
    expect((await state(chain({ epoch: 4n, sequence: 4n }))).epochMatches).toBe(
      false
    )
  })
})

describe("checking a request across its chains", () => {
  /** Every chain answers `state`, the account's guardians shown. */
  const readAs =
    (
      states: Partial<
        Record<number, Partial<SliceWalletRecoveryRequestChainState>>
      > = {}
    ) =>
    async ({ chainId }: { chainId: number }) => ({
      chainId,
      epochMatches: true,
      proposal: "none" as const,
      recoveryGuardians: twoOfThree,
      status: "requested" as const,
      ...states[chainId]
    })
  const check = (
    read: ReturnType<typeof readAs>,
    target: SliceWalletRecoveryRequest = request
  ) =>
    checkSliceWalletRecoveryRequest({
      chains: target.chainIds.map((chainId) => ({
        chainId,
        chainName: `Chain ${chainId}`,
        client: {} as never
      })),
      read: read as never,
      request: target
    })

  it("is open only while every chain waits, with the same guardians", async () => {
    const open = await check(readAs())
    expect(open.kind).toBe("open")
    expect(
      (
        await check(
          readAs({ 1: { status: "proposed" }, 8453: { status: "cancelled" } })
        )
      ).kind
    ).toBe("cancelled")
    expect((await check(readAs({ 8453: { status: "executed" } }))).kind).toBe(
      "executed"
    )
    expect((await check(readAs({ 8453: { epochMatches: false } }))).kind).toBe(
      "stale"
    )
    // A chain that can't show the guardians leaves them unchecked.
    expect(
      (await check(readAs({ 8453: { recoveryGuardians: null } }))).kind
    ).toBe("unverifiable")
  })

  it("refuses a request whose asker isn't one of the guardians", async () => {
    const foreign = { ...request, finalizer: mallory.address }
    expect((await check(readAs(), foreign)).kind).toBe("foreign")
    const open = await check(readAs())
    if (open.kind !== "open") throw new Error("Expected an open request.")
    expect(() =>
      assertSliceWalletRecoveryApprover({
        check: { ...open, request: foreign },
        guardian: bob.address
      })
    ).toThrow("isn’t one of the account’s recovery wallets as asking")
    expect(() =>
      assertSliceWalletRecoveryApprover({
        check: open,
        guardian: alice.address
      })
    ).toThrow("This is the wallet that asked.")
    expect(() =>
      assertSliceWalletRecoveryApprover({
        check: open,
        guardian: mallory.address
      })
    ).toThrow("can’t recover this account")
    assertSliceWalletRecoveryApprover({ check: open, guardian: bob.address })
  })

  it("binds the request code to who asked", () => {
    expect(getSliceWalletRecoveryRequestCode(request)).not.toBe(
      getSliceWalletRecoveryRequestCode({
        ...request,
        finalizer: carol.address
      })
    )
  })
})

describe("a recovery's finish", () => {
  const { execution } = getSliceWalletRecoveryRequestOperations(request)
  const finish = {
    chainIds: request.chainIds,
    permissionId: request.permissionId,
    userOperation: {
      ...execution.userOperation,
      signature: `0x${"ab".repeat(130)}` as const
    }
  }

  it("travels whole in a link fragment", () => {
    expect(
      decodeSliceWalletRecoveryFinish(
        `#${encodeSliceWalletRecoveryFinish(finish)}`
      )
    ).toEqual(finish)
  })

  it("refuses a damaged link, or a finish nobody signed", () => {
    const fragment = encodeSliceWalletRecoveryFinish(finish)
    for (const input of [
      fragment.slice(0, -6),
      "nope",
      encodeSliceWalletRecoveryFinish({
        ...finish,
        userOperation: { ...finish.userOperation, signature: "0x" }
      })
    ])
      expect(() => decodeSliceWalletRecoveryFinish(input)).toThrow(
        "This finish link is damaged."
      )
  })
})
