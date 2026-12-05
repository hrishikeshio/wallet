import { describe, expect, it } from "bun:test"
import { timelockPolicyAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  decodeFunctionData,
  getAddress,
  type Hex,
  recoverTypedDataAddress,
  slice,
  toHex,
  zeroHash
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { decodeKernelCalls } from "./kernel/execution"
import {
  encodeSliceWalletRecoveryGuardianSignature,
  encodeSliceWalletSecp256k1Approval,
  getSliceWalletRecoveryConfigurationHash,
  recoverSliceWalletRecoveryApprovalSigner,
  splitSliceWalletWeightedApprovals
} from "./protocol/index"
import {
  getKernelPermissionValidationId,
  resolveSliceWalletDeployment
} from "./protocol/kernel"
import {
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import {
  assembleSliceWalletRecoverySignerSignatures,
  encodeSliceWalletRecoveryApprovalCode,
  parseSliceWalletRecoveryApprovalCode,
  signSliceWalletRecoveryApproval,
  tallySliceWalletRecoveryApprovals
} from "./recoveryApprovals"
import { encodeSliceWalletRecoveryFinish } from "./recoveryFinishEncoding"
import {
  assertSliceWalletRecoveryApprover,
  checkSliceWalletRecoveryRequest,
  createSliceWalletRecoveryFinish,
  decodeSliceWalletRecoveryFinish,
  decodeSliceWalletRecoveryRequest,
  encodeSliceWalletRecoveryRequest,
  getSliceWalletPendingRecoveryFinish,
  getSliceWalletRecoveryApprovalTypedDatas,
  getSliceWalletRecoveryFinalizationTypedDatas,
  getSliceWalletRecoveryFinishOperation,
  getSliceWalletRecoveryRequestCode,
  getSliceWalletRecoveryRequestLink,
  getSliceWalletRecoveryRequestOperations,
  getSliceWalletRecoveryRequestSplit,
  isSliceWalletRecoveryRequestScope,
  readSliceWalletRecoveryRequestState,
  sliceWalletRecoveryFinishGas,
  submitSliceWalletRecoveryFinish
} from "./recoveryRequest"
import { getSliceWalletCredentialIdHash } from "./registry"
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
  configuration: getSliceWalletRecoveryConfigurationHash({
    generation: 0,
    recoveryGuardians: twoOfThree
  }),
  factoryVersion: "slice-kernel-v4-ep09-r1",
  finalizer: alice.address,
  nonce:
    getSliceWalletRecoveryNonceKey({ permissionId, requestKey: 0x51c3n }) <<
    64n,
  permissionId,
  replacement: {
    credentialIdHash: `0x${"11".repeat(32)}`,
    // An owner's key: a passkey's, then a leanSPHINCS key.
    publicKey: `0x04${"22".repeat(64)}${"33".repeat(32)}`,
    salt: `0x${"5a".repeat(32)}`
  }
}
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
    // Short enough for a message or a QR code, the replacement's two keys,
    // its 32-byte root salt and the guardians' configuration hash included.
    expect(url.hash.length).toBeLessThan(512)
    expect(decodeSliceWalletRecoveryRequest(url.hash)).toEqual(request)
  })

  it("shows a request code both people can compare", () => {
    expect(getSliceWalletRecoveryRequestCode(request)).toMatch(
      /^[0-9A-F]{4}-[0-9A-F]{4}$/
    )
    expect(
      getSliceWalletRecoveryRequestCode({
        ...request,
        nonce:
          getSliceWalletRecoveryNonceKey({
            permissionId,
            requestKey: 0x51c4n
          }) << 64n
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
    // Only sequence 0 of a key of the request's own, on its permission:
    // not another validation's nonce, the permission's change key (nonce
    // key 0), another permission's key or a later sequence.
    for (const nonce of [
      4n,
      request.nonce & ~(0xffffn << 64n),
      getSliceWalletRecoveryNonceKey({
        permissionId: "0x5ec0e7ee",
        requestKey: 0x51c3n
      }) << 64n,
      request.nonce + 1n
    ])
      expect(() =>
        encodeSliceWalletRecoveryRequest({ ...request, nonce })
      ).toThrow("isn't a request's own")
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
      buildRecoveryRotationCalls(
        {
          credential: {
            credentialIdHash: request.replacement.credentialIdHash,
            publicKey: request.replacement.publicKey
          },
          salt: request.replacement.salt
        },
        { chainId: 8453 }
      )
    )
    const [create] = decodeKernelCalls(
      operations.creation.userOperation.callData
    )
    expect(
      decodeFunctionData({ abi: timelockPolicyAbi, data: create?.data ?? "0x" })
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
    // Two packed approvals of an Ethereum key (66 bytes each) and a check.
    expect(code).toMatch(/^SLA2-[A-Za-z0-9_-]{182}$/)
    const approval = await parseSliceWalletRecoveryApprovalCode({
      // Pasted from a message: spaces and line breaks don't matter.
      code: `  ${code.slice(0, 60)}\n${code.slice(60)} `,
      recoveryGuardians: twoOfThree,
      request
    })
    expect(approval.guardian).toBe(bob.address)
    expect(approval.weight).toBe(1)
    const typedData = getSliceWalletRecoveryApprovalTypedDatas(request)
    // WeightedSigner's packed form: key type 0, then the signature.
    expect(slice(approval.execution, 0, 1)).toBe("0x00")
    expect(
      await recoverTypedDataAddress({
        ...typedData.execution,
        signature: slice(approval.execution, 1)
      })
    ).toBe(bob.address)
    // What the guardian signs binds the guardians' configuration.
    expect(typedData.execution.domain).toMatchObject({
      name: "WeightedSigner",
      version: "0.0.1"
    })
    expect(typedData.execution.message.configurationHash).toBe(
      request.configuration
    )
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
      creation: encodeSliceWalletSecp256k1Approval(
        await bob.signTypedData(typedData.creation)
      ),
      execution: encodeSliceWalletSecp256k1Approval(
        await carol.signTypedData(typedData.execution)
      ),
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
    const finalize = async (typedData: typeof finalization.creation) =>
      encodeSliceWalletSecp256k1Approval(await alice.signTypedData(typedData))
    const finalizations = {
      creation: {
        approval: await finalize(finalization.creation),
        guardian: alice.address
      },
      execution: {
        approval: await finalize(finalization.execution),
        guardian: alice.address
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
          approvals: [{ approval: bobs[operation], guardian: bob.address }],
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
      approval: encodeSliceWalletSecp256k1Approval(
        await carol.signTypedData(finalization.creation)
      ),
      guardian: carol.address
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
          creation: { approval: carols.approval, guardian: alice.address }
        },
        recoveryGuardians: twoOfThree,
        request
      })
    ).rejects.toThrow("is not this operation's")
  })
})

describe("a threshold-2 request across two chains", () => {
  it("signs each operation once, in WeightedSigner's packed approvals, for both chains", async () => {
    const operations = getSliceWalletRecoveryRequestOperations(request)
    const bobs = await parseSliceWalletRecoveryApprovalCode({
      code: await approve(bob),
      recoveryGuardians: twoOfThree,
      request
    })
    const finalization = getSliceWalletRecoveryFinalizationTypedDatas(request)
    const signatures = await assembleSliceWalletRecoverySignerSignatures({
      approvals: [bobs],
      finalizations: {
        creation: {
          approval: encodeSliceWalletSecp256k1Approval(
            await alice.signTypedData(finalization.creation)
          ),
          guardian: alice.address
        },
        execution: {
          approval: encodeSliceWalletSecp256k1Approval(
            await alice.signTypedData(finalization.execution)
          ),
          guardian: alice.address
        }
      },
      recoveryGuardians: twoOfThree,
      request
    })
    const approval = getSliceWalletRecoveryApprovalTypedDatas(request)
    for (const operation of ["creation", "execution"] as const) {
      // One replayable operation for both chains: one hash, and approvals
      // in a domain without the chain.
      expect(operations[operation].chainIds).toEqual([1, 8453])
      expect("chainId" in approval[operation].domain).toBe(false)
      expect("chainId" in finalization[operation].domain).toBe(false)
      expect(finalization[operation].message.userOpHash).toBe(
        operations[operation].hash
      )
      // Bob's approval of the proposal, then Alice's of the operation:
      // together the threshold.
      const [first, last, ...rest] = splitSliceWalletWeightedApprovals(
        signatures[operation] ?? "0x"
      )
      expect(rest).toEqual([])
      expect(
        await recoverSliceWalletRecoveryApprovalSigner({
          approval: first ?? "0x",
          typedData: approval[operation]
        })
      ).toBe(bob.address)
      expect(
        await recoverSliceWalletRecoveryApprovalSigner({
          approval: last ?? "0x",
          typedData: finalization[operation]
        })
      ).toBe(alice.address)
    }
    // Below the threshold, nothing is assembled.
    await expect(
      assembleSliceWalletRecoverySignerSignatures({
        approvals: [],
        finalizations: {},
        recoveryGuardians: twoOfThree,
        request
      })
    ).rejects.toThrow("doesn’t have enough approvals")
  })
})

describe("a request's chain state", () => {
  const signerModule =
    getSliceWalletRecoveryRequestOperations(request).signerModule
  /** A chain where the request's own key stands at `sequence`. */
  const chain = ({
    authority = "active",
    configuration = request.configuration,
    delay = 259_200,
    proposal = 0,
    sequence
  }: {
    authority?:
      | "active"
      | "removed"
      | "foreignSigner"
      | "foreignPolicy"
      | "unreadable"
    /** The configuration hash the guardians' signer holds. */
    configuration?: Hex
    /** The timelock's delay; null when none is installed. */
    delay?: number | null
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
        if (functionName === "validationInfo") {
          expect(address).toBe(request.account)
          expect(args).toEqual([
            getKernelPermissionValidationId(request.permissionId)
          ])
          if (authority === "unreadable")
            throw new Error("Authority unavailable.")
          const { contracts } = resolveSliceWalletDeployment({
            chainId: 1,
            factoryVersion: request.factoryVersion
          }).manifest
          return {
            installed: authority !== "removed",
            nonce: 1,
            policies: [
              authority === "foreignPolicy"
                ? mallory.address
                : contracts.scopedCallPolicy.address,
              contracts.timelockPolicy.address
            ],
            scopedExecutionHook: request.account,
            signer:
              authority === "foreignSigner" ? mallory.address : signerModule
          }
        }
        if (functionName === "getNonce") {
          expect(args).toEqual([request.account, request.nonce >> 64n])
          return ((request.nonce >> 64n) << 64n) | sequence
        }
        if (functionName === "getProposal") return [proposal, 0n, 0n]
        if (functionName === "timelockConfig")
          return [delay ?? 0, 2_592_000, request.account, delay !== null]
        expect(address).toBe(signerModule)
        if (functionName === "configurationHash") return configuration
        if (functionName === "weightedStorage") return [2, 1, alice.address]
        if (functionName === "signers") {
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

  it("refuses approvals when module storage survives revoked or replaced Kernel authority", async () => {
    for (const authority of [
      "removed",
      "foreignSigner",
      "foreignPolicy"
    ] as const) {
      const read = await state(chain({ authority, sequence: 0n }))
      expect(read.recoveryGuardians).not.toBeNull()
      expect(read.delaySec).toBe(259_200)
      expect(read.status).toBe("cancelled")
    }
    // An unreadable permission is not definite proof of cancellation.
    await expect(
      state(chain({ authority: "unreadable", sequence: 0n }))
    ).rejects.toThrow("Authority unavailable")
    // Executed proposals retain their completed result after revocation.
    expect(
      (await state(chain({ authority: "removed", proposal: 2, sequence: 2n })))
        .status
    ).toBe("executed")
  })

  it("tells waiting, proposed, executed and cancelled apart", async () => {
    const waiting = await state(chain({ sequence: 0n }))
    expect(waiting).toMatchObject({
      configurationMatches: true,
      delaySec: 259_200,
      nonceMatches: true,
      proposal: "none",
      status: "requested"
    })
    expect(
      waiting.recoveryGuardians?.guardians.map(({ address }) => address)
    ).toEqual([alice.address, bob.address].sort())
    expect((await state(chain({ delay: null, sequence: 0n }))).delaySec).toBe(
      null
    )
    expect((await state(chain({ proposal: 1, sequence: 1n }))).status).toBe(
      "proposed"
    )
    expect((await state(chain({ proposal: 2, sequence: 2n }))).status).toBe(
      "executed"
    )
    expect((await state(chain({ proposal: 3, sequence: 3n }))).status).toBe(
      "cancelled"
    )
    // The key burned before any proposal: stopped by a passkey, with no
    // proposal for its execution to run.
    for (const sequence of [1n, 2n])
      expect(await state(chain({ sequence }))).toMatchObject({
        nonceMatches: false,
        status: "cancelled"
      })
    // The guardians changed since the request, or aren't there anymore.
    for (const configuration of [
      getSliceWalletRecoveryConfigurationHash({
        generation: 1,
        recoveryGuardians: twoOfThree
      }),
      zeroHash
    ])
      expect(
        (await state(chain({ configuration, sequence: 0n })))
          .configurationMatches
      ).toBe(false)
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
      configurationMatches: true,
      delaySec: 259_200,
      nonceMatches: true,
      proposal: "none" as const,
      recoveryGuardians: twoOfThree,
      status: "requested" as const,
      ...states[chainId]
    })
  /** The checking page serves `home`: every chain of its environment. */
  const check = (
    read: ReturnType<typeof readAs>,
    target: SliceWalletRecoveryRequest = request,
    home: readonly number[] = [1, 8453]
  ) =>
    checkSliceWalletRecoveryRequest({
      chains: home.map((chainId) => ({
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
    expect(
      (await check(readAs({ 8453: { configurationMatches: false } }))).kind
    ).toBe("stale")
    // A chain that can't show the guardians or the waiting period, or
    // where the request's key already moved, leaves the request unchecked.
    for (const state of [
      { recoveryGuardians: null },
      { delaySec: null },
      { nonceMatches: false }
    ])
      expect((await check(readAs({ 8453: state }))).kind).toBe("unverifiable")
    // A different waiting period on one chain: not the recovery shown.
    expect((await check(readAs({ 8453: { delaySec: 86_400 } }))).kind).toBe(
      "stale"
    )
    expect(open.kind === "open" && open.delaySec).toBe(259_200)
  })

  it("reads the chains its signatures are for, and no other", async () => {
    const cohort = { ...request, chainIds: [1], scopeChainIds: [1, 8453] }
    const otherContext = {
      configurationMatches: false,
      nonceMatches: false,
      status: "proposed" as const
    }
    expect((await check(readAs({ 8453: otherContext }), cohort)).kind).toBe(
      "open"
    )
    expect(
      (await check(readAs({ 1: { nonceMatches: false } }), cohort)).kind
    ).toBe("unverifiable")
    expect(
      (await check(readAs({ 1: { configurationMatches: false } }), cohort)).kind
    ).toBe("stale")
    // A chain another request of the recovery covers, or one the recovery
    // was left out of, is that chain's own matter: other guardians or
    // another waiting period there don't close this request.
    expect(
      (await check(readAs({ 8453: { recoveryGuardians: null } }), cohort)).kind
    ).toBe("open")
    expect((await check(readAs({ 8453: { delaySec: 1 } }), cohort)).kind).toBe(
      "open"
    )
    expect(
      decodeSliceWalletRecoveryRequest(encodeSliceWalletRecoveryRequest(cohort))
    ).toEqual(cohort)
    expect(getSliceWalletRecoveryRequestCode(cohort)).not.toBe(
      getSliceWalletRecoveryRequestCode({ ...cohort, scopeChainIds: [1] })
    )
  })

  it("tells the one request for every chain from one of several", () => {
    expect(getSliceWalletRecoveryRequestSplit(request)).toBeNull()
    expect(
      getSliceWalletRecoveryRequestSplit({
        ...request,
        scopeChainIds: [8453, 1]
      })
    ).toBeNull()
    // Chains that hold the guardians under another id take a request of
    // their own.
    expect(
      getSliceWalletRecoveryRequestSplit({
        chainIds: [1],
        scopeChainIds: [1, 10, 8453]
      })
    ).toEqual({ chainIds: [1], otherChainIds: [10, 8453] })
  })

  it("is checked where the page serves every chain it names", async () => {
    // A recovery runs where the guardians are the account's recovery, which
    // needn't be every chain of the page: fewer chains still open.
    const read = readAs()
    expect((await check(read, { ...request, chainIds: [1] })).kind).toBe("open")
    expect(
      (await check(read, { ...request, chainIds: [1, 8453] }, [1, 8453, 10]))
        .kind
    ).toBe("open")
    // A chain the page can't read can't be checked.
    expect(
      (await check(read, { ...request, chainIds: [8453, 10] }, [1, 8453])).kind
    ).toBe("scope")
    expect(
      (
        await check(
          read,
          { ...request, chainIds: [1], scopeChainIds: [1, 10] },
          [1, 8453]
        )
      ).kind
    ).toBe("scope")
    // Order doesn't matter; the set does.
    expect(
      (await check(read, { ...request, chainIds: [8453, 1] }, [1, 8453])).kind
    ).toBe("open")
    expect(isSliceWalletRecoveryRequestScope(request, [8453, 1])).toBe(true)
    expect(isSliceWalletRecoveryRequestScope(request, [1, 8453, 10])).toBe(true)
    expect(isSliceWalletRecoveryRequestScope(request, [1])).toBe(false)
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
  const signed = {
    ...execution.userOperation,
    signature: `0x${"ab".repeat(130)}` as const
  }
  const finish = createSliceWalletRecoveryFinish({
    chainIds: request.chainIds,
    factoryVersion: request.factoryVersion,
    permissionId: request.permissionId,
    proposal: { callData: signed.callData, nonce: signed.nonce },
    replacement: request.replacement,
    userOperation: signed
  })

  it("travels in a link as what rebuilds it, and its signature", () => {
    expect(finish).toEqual({
      account: request.account,
      chainIds: request.chainIds,
      factoryVersion: request.factoryVersion,
      nonce: request.nonce + 1n,
      permissionId: request.permissionId,
      replacement: request.replacement,
      signature: signed.signature
    })
    expect(
      decodeSliceWalletRecoveryFinish(
        `#${encodeSliceWalletRecoveryFinish(finish)}`
      )
    ).toEqual(finish)
    expect(getSliceWalletRecoveryFinishOperation(finish)).toEqual(signed)
  })

  it("never carries calls, a target or gas of its own", () => {
    // A signed operation that isn't exactly the rotation, at the recovery's
    // fixed zero-fee gas, can't become a finish.
    for (const forged of [
      { ...signed, maxFeePerGas: 10n ** 12n, maxPriorityFeePerGas: 1n },
      { ...signed, callGasLimit: signed.callGasLimit * 2n },
      { ...signed, callData: "0xe9ae5c53" as const },
      { ...signed, nonce: signed.nonce + 1n }
    ])
      expect(() =>
        createSliceWalletRecoveryFinish({
          chainIds: request.chainIds,
          factoryVersion: request.factoryVersion,
          permissionId: request.permissionId,
          proposal: { callData: signed.callData, nonce: signed.nonce },
          replacement: request.replacement,
          userOperation: forged
        })
      ).toThrow()
    // The rebuilt operation charges the account nothing.
    expect(getSliceWalletRecoveryFinishOperation(finish).maxFeePerGas).toBe(0n)
  })

  it("is built from a runtime's pending recovery only when it runs that proposal", () => {
    const pending = {
      account: request.account,
      credentialId: "AQIDBAUGBwgJCgsMDQ4PEA",
      credentialPublicKey: request.replacement.publicKey,
      proposals: [
        {
          chainIds: request.chainIds,
          callData: signed.callData,
          nonce: signed.nonce.toString(),
          permissionId: request.permissionId
        }
      ],
      rootSalt: `0x${"6b".repeat(32)}` as const
    }
    const replacement = {
      credentialIdHash: getSliceWalletCredentialIdHash(pending.credentialId),
      publicKey: pending.credentialPublicKey,
      salt: pending.rootSalt
    }
    const { execution: forPending } = getSliceWalletRecoveryRequestOperations({
      ...request,
      replacement
    })
    const userOperation = {
      ...forPending.userOperation,
      signature: signed.signature
    }
    const built = getSliceWalletPendingRecoveryFinish({
      chainIds: request.chainIds,
      factoryVersion: request.factoryVersion,
      pending: {
        ...pending,
        proposals: [
          {
            chainIds: request.chainIds,
            nonce: signed.nonce.toString(),
            permissionId: request.permissionId,
            callData: userOperation.callData
          }
        ]
      },
      userOperation
    })
    expect(built?.replacement).toEqual(replacement)
    // A held operation that isn't the pending proposal's rotation: no link.
    expect(
      getSliceWalletPendingRecoveryFinish({
        chainIds: request.chainIds,
        factoryVersion: request.factoryVersion,
        pending,
        userOperation: { ...userOperation, maxFeePerGas: 10n ** 12n }
      })
    ).toBeNull()
  })

  it("refuses a damaged link, a nonce that isn't a request's execution, or a finish nobody signed", () => {
    const fragment = encodeSliceWalletRecoveryFinish(finish)
    for (const input of [fragment.slice(0, -6), "nope"])
      expect(() => decodeSliceWalletRecoveryFinish(input)).toThrow(
        "This finish link is damaged."
      )
    expect(() =>
      encodeSliceWalletRecoveryFinish({ ...finish, signature: "0x" })
    ).toThrow()
    for (const nonce of [5n, request.nonce, finish.nonce + 1n])
      expect(() =>
        encodeSliceWalletRecoveryFinish({ ...finish, nonce })
      ).toThrow("The recovery finish's nonce isn't a request's execution.")
    // A gas or calls field has no place in a finish.
    const withGas = { ...finish, gas: 1n }
    expect(() => encodeSliceWalletRecoveryFinish(withGas)).toThrow()
  })

  it("is sent only after it simulates, by a payer bound to its account, at the capped gas", async () => {
    const payer = privateKeyToAccount(toHex(0xfeen, { size: 32 }))
    const calls: { gas?: bigint; to?: string }[] = []
    const sent: unknown[] = []
    const client = {
      chain: { id: 8453 },
      call: async (input: { gas?: bigint; to?: string }) => {
        calls.push(input)
        throw new Error("FailedOp(0, AA24 signature error)")
      },
      request: async () => {
        throw new Error("Unexpected request.")
      }
    } as never
    const walletClient = {
      account: payer,
      chain: { id: 8453, name: "Base" },
      sendTransaction: async (input: unknown) => {
        sent.push(input)
        return "0x"
      },
      writeContract: async (input: unknown) => {
        sent.push(input)
        return "0x"
      }
    } as never
    await expect(
      submitSliceWalletRecoveryFinish({
        chainId: 8453,
        client,
        finish,
        walletClient
      })
    ).rejects.toThrow("wouldn’t go through on chain 8453, so nothing was sent")
    expect(calls).toHaveLength(1)
    expect(calls[0]?.gas).toBe(sliceWalletRecoveryFinishGas)
    expect(sent).toEqual([])
    // Not one of its chains.
    await expect(
      submitSliceWalletRecoveryFinish({
        chainId: 10,
        client,
        finish,
        walletClient
      })
    ).rejects.toThrow("isn't for chain 10")
    expect(sliceWalletRecoveryFinishGas).toBeLessThan(5_000_000n)
  })
})
