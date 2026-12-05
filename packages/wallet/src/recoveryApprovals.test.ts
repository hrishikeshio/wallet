import { describe, expect, it } from "bun:test"
import { type Address, concat, getAddress, type Hex, toHex } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import {
  createSliceWalletRecoveryGuardians,
  decodeSliceWalletRootApproval,
  getSliceWalletOwnerId,
  getSliceWalletRecoveryConfigurationHash,
  getSliceWalletRecoveryGuardianId,
  recoverSliceWalletRecoveryApprovalSigner,
  type SliceWalletRecoveryGuardians,
  splitSliceWalletWeightedApprovals
} from "./protocol/index"
import { getTestLeanSphincsSigner } from "./protocol/test/testOwnerKey"
import { encodeSliceWalletSecp256k1Approval } from "./protocol/weightedApproval"
import { getSliceWalletRecoveryNonceKey } from "./recovery"
import {
  assembleSliceWalletRecoverySignerSignatures,
  encodeSliceWalletRecoveryApprovalCode,
  parseSliceWalletRecoveryApprovalCode,
  signSliceWalletRecoveryApproval,
  signSliceWalletRecoveryCodeApproval,
  signSliceWalletRecoveryPasskeyApproval,
  tallySliceWalletRecoveryApprovals
} from "./recoveryApprovals"
import { createSliceWalletRecoveryCodeSigner } from "./recoveryCodeKeys"
import {
  getSliceWalletRecoveryApprovalTypedDatas,
  getSliceWalletRecoveryFinalizationTypedDatas
} from "./recoveryRequest"
import { createTestOwner, testOwnerSigner } from "./test/testOwner"
import type {
  SliceWalletRecoveryApproval,
  SliceWalletRecoveryRequest
} from "./types/recoveryRequest"

/*
 * Guardians as Slice ID sets them up, each one member of WeightedSigner: a
 * recovery code (a composite key of its secp256k1 and leanSPHINCS keys), a
 * passkey (a composite key of the passkey and the leanSPHINCS key from its
 * PRF) and two wallets. With k = 2 of the n = 3 others, the code is at k
 * and the threshold k, or, to require the code, at n − k + 1 under n + 1.
 */
const idOrigin = "https://id.slice.so"
const code = await createSliceWalletRecoveryCodeSigner({
  leanSphincs: getTestLeanSphincsSigner(),
  recoverySeed: toHex(1, { size: 32 })
})
const codeKey = {
  address: code.account.address,
  kind: "recovery-code",
  leanSphincs: code.leanSphincsKey
} as const
const codeId = getSliceWalletRecoveryGuardianId(codeKey)
const passkey = await createTestOwner("guardian passkey")
const passkeyId = getSliceWalletOwnerId(passkey.publicKey)
const bob = privateKeyToAccount(toHex(0xb0bn, { size: 32 }))
const carol = privateKeyToAccount(toHex(0xc0cn, { size: 32 }))
const others = [
  { kind: "passkey", publicKey: passkey.publicKey },
  { address: bob.address, kind: "wallet" },
  { address: carol.address, kind: "wallet" }
] as const
const either = createSliceWalletRecoveryGuardians({
  keys: [{ ...codeKey, weight: 2 }, ...others],
  threshold: 2
})
const required = createSliceWalletRecoveryGuardians({
  keys: [{ ...codeKey, weight: 2 }, ...others],
  threshold: 4
})

const permissionId = "0x5ec0e7ed" as const
/** A request of `recoveryGuardians` that `finalizer` signs last. */
const requestOf = (
  recoveryGuardians: SliceWalletRecoveryGuardians,
  finalizer: Address
): SliceWalletRecoveryRequest => ({
  account: getAddress("0x000000000000000000000000000000000000acc0"),
  accountIndex: 0,
  chainIds: [1, 8453],
  configuration: getSliceWalletRecoveryConfigurationHash({
    generation: 0,
    recoveryGuardians
  }),
  factoryVersion: "slice-kernel-v4-ep09-r1",
  finalizer,
  nonce:
    getSliceWalletRecoveryNonceKey({ permissionId, requestKey: 0x51c3n }) <<
    64n,
  permissionId,
  replacement: {
    credentialIdHash: `0x${"11".repeat(32)}`,
    publicKey: `0x04${"22".repeat(64)}${"33".repeat(32)}`,
    salt: `0x${"5a".repeat(32)}`
  }
})

/** The finalizer's packed approvals of both operations. */
const finalizations = async (
  request: SliceWalletRecoveryRequest,
  sign: (
    typedData: ReturnType<
      typeof getSliceWalletRecoveryFinalizationTypedDatas
    >["creation"]
  ) => Promise<Hex>
) => {
  const typedData = getSliceWalletRecoveryFinalizationTypedDatas(request)
  return {
    creation: {
      approval: await sign(typedData.creation),
      guardian: request.finalizer
    },
    execution: {
      approval: await sign(typedData.execution),
      guardian: request.finalizer
    }
  }
}
const walletFinal =
  (wallet: typeof bob) =>
  async (typedData: Parameters<typeof bob.signTypedData>[0]) =>
    encodeSliceWalletSecp256k1Approval(await wallet.signTypedData(typedData))

/** Each guardian's parsed code for `request`. */
const approvalsOf = async (
  request: SliceWalletRecoveryRequest,
  recoveryGuardians: SliceWalletRecoveryGuardians,
  from: readonly ("bob" | "carol" | "code" | "passkey")[]
) => {
  const parse = (signed: string) =>
    parseSliceWalletRecoveryApprovalCode({
      code: signed,
      idOrigin,
      recoveryGuardians,
      request
    })
  const signs = {
    bob: () =>
      signSliceWalletRecoveryApproval({
        guardian: bob.address,
        request,
        signTypedData: (typedData) => bob.signTypedData(typedData)
      }),
    carol: () =>
      signSliceWalletRecoveryApproval({
        guardian: carol.address,
        request,
        signTypedData: (typedData) => carol.signTypedData(typedData)
      }),
    code: () => signSliceWalletRecoveryCodeApproval({ request, signer: code }),
    passkey: () =>
      signSliceWalletRecoveryPasskeyApproval({
        idOrigin,
        publicKey: passkey.publicKey,
        request,
        sign: testOwnerSigner(passkey, idOrigin)
      })
  }
  const approvals: SliceWalletRecoveryApproval[] = []
  for (const guardian of from)
    approvals.push(await parse(await signs[guardian]()))
  return approvals
}

describe("approvals of composite guardians", () => {
  it("carries a passkey guardian's composite approval, one prompt per operation, checked at Slice ID's origin", async () => {
    const request = requestOf(either, bob.address)
    let prompts = 0
    const sign = testOwnerSigner(passkey, idOrigin)
    const signed = await signSliceWalletRecoveryPasskeyApproval({
      idOrigin,
      publicKey: passkey.publicKey,
      request,
      sign: (challenge) => {
        prompts += 1
        return sign(challenge)
      }
    })
    expect(prompts).toBe(2)
    const approval = await parseSliceWalletRecoveryApprovalCode({
      code: signed,
      idOrigin,
      recoveryGuardians: either,
      request
    })
    expect({ guardian: approval.guardian, weight: approval.weight }).toEqual({
      guardian: passkeyId,
      weight: 1
    })
    // An owner's approval: the composite key of its two keys.
    for (const operation of ["creation", "execution"] as const)
      expect(decodeSliceWalletRootApproval(approval[operation]).publicKey).toBe(
        passkey.publicKey
      )
    // Without Slice ID's origin a passkey's approval checks out as no one's.
    await expect(
      parseSliceWalletRecoveryApprovalCode({
        code: signed,
        recoveryGuardians: either,
        request
      })
    ).rejects.toThrow("has a typo")
    // Nor does a passkey's assertion made at another origin.
    await expect(
      signSliceWalletRecoveryPasskeyApproval({
        idOrigin,
        publicKey: passkey.publicKey,
        request,
        sign: testOwnerSigner(passkey, "https://example.com")
      })
    ).rejects.toThrow("didn’t check out")
  })

  it("carries a recovery code's composite approval and a wallet's", async () => {
    const request = requestOf(either, bob.address)
    const [fromCode, fromCarol] = await approvalsOf(request, either, [
      "code",
      "carol"
    ])
    expect(fromCode?.guardian).toBe(codeId)
    expect(fromCode?.weight).toBe(2)
    expect(fromCarol?.guardian).toBe(carol.address)
    const typedData = getSliceWalletRecoveryApprovalTypedDatas(request)
    for (const approval of [fromCode, fromCarol])
      for (const operation of ["creation", "execution"] as const)
        expect(
          await recoverSliceWalletRecoveryApprovalSigner({
            approval: approval?.[operation] ?? "0x",
            typedData: typedData[operation]
          })
        ).toBe(approval?.guardian as Address)
    // A code of the code's approval alone is a key's (kind 1), a wallet's
    // an Ethereum signature's (kind 0).
    expect(fromCode?.creation.slice(0, 4)).toBe("0x01")
    expect(fromCarol?.creation.slice(0, 4)).toBe("0x00")
  })

  it("lets the code at weight k sign alone, or k others without it", async () => {
    // The code asks: its own weight reaches the threshold.
    const byCode = requestOf(either, codeId)
    expect(
      tallySliceWalletRecoveryApprovals({
        approvals: [],
        recoveryGuardians: either,
        request: byCode
      })
    ).toEqual({
      approvers: [],
      complete: true,
      missing: 0,
      threshold: 2,
      weight: 2
    })
    const alone = await assembleSliceWalletRecoverySignerSignatures({
      approvals: [],
      finalizations: await finalizations(byCode, code.approve),
      recoveryGuardians: either,
      request: byCode
    })
    expect(
      splitSliceWalletWeightedApprovals(alone.execution ?? "0x")
    ).toHaveLength(1)
    // A wallet asks: the passkey's approval makes two.
    const byBob = requestOf(either, bob.address)
    expect(
      tallySliceWalletRecoveryApprovals({
        approvals: [],
        recoveryGuardians: either,
        request: byBob
      })
    ).toMatchObject({ complete: false, missing: 1, weight: 1 })
    const approvals = await approvalsOf(byBob, either, ["passkey"])
    expect(
      tallySliceWalletRecoveryApprovals({
        approvals,
        recoveryGuardians: either,
        request: byBob
      })
    ).toEqual({
      approvers: [passkeyId],
      complete: true,
      missing: 0,
      threshold: 2,
      weight: 2
    })
    const signatures = await assembleSliceWalletRecoverySignerSignatures({
      approvals,
      finalizations: await finalizations(byBob, walletFinal(bob)),
      idOrigin,
      recoveryGuardians: either,
      request: byBob
    })
    for (const operation of ["creation", "execution"] as const)
      expect(
        splitSliceWalletWeightedApprovals(signatures[operation] ?? "0x")
      ).toEqual([
        approvals[0]?.[operation],
        (await finalizations(byBob, walletFinal(bob)))[operation].approval
      ])
  })

  it("requires the code where it is set up so: the code and k others, never the others alone", async () => {
    // The code asks, at 2 of 4: one other approving is short, two reach it.
    const byCode = requestOf(required, codeId)
    const one = await approvalsOf(byCode, required, ["bob"])
    expect(
      tallySliceWalletRecoveryApprovals({
        approvals: one,
        recoveryGuardians: required,
        request: byCode
      })
    ).toMatchObject({ complete: false, missing: 1, weight: 3 })
    await expect(
      assembleSliceWalletRecoverySignerSignatures({
        approvals: one,
        finalizations: await finalizations(byCode, code.approve),
        recoveryGuardians: required,
        request: byCode
      })
    ).rejects.toThrow("doesn’t have enough approvals")
    const two = [...one, ...(await approvalsOf(byCode, required, ["passkey"]))]
    const signatures = await assembleSliceWalletRecoverySignerSignatures({
      approvals: two,
      finalizations: await finalizations(byCode, code.approve),
      idOrigin,
      recoveryGuardians: required,
      request: byCode
    })
    expect(
      splitSliceWalletWeightedApprovals(signatures.execution ?? "0x")
    ).toHaveLength(3)
    // Every other guardian without the code: 3 of 4.
    const byBob = requestOf(required, bob.address)
    const all = await approvalsOf(byBob, required, ["carol", "passkey"])
    expect(
      tallySliceWalletRecoveryApprovals({
        approvals: all,
        recoveryGuardians: required,
        request: byBob
      })
    ).toMatchObject({ complete: false, missing: 1, weight: 3 })
    await expect(
      assembleSliceWalletRecoverySignerSignatures({
        approvals: all,
        finalizations: await finalizations(byBob, walletFinal(bob)),
        idOrigin,
        recoveryGuardians: required,
        request: byBob
      })
    ).rejects.toThrow("doesn’t have enough approvals")
    // With the code approving, a wallet signs last.
    const withCode = [...all, ...(await approvalsOf(byBob, required, ["code"]))]
    await expect(
      assembleSliceWalletRecoverySignerSignatures({
        approvals: withCode,
        finalizations: await finalizations(byBob, walletFinal(bob)),
        idOrigin,
        recoveryGuardians: required,
        request: byBob
      })
    ).resolves.toMatchObject({ execution: expect.stringMatching(/^0x/) })
  })

  it("refuses codes that aren't another guardian's two approvals", async () => {
    const request = requestOf(either, bob.address)
    const outsider = privateKeyToAccount(toHex(0xbadn, { size: 32 }))
    // A key that isn't one of the guardians.
    await expect(
      parseSliceWalletRecoveryApprovalCode({
        code: await signSliceWalletRecoveryApproval({
          guardian: outsider.address,
          request,
          signTypedData: (typedData) => outsider.signTypedData(typedData)
        }),
        recoveryGuardians: either,
        request
      })
    ).rejects.toThrow("can’t recover this account")
    // The finalizer's own.
    await expect(approvalsOf(request, either, ["bob"])).rejects.toThrow(
      "you sign last"
    )
    // Three approvals, or one, is no guardian's code.
    const [fromCarol] = await approvalsOf(request, either, ["carol"])
    const creation = fromCarol?.creation ?? "0x"
    const execution = fromCarol?.execution ?? "0x"
    for (const after of [concat([execution, execution]), "0x" as const]) {
      const signed = encodeSliceWalletRecoveryApprovalCode({
        creation,
        execution: after,
        request
      })
      await expect(
        parseSliceWalletRecoveryApprovalCode({
          code: signed,
          recoveryGuardians: either,
          request
        })
      ).rejects.toThrow("incomplete")
    }
    // Two guardians' approvals mixed.
    const [fromCode] = await approvalsOf(request, either, ["code"])
    await expect(
      parseSliceWalletRecoveryApprovalCode({
        code: encodeSliceWalletRecoveryApprovalCode({
          creation,
          execution: fromCode?.execution ?? "0x",
          request
        }),
        recoveryGuardians: either,
        request
      })
    ).rejects.toThrow("mixes two wallets’ signatures")
  })
})
