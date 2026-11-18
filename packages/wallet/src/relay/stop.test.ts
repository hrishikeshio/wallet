import { describe, expect, test } from "bun:test"
import { type Hex, toHex } from "viem"
import { encodeKernelCalls } from "../kernel/execution"
import {
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDevicePermissionId,
  sliceWalletDeviceApprovalLimit
} from "../protocol/devicePermission"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey,
  getKernelValidatorNonceKey
} from "../protocol/kernel"
import type { SliceWalletAccountTargetRow } from "../protocol/types/accountTarget"
import {
  buildRecoveryCancelCall,
  buildRecoveryRequestBurnCalls
} from "../recovery"
import {
  parseSliceWalletRecoveryStopEntry,
  serializeSliceWalletRecoveryStopEntry,
  verifySliceWalletRecoveryStopEntry
} from "../recoveryStop"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import type {
  SliceWalletRelayChainRefusal,
  SliceWalletRelayOperationCandidate,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey,
  SliceWalletRelayPlan,
  SliceWalletRelayStep
} from "../types/relay"
import { sliceWalletRelayLimits } from "./limits"
import {
  getSliceWalletRelayStoredOperation,
  getSliceWalletRelayStoredStops,
  isSliceWalletRelayChangeNonce,
  parseSliceWalletRelayOperation
} from "./operation"
import {
  getSliceWalletRelayScope,
  listSliceWalletRelaySteps,
  planSliceWalletRelay
} from "./plan"
import {
  showsSliceWalletRelayEffect,
  simulateSliceWalletRelay
} from "./simulation"
import {
  isSliceWalletRelayStopNonce,
  readSliceWalletRelayStopOperation
} from "./stop"
import {
  account,
  approve,
  chainId,
  chainWith,
  createRelayChainNode,
  creation,
  credentialOf,
  deviceKeyOf,
  idOrigin,
  laterMain,
  main,
  markersOf,
  nonceOf,
  phone,
  readState,
  recovery,
  requestKeyOf,
  requestOf,
  rowOf,
  signOperation,
  signStop,
  spare,
  stopEntryOf,
  stopKeyOf,
  stopOperation,
  storedRow,
  tablet,
  targetOf,
  targetOperation
} from "./test/relayFixtures"
import { buildSliceWalletRelayTransactions } from "./transactions"

type Chain = ReturnType<typeof chainWith>

const request = requestOf()
const rootStop = await signStop({ by: main })
const deviceStop = await signStop({ by: phone, kind: "device" })
/** The main passkey's second stop on the same nonce key. */
const laterStop = await signStop({ by: main, sequence: 1n })
/** A device's stop of another request. */
const tabletStop = await signStop({
  by: tablet,
  kind: "device",
  request: requestOf(7n)
})
const phoneByMain = await approve(main, phone)
const passkeys = [rowOf(main), rowOf(phone, { approvals: [phoneByMain] })]
const sender = "0x00000000000000000000000000000000000000f1" as const

/** A chain with EntryPoint's sequences set on some keys. */
const standing = (
  chain: Chain,
  sequences: readonly (readonly [bigint, bigint])[]
) => {
  chain.model.mutate(({ nonces }) => {
    for (const [key, sequence] of sequences) nonces.set(key, sequence)
  })
  return chain
}

const parse = (
  operation: SliceWalletRelayOperationRequest,
  given: Partial<Parameters<typeof parseSliceWalletRelayOperation>[0]> = {}
) =>
  parseSliceWalletRelayOperation({
    account,
    idOrigin,
    operation,
    passkeys,
    row: null,
    ...given
  })
const refusal = (
  operation: SliceWalletRelayOperationRequest,
  given?: Partial<Parameters<typeof parseSliceWalletRelayOperation>[0]>
) => {
  const parsed = parse(operation, given)
  return "refused" in parsed ? parsed.refused : "admitted"
}
/** A stop's operation with fields of its own, signed as it was. */
const withFields = (
  fields: Partial<SliceWalletRecoveryStop["userOperation"]>,
  stop = rootStop
) =>
  stopOperation({
    signer: stop.signer,
    userOperation: { ...stop.userOperation, ...fields }
  })
/** A stop as one of a request's operations, admitted. */
const candidate = (
  stop: SliceWalletRecoveryStop,
  rows: readonly SliceWalletRelayPasskey[] = passkeys
): SliceWalletRelayOperationCandidate => {
  const parsed = parse(stopOperation(stop), { passkeys: rows })
  if (!("operation" in parsed))
    throw new Error(`The stop is refused: ${parsed.refused}.`)
  return { operation: parsed.operation, source: 0 }
}

const planOn = async (
  chain: Chain,
  {
    install,
    operation = null,
    row = null,
    rows = passkeys,
    stops = []
  }: {
    install?: readonly Hex[]
    operation?: SliceWalletRelayOperationCandidate | null
    row?: SliceWalletAccountTargetRow | null
    rows?: readonly SliceWalletRelayPasskey[]
    stops?: readonly SliceWalletRecoveryStop[]
  } = {}
) =>
  planSliceWalletRelay({
    sponsored: true,
    account,
    chainId,
    creation,
    idOrigin,
    ...(install === undefined ? {} : { install }),
    operation,
    passkeys: rows,
    row,
    state: await readState(
      chain,
      getSliceWalletRelayScope({
        creation,
        passkeys: rows,
        row,
        stops: [
          ...(operation?.operation.kind === "stop"
            ? [operation.operation]
            : []),
          ...stops
        ]
      })
    ),
    stops
  })
const kinds = (plan: SliceWalletRelayPlan) =>
  plan.status === "planned" ? plan.steps.map(({ kind }) => kind) : plan
const sources = (plan: SliceWalletRelayPlan) =>
  plan.status === "planned"
    ? plan.steps.flatMap((step) =>
        step.kind === "operation" ? [step.source] : []
      )
    : plan
const refusedWith = (
  reason: SliceWalletRelayChainRefusal
): SliceWalletRelayPlan => ({ reason, status: "refused" })

describe("the keys a stop runs on", () => {
  test("are the root's and a permission's replayable keys under a request's nonce key", () => {
    expect(isSliceWalletRelayStopNonce(rootStop.userOperation.nonce)).toBe(true)
    expect(isSliceWalletRelayStopNonce(deviceStop.userOperation.nonce)).toBe(
      true
    )
    expect(isSliceWalletRelayStopNonce(laterStop.userOperation.nonce)).toBe(
      true
    )
    expect(
      isSliceWalletRelayStopNonce(
        getKernelReplayableRootNonceKey(65_535n) << 64n
      )
    ).toBe(true)
    // No stop's key is a change's, and no change's a stop's.
    for (const stop of [rootStop, deviceStop])
      expect(isSliceWalletRelayChangeNonce(stop.userOperation.nonce)).toBe(
        false
      )
    for (const nonce of [nonceOf(main, "root"), nonceOf(phone, "device", 4n)])
      expect(isSliceWalletRelayStopNonce(nonce)).toBe(false)
  })

  test("are no other: not the ordinary mode, enable mode, a validator's key or another form", () => {
    const permissionId = getSliceWalletDevicePermissionId(
      phone.credentialIdHash
    )
    for (const key of [
      getKernelRootNonceKey(7n),
      getKernelPermissionNonceKey({ customKey: 7n, permissionId }),
      getKernelPermissionNonceKey({
        customKey: 7n,
        enable: true,
        enableReplayable: true,
        permissionId,
        replayable: true
      }),
      getKernelValidatorNonceKey({
        customKey: 7n,
        replayable: true,
        validator: account
      }),
      // The bytes Kernel ignores are zero in the one form taken.
      stopKeyOf(main) | (1n << 16n),
      stopKeyOf(phone, "device") | (1n << 16n)
    ])
      expect(isSliceWalletRelayStopNonce(key << 64n)).toBe(false)
    expect(isSliceWalletRelayStopNonce(-1n)).toBe(false)
    expect(isSliceWalletRelayStopNonce(1n << 256n)).toBe(false)
  })
})

describe("admitting a stop to the relayer", () => {
  test("admits the two burns of one request, signed by the main passkey or a device, with no target stored", () => {
    for (const stop of [rootStop, deviceStop, laterStop])
      expect(parse(stopOperation(stop, [1, chainId]))).toEqual({
        operation: {
          chainIds: [1, chainId],
          kind: "stop",
          request,
          signer: stop.signer,
          userOperation: stop.userOperation
        }
      })
    expect(
      readSliceWalletRelayStopOperation({ idOrigin, operation: rootStop })
    ).toEqual({ kind: "stop", request })
  })

  test("refuses a fee, gas above the terms and another account's stop by their own names", () => {
    // A stop's key takes no change: a stop with a fee is no kind at all.
    expect(refusal(withFields({ maxFeePerGas: 1n }))).toBe("not_admitted")
    expect(refusal(withFields({ maxPriorityFeePerGas: 1n }))).toBe(
      "fee_above_cap"
    )
    expect(refusal(withFields({ callGasLimit: 1_000_001n }))).toBe(
      "gas_above_cap"
    )
    expect(refusal(withFields({ verificationGasLimit: 800_001n }))).toBe(
      "gas_above_cap"
    )
    expect(
      refusal(
        withFields({ sender: "0x00000000000000000000000000000000000000b2" })
      )
    ).toBe("not_account_operation")
  })

  test("refuses anything wider than the two burns on the signer's own key", () => {
    const [burn] = buildRecoveryRequestBurnCalls(request)
    const [other] = buildRecoveryRequestBurnCalls(requestOf(7n))
    if (burn === undefined || other === undefined) throw new Error("No burn.")
    const cancel = buildRecoveryCancelCall({
      account,
      callData: "0x",
      nonce: requestKeyOf() << 64n,
      permissionId: recovery.permissionId
    })
    const [marker] = markersOf(targetOf())
    if (marker === undefined) throw new Error("No marker.")
    const approvalBurn = encodeSliceWalletDeviceApprovalBurnCall({
      account,
      permissionId: getSliceWalletDevicePermissionId(spare.credentialIdHash)
    })
    for (const calls of [
      [burn, burn, burn],
      [burn, burn, cancel],
      [burn, burn, marker],
      [burn, burn, approvalBurn],
      [burn],
      [burn, other],
      [other, other]
    ]) {
      const operation = withFields({ callData: encodeKernelCalls(calls) })
      expect(refusal(operation)).toBe("not_admitted")
      expect(
        readSliceWalletRelayStopOperation({ idOrigin, operation })
      ).toBeNull()
    }
    // A key that is not the request's, or not the signer's own.
    for (const key of [
      getKernelReplayableRootNonceKey(7n),
      requestKeyOf(),
      stopKeyOf(phone, "device")
    ])
      expect(refusal(withFields({ nonce: key << 64n }))).toBe("not_admitted")
    // The signer's key 0 with this call data is a change with no markers.
    expect(refusal(withFields({ nonce: nonceOf(main, "root") }))).toBe(
      "not_admitted"
    )
    expect(
      refusal(withFields({ nonce: nonceOf(phone, "device") }, deviceStop))
    ).toBe("not_admitted")
  })

  test("refuses a signature that is not the signer's", async () => {
    const byLater = await signStop({ by: laterMain })
    const forged = withFields({ signature: byLater.userOperation.signature })
    expect(refusal(forged)).toBe("signature_invalid")
    expect(
      readSliceWalletRelayStopOperation({ idOrigin, operation: forged })
    ).toEqual({ refused: "signature_invalid" })
    expect(
      refusal(
        stopOperation(
          await signStop({ by: main, origin: "https://id.example.com" })
        )
      )
    ).toBe("signature_invalid")
    // Signed for another request.
    const other = await signStop({ by: main, request: requestOf(7n) })
    expect(
      refusal(withFields({ signature: other.userOperation.signature }))
    ).toBe("signature_invalid")
  })

  test("refuses a signer the rows do not hold, and one the account removed", async () => {
    expect(refusal(stopOperation(await signStop({ by: laterMain })))).toBe(
      "signer_unknown"
    )
    expect(
      refusal(stopOperation(rootStop), {
        passkeys: [{ ...rowOf(main), credential: credentialOf(laterMain) }]
      })
    ).toBe("signer_unknown")
    expect(
      refusal(stopOperation(deviceStop), {
        passkeys: [rowOf(main), rowOf(phone, { removed: true })]
      })
    ).toBe("signer_removed")
  })
})

describe("the account's stored stops", () => {
  test("are the entries that read as its own stops, whoever signed them", async () => {
    const byLater = await signStop({ by: laterMain, request: requestOf(7n) })
    const entries = [rootStop, deviceStop, byLater].map(stopEntryOf)
    // No row is asked about: a removed signer's stop is still the account's.
    expect(
      getSliceWalletRelayStoredStops({ account, entries, idOrigin })
    ).toEqual([rootStop, deviceStop, byLater])
  })

  test("leave out what is no stop, nobody's, or another account's", async () => {
    const [burn] = buildRecoveryRequestBurnCalls(request)
    if (burn === undefined) throw new Error("No burn.")
    // The evidence of a fee-paying stop: the same burns on the signer's key 0.
    const evidence = stopEntryOf(withFields({ nonce: nonceOf(main, "root") }))
    const forged = stopEntryOf(
      withFields({
        signature: (await signStop({ by: laterMain })).userOperation.signature
      })
    )
    expect(
      getSliceWalletRelayStoredStops({
        account,
        entries: [
          evidence,
          forged,
          { ...stopEntryOf(rootStop), chainId: null },
          null,
          stopEntryOf(deviceStop)
        ],
        idOrigin
      })
    ).toEqual([deviceStop])
    expect(
      getSliceWalletRelayStoredStops({
        account: "0x00000000000000000000000000000000000000b2",
        entries: [stopEntryOf(rootStop)],
        idOrigin
      })
    ).toEqual([])
    expect(
      getSliceWalletRelayStoredStops({
        account,
        entries: [stopEntryOf(rootStop)],
        idOrigin: "https://id.example.com"
      })
    ).toEqual([])
  })

  test("never hold the evidence of a fee-paying stop, however validly signed", async () => {
    // One operation of a stop made as an account change: the same two
    // burns on the signer's change key, with a fee. It is an entry of the
    // account's list, and its bytes run only where they were signed for.
    const evidence = serializeSliceWalletRecoveryStopEntry({
      signer: rootStop.signer,
      userOperation: await signOperation({
        by: main,
        calls: buildRecoveryRequestBurnCalls(request),
        fields: { maxFeePerGas: 1_000_000_000n }
      })
    })
    expect(parseSliceWalletRecoveryStopEntry(evidence).form).toBe("evidence")
    expect(
      verifySliceWalletRecoveryStopEntry({
        entry: parseSliceWalletRecoveryStopEntry(evidence),
        idOrigin
      })
    ).toBe(true)
    expect(
      getSliceWalletRelayStoredStops({
        account,
        entries: [evidence, stopEntryOf(deviceStop), evidence],
        idOrigin
      })
    ).toEqual([deviceStop])
    expect(
      getSliceWalletRelayStoredStops({ account, entries: [evidence], idOrigin })
    ).toEqual([])
  })

  test("are at most as many as an account keeps", () => {
    const entry = stopEntryOf(rootStop)
    const { storedStops } = sliceWalletRelayLimits
    expect(
      getSliceWalletRelayStoredStops({
        account,
        entries: Array(storedStops).fill(entry),
        idOrigin
      })
    ).toHaveLength(storedStops)
    expect(
      getSliceWalletRelayStoredStops({
        account,
        entries: Array(storedStops + 1).fill(entry),
        idOrigin
      })
    ).toEqual([])
  })

  test("are never taken for the stored proof", () => {
    const parsed = parse(stopOperation(rootStop))
    if (!("operation" in parsed)) throw new Error("The stop is refused.")
    expect(
      getSliceWalletRelayStoredOperation({
        account,
        chainIds: [chainId],
        idOrigin,
        passkeys,
        row: {
          proof: { chainId: null, ...stopOperation(rootStop) },
          target: targetOf()
        } as SliceWalletAccountTargetRow
      })
    ).toBeNull()
  })
})

describe("the relayer's plan for a stop", () => {
  test("sends it where the chain holds its signer, whatever the request's key ran", async () => {
    expect(
      await planOn(chainWith(), { operation: candidate(rootStop) })
    ).toEqual({
      status: "planned",
      steps: [{ kind: "operation", ...candidate(rootStop) }]
    })
    // The proposal ran here, and the signer's own changes: neither matters.
    expect(
      kinds(
        await planOn(
          standing(chainWith([phone]), [
            [requestKeyOf(), 1n],
            [nonceOf(phone, "device") >> 64n, 3n]
          ]),
          { operation: candidate(deviceStop) }
        )
      )
    ).toEqual(["operation"])
  })

  test("needs no target, no version and no floor", async () => {
    // The account has a target the chain is behind, and a raised floor.
    const target = targetOf({ version: 3 })
    const row = storedRow(target, await targetOperation({ by: main, target }))
    const chain = chainWith()
    chain.model.mutate(({ setInstallFloor }) => setInstallFloor(5n))
    expect(
      kinds(await planOn(chain, { operation: candidate(rootStop), row }))
    ).toEqual(["operation"])
  })

  test("answers a chain without code with its own reason, and deploys nothing", async () => {
    for (const operation of [candidate(rootStop), candidate(deviceStop)])
      expect(await planOn(chainWith([], false), { operation })).toEqual(
        refusedWith("no_code")
      )
    // Not for the passkeys the same request names, either.
    expect(
      await planOn(chainWith([], false), {
        install: [phone.credentialIdHash],
        operation: candidate(rootStop)
      })
    ).toEqual(refusedWith("no_code"))
    // With no creation at hand, the reason is still the stop's.
    expect(
      planSliceWalletRelay({
        sponsored: true,
        account,
        chainId,
        creation: null,
        idOrigin,
        operation: candidate(rootStop),
        passkeys,
        row: null,
        state: await readState(
          chainWith([], false),
          getSliceWalletRelayScope({
            creation: null,
            passkeys,
            row: null,
            stops: [rootStop]
          })
        )
      })
    ).toEqual(refusedWith("no_code"))
  })

  test("is current where a stop at sequence 0 finds the request's key at 2 or more", async () => {
    for (const stands of [2n, 3n])
      expect(
        await planOn(standing(chainWith(), [[requestKeyOf(), stands]]), {
          operation: candidate(rootStop)
        })
      ).toEqual({ status: "current" })
    // The same stop again, after it ran: its own key is spent too.
    expect(
      await planOn(
        standing(chainWith(), [
          [requestKeyOf(), 2n],
          [stopKeyOf(main), 1n]
        ]),
        { operation: candidate(rootStop) }
      )
    ).toEqual({ status: "current" })
    // The named passkeys are still installed.
    expect(
      kinds(
        await planOn(standing(chainWith(), [[requestKeyOf(), 2n]]), {
          install: [phone.credentialIdHash],
          operation: candidate(rootStop)
        })
      )
    ).toEqual(["install"])
  })

  test("sends a stop at a later sequence wherever its nonce is the next", async () => {
    // The request was signed again where the first stop left the key.
    expect(
      kinds(
        await planOn(
          standing(chainWith(), [
            [requestKeyOf(), 3n],
            [stopKeyOf(main), 1n]
          ]),
          { operation: candidate(laterStop) }
        )
      )
    ).toEqual(["operation"])
    // It ran: nothing to send.
    expect(
      await planOn(
        standing(chainWith(), [
          [requestKeyOf(), 5n],
          [stopKeyOf(main), 2n]
        ]),
        { operation: candidate(laterStop) }
      )
    ).toEqual({ status: "current" })
    // The first stop never reached this chain.
    expect(
      await planOn(chainWith(), { operation: candidate(laterStop) })
    ).toEqual(refusedWith("nonce_mismatch"))
  })

  test("refuses a stop at sequence 0 whose key another stop took, the request not being ended", async () => {
    expect(
      await planOn(standing(chainWith(), [[stopKeyOf(main), 1n]]), {
        operation: candidate(rootStop)
      })
    ).toEqual(refusedWith("nonce_mismatch"))
  })

  test("installs first a signer that is only approved, once", async () => {
    const operation = candidate(deviceStop)
    const plan = await planOn(chainWith(), { operation })
    expect(plan).toEqual({
      status: "planned",
      steps: [
        {
          approval: phoneByMain,
          credential: credentialOf(phone),
          kind: "install"
        },
        { kind: "operation", ...operation }
      ]
    })
    expect(
      kinds(
        await planOn(chainWith(), {
          install: [phone.credentialIdHash],
          operation
        })
      )
    ).toEqual(["install", "operation"])
  })

  test("refuses a signer the chain does not hold the way it signed", async () => {
    // A device with no approval the chain's root signed.
    const unapproved = [rowOf(main), rowOf(phone)]
    expect(
      await planOn(chainWith(), {
        operation: candidate(deviceStop, unapproved),
        rows: unapproved
      })
    ).toEqual(refusedWith("signer_without_authority"))
    // A spent approval.
    const spent = chainWith()
    spent.model.mutate(({ installNonces }) =>
      installNonces.set(deviceKeyOf(phone), 1n)
    )
    expect(await planOn(spent, { operation: candidate(deviceStop) })).toEqual(
      refusedWith("signer_without_authority")
    )
    // The main passkey's stop where another passkey is the chain's root.
    const rows = [...passkeys, rowOf(laterMain)]
    expect(
      await planOn(chainWith(), {
        operation: candidate(await signStop({ by: laterMain }), rows),
        rows
      })
    ).toEqual(refusedWith("signer_without_authority"))
  })
})

describe("the relayer's plan with stored stops", () => {
  test("sends the first that has something to do on a chain no operation names", async () => {
    const stops = [rootStop, tabletStop, deviceStop]
    const plan = await planOn(chainWith([tablet]), { stops })
    expect(sources(plan)).toEqual(["stop"])
    expect(plan.status === "planned" && plan.steps[0]).toMatchObject({
      operation: {
        chainIds: [chainId],
        kind: "stop",
        request,
        signer: rootStop.signer
      }
    })
    // The first is ended here: the next one that can run is sent.
    const ended = standing(chainWith([tablet]), [[requestKeyOf(), 2n]])
    const next = await planOn(ended, { stops })
    expect(next.status === "planned" && next.steps).toMatchObject([
      { operation: { request: requestOf(7n), signer: tabletStop.signer } }
    ])
    // Nothing to do for any: the chain is current.
    expect(
      await planOn(
        standing(chainWith([tablet]), [
          [requestKeyOf(), 2n],
          [requestKeyOf(requestOf(7n)), 3n]
        ]),
        { stops }
      )
    ).toEqual({ status: "current" })
  })

  test("sends a removed signer's stop where the chain still holds it, and installs none", async () => {
    const rows = [
      rowOf(main),
      rowOf(phone, { approvals: [phoneByMain], removed: true })
    ]
    // Installed on a chain the removal missed: its stop runs there.
    expect(
      sources(await planOn(chainWith([phone]), { rows, stops: [deviceStop] }))
    ).toEqual(["stop"])
    // Only approved: a removed passkey is never installed for it.
    expect(await planOn(chainWith(), { rows, stops: [deviceStop] })).toEqual({
      status: "current"
    })
    // The same holds with no row at hand at all.
    expect(
      sources(
        await planOn(chainWith([phone]), {
          rows: [rowOf(main)],
          stops: [deviceStop]
        })
      )
    ).toEqual(["stop"])
    expect(
      await planOn(chainWith(), { rows: [rowOf(main)], stops: [deviceStop] })
    ).toEqual({ status: "current" })
    // A row that holds another key for the signer's credential lends it no
    // approval: the stop's own key is the one an approval is for.
    expect(
      await planOn(chainWith(), {
        rows: [
          rowOf(main),
          {
            ...rowOf(phone, { approvals: [phoneByMain] }),
            credential: {
              credentialIdHash: phone.credentialIdHash,
              publicKey: tablet.publicKey
            }
          }
        ],
        stops: [deviceStop]
      })
    ).toEqual({ status: "current" })
    // A signer that is not removed is installed first.
    expect(kinds(await planOn(chainWith(), { stops: [deviceStop] }))).toEqual([
      "install",
      "operation"
    ])
  })

  test("passes over a stop of another account, and one whose signer has no authority", async () => {
    const foreign: SliceWalletRecoveryStop = {
      ...rootStop,
      userOperation: {
        ...rootStop.userOperation,
        sender: "0x00000000000000000000000000000000000000b2"
      }
    }
    expect(await planOn(chainWith(), { stops: [foreign] })).toEqual({
      status: "current"
    })
    expect(
      sources(
        await planOn(chainWith(), {
          stops: [await signStop({ by: laterMain }), foreign, rootStop]
        })
      )
    ).toEqual(["stop"])
  })

  test("deploys nothing for them, and leaves them for the chain once it has the account", async () => {
    // The chain is named alone: the deployment is the request's own.
    expect(
      kinds(await planOn(chainWith([], false), { stops: [rootStop] }))
    ).toEqual(["deploy"])
  })

  test("comes before the stored proof, and never beside an operation the request names", async () => {
    const removal = targetOf({
      removed: [
        {
          credentialIdHash: spare.credentialIdHash,
          version: 1
        }
      ]
    })
    const burns = Array.from(
      { length: sliceWalletDeviceApprovalLimit },
      (_, approvalIndex) =>
        encodeSliceWalletDeviceApprovalBurnCall({
          account,
          approvalIndex,
          permissionId: getSliceWalletDevicePermissionId(spare.credentialIdHash)
        })
    )
    const signed = await targetOperation({
      by: main,
      calls: burns,
      target: removal
    })
    const row = storedRow(removal, signed)
    const rows = [...passkeys, rowOf(spare, { removed: true })]
    const proof = parseSliceWalletRelayOperation({
      account,
      idOrigin,
      operation: signed,
      passkeys: rows,
      row
    })
    if (!("operation" in proof)) throw new Error("The proof is refused.")
    const stored = { operation: proof.operation, source: "stored" as const }
    expect(
      sources(
        await planOn(chainWith(), {
          operation: stored,
          row,
          rows,
          stops: [rootStop]
        })
      )
    ).toEqual(["stop"])
    // The stop has nothing to do: the stored proof is the chain's operation.
    expect(
      sources(
        await planOn(standing(chainWith(), [[requestKeyOf(), 2n]]), {
          operation: stored,
          row,
          rows,
          stops: [rootStop]
        })
      )
    ).toEqual(["stored"])
    // An operation of the request's own is the chain's one operation.
    expect(
      sources(
        await planOn(chainWith(), {
          operation: { operation: proof.operation, source: 0 },
          row,
          rows,
          stops: [rootStop]
        })
      )
    ).toEqual([0])
  })

  test("are bounded, in the plan and in the read", async () => {
    const many = Array(sliceWalletRelayLimits.storedStops + 1).fill(rootStop)
    // The read covers the stop: only the count is past the bound.
    const state = await readState(
      chainWith(),
      getSliceWalletRelayScope({
        creation,
        passkeys,
        row: null,
        stops: [rootStop]
      })
    )
    const planWith = (stops: readonly SliceWalletRecoveryStop[]) =>
      planSliceWalletRelay({
        sponsored: true,
        account,
        chainId,
        creation,
        idOrigin,
        passkeys,
        row: null,
        state,
        stops
      })
    expect(() => planWith(many)).toThrow("no more stops")
    expect(sources(planWith(many.slice(1)))).toEqual(["stop"])
    expect(() =>
      getSliceWalletRelayScope({
        creation,
        passkeys,
        row: null,
        stops: [...many, rootStop]
      })
    ).toThrow()
  })

  test("are among the steps a request can come to, with their signers' installations", async () => {
    const rows = [
      rowOf(main),
      rowOf(phone, { approvals: [phoneByMain] }),
      rowOf(tablet, { approvals: [await approve(main, tablet)], removed: true })
    ]
    const list = (
      given: Partial<Parameters<typeof listSliceWalletRelaySteps>[0]> = {}
    ) =>
      listSliceWalletRelaySteps({
        account,
        chainId,
        creation: null,
        passkeys: rows,
        sponsored: true,
        stops: [rootStop, deviceStop, tabletStop],
        ...given
      })
    const steps = list()
    expect(steps.map(({ kind }) => kind)).toEqual([
      "install",
      "operation",
      "operation",
      "operation"
    ])
    expect(
      steps.flatMap((step: SliceWalletRelayStep) =>
        step.kind === "operation" ? [step.source] : []
      )
    ).toEqual(["stop", "stop", "stop"])
    // The removed tablet is never installed; the phone is, from its approval.
    expect(steps[0]).toEqual({
      approval: phoneByMain,
      credential: credentialOf(phone),
      kind: "install"
    })
    // Beside an operation the request names, no stored stop is a step.
    expect(
      list({ operation: candidate(rootStop) }).map(({ kind }) => kind)
    ).toEqual(["operation"])
  })
})

describe("a stop's effect", () => {
  const step = (stop: SliceWalletRecoveryStop): SliceWalletRelayStep => ({
    kind: "operation",
    ...candidate(stop)
  })
  const scope = getSliceWalletRelayScope({
    creation,
    passkeys,
    row: null,
    stops: [rootStop, deviceStop]
  })
  const shows = async (before: Chain, after: Chain | null, given = rootStop) =>
    showsSliceWalletRelayEffect({
      account,
      before: await readState(before, scope),
      creation,
      idOrigin,
      row: null,
      state: await readState(after ?? before, scope),
      step: step(given)
    })

  test("is the request's key two higher than just before it, wherever it stood", async () => {
    for (const stood of [0n, 1n, 2n, 3n])
      expect(
        await shows(
          standing(chainWith(), [[requestKeyOf(), stood]]),
          standing(chainWith(), [[requestKeyOf(), stood + 2n]])
        )
      ).toBe(true)
  })

  test("is missing where the key did not move by two", async () => {
    // The operation validated and its calls reverted; one burn; three.
    for (const moved of [0n, 1n, 3n])
      expect(
        await shows(
          standing(chainWith(), [[requestKeyOf(), 1n]]),
          standing(chainWith(), [[requestKeyOf(), 1n + moved]])
        )
      ).toBe(false)
    // Another request's key moved.
    expect(
      await shows(
        chainWith(),
        standing(chainWith(), [[requestKeyOf(requestOf(7n)), 2n]])
      )
    ).toBe(false)
  })

  test("is never shown without the state before it", async () => {
    const state = await readState(
      standing(chainWith(), [[requestKeyOf(), 2n]]),
      scope
    )
    expect(
      showsSliceWalletRelayEffect({
        account,
        creation,
        idOrigin,
        row: null,
        state,
        step: step(rootStop)
      })
    ).toBe(false)
  })
})

describe("simulating a stop", () => {
  const simulate = async (
    chain: Chain,
    operation: SliceWalletRelayOperationCandidate,
    node = createRelayChainNode(chain)
  ) => {
    const scope = getSliceWalletRelayScope({
      creation,
      passkeys,
      row: null,
      stops: operation.operation.kind === "stop" ? [operation.operation] : []
    })
    const plan = planSliceWalletRelay({
      sponsored: true,
      account,
      chainId,
      creation,
      idOrigin,
      operation,
      passkeys,
      row: null,
      state: await readState(chain, scope)
    })
    if (plan.status !== "planned") throw new Error("Nothing is planned.")
    const transactions = buildSliceWalletRelayTransactions({
      account,
      chainId,
      creation,
      sender,
      steps: plan.steps
    })
    return {
      node,
      plan,
      simulation: await simulateSliceWalletRelay({
        account,
        chainId,
        // The node as the client a simulation asks: one request at a time.
        client: {
          request: ({
            method,
            params
          }: {
            method: string
            params: readonly unknown[]
          }) => node.request(method, params)
        } as never,
        creation,
        idOrigin,
        row: null,
        scope,
        sender,
        steps: plan.steps,
        transactions
      }),
      transactions
    }
  }

  test("reads the state just before it, and sends it as one more handleOps", async () => {
    const chain = standing(chainWith(), [[requestKeyOf(), 1n]])
    const { node, simulation, transactions } = await simulate(
      chain,
      candidate(rootStop)
    )
    expect(transactions).toHaveLength(1)
    expect(transactions[0]?.gas).toBe(2_000_000n)
    const [simulated] = (node.requests.at(-1)?.params ?? []) as [
      { blockStateCalls: [{ calls: { to: Hex }[] }] }
    ]
    // The state, the stop, the state.
    expect(simulated.blockStateCalls[0].calls).toHaveLength(3)
    expect(simulation.ok).toBe(true)
    if (!simulation.ok) return
    expect(simulation.state.nonces.get(requestKeyOf())).toBe(3n)
    expect(simulation.state.nonces.get(stopKeyOf(main))).toBe(1n)
    // A simulation changes nothing.
    expect(chain.model.snapshot().nonces.get(requestKeyOf())).toBe(1n)
  })

  test("installs an approved signer first, in the same simulation", async () => {
    const { plan, simulation } = await simulate(
      chainWith(),
      candidate(deviceStop)
    )
    expect(plan.steps.map(({ kind }) => kind)).toEqual(["install", "operation"])
    expect(simulation.ok).toBe(true)
  })

  test("answers a stop whose burns did not run as an effect missing", async () => {
    const chain = chainWith()
    const node = createRelayChainNode(chain)
    const request = node.request
    // The chain includes the operation and reverts its calls.
    node.request = async (method, params) => {
      if (method !== "eth_simulateV1") return request(method, params)
      const answer = (await request(method, params)) as [
        { calls: { returnData: Hex }[] }
      ]
      const [before] = answer[0].calls
      const last = answer[0].calls.at(-1)
      if (before === undefined || last === undefined)
        throw new Error("No read.")
      last.returnData = before.returnData
      return answer
    }
    const { simulation } = await simulate(chain, candidate(rootStop), node)
    expect(simulation).toEqual({
      failed: 0,
      ok: false,
      reason: "effect_missing"
    })
  })

  test("answers a stop the chain refuses as a call that failed", async () => {
    const chain = chainWith()
    const node = createRelayChainNode(chain)
    const request = node.request
    // Another sender ran the same bytes between the read and the simulation.
    node.request = async (method, params) => {
      if (method === "eth_simulateV1") standing(chain, [[stopKeyOf(main), 1n]])
      return request(method, params)
    }
    const { simulation } = await simulate(chain, candidate(rootStop), node)
    expect(simulation).toEqual({ failed: 0, ok: false, reason: "call_failed" })
  })
})

describe("a stop's transaction", () => {
  test("is the operation's handleOps, with the gas its signed limits ask for", () => {
    const [transaction] = buildSliceWalletRelayTransactions({
      account,
      chainId,
      creation,
      sender,
      steps: [{ kind: "operation", ...candidate(rootStop) }]
    })
    expect(transaction?.kind).toBe("operation")
    expect(transaction?.gas).toBe(
      rootStop.userOperation.verificationGasLimit +
        rootStop.userOperation.callGasLimit +
        sliceWalletRelayLimits.operationOverheadGas
    )
    expect(toHex(transaction?.gas ?? 0n)).toBe(
      toHex(sliceWalletRelayLimits.transactionGas)
    )
  })
})
