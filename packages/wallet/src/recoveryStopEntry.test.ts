import { describe, expect, test } from "bun:test"
import { type Hex, size, toHex } from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { encodeKernelCalls } from "./kernel/execution"
import { getSliceWalletDevicePermissionId } from "./protocol/devicePermission"
import type { SliceKernelCall } from "./protocol/index"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "./protocol/kernel"
import {
  buildRecoveryCancelCall,
  buildRecoveryProposalCall,
  buildRecoveryRequestBurnCalls
} from "./recovery"
import {
  getSliceWalletRecoveryStopRequests,
  hashSliceWalletRecoveryStopEntry,
  parseSliceWalletRecoveryStop,
  parseSliceWalletRecoveryStopEntry,
  parseSliceWalletRecoveryStopEvidence,
  serializeSliceWalletRecoveryStopEntry,
  verifySliceWalletRecoveryStopEntry,
  verifySliceWalletRecoveryStopEvidence
} from "./recoveryStop"
import { sliceWalletRecoveryStopLimits } from "./recoveryStopLimits"
import { sliceWalletRelayLimits } from "./relay/limits"
import {
  account,
  chainId,
  credentialOf,
  idOrigin,
  installOf,
  laterMain,
  main,
  markersOf,
  nonceOf,
  type Passkey,
  phone,
  recovery,
  requestKeyOf,
  requestOf,
  signOperation,
  signStop,
  stopKeyOf,
  targetOf
} from "./relay/test/relayFixtures"
import { getSliceWalletReplayableOperationHash } from "./rotation/operation"
import type { SliceWalletRecoveryStop } from "./types/recoveryStop"

const gwei = 1_000_000_000n
const phoneId = getSliceWalletDevicePermissionId(phone.credentialIdHash)
const request = requestOf()
const other = requestOf(7n)
const burns = buildRecoveryRequestBurnCalls(request)
const [burn] = burns
const [otherBurn] = buildRecoveryRequestBurnCalls(other)
if (burn === undefined || otherBurn === undefined) throw new Error("No burn.")
/** The account's cancel of the request's proposal, at its execution's nonce. */
const cancel = buildRecoveryCancelCall({
  account,
  callData: "0xc0ffee",
  nonce: (requestKeyOf() << 64n) | 1n,
  permissionId: recovery.permissionId
})

/**
 * One signed operation of a stop made as an account change: `calls` on the
 * signer's change key, with a fee the account pays, as today's stop signs
 * one for a group of chains.
 */
const signEvidence = async ({
  by = main,
  calls = [cancel, ...burns],
  kind = "root",
  sequence = 2n
}: {
  by?: Passkey
  calls?: readonly SliceKernelCall[]
  kind?: "device" | "root"
  sequence?: bigint
} = {}) => ({
  signer: { ...credentialOf(by), kind },
  userOperation: await signOperation({
    by,
    calls: calls.map((call) => ({
      data: call.data ?? "0x",
      to: call.to,
      value: call.value ?? 0n
    })),
    fields: {
      callGasLimit: 2_400_000n,
      maxFeePerGas: 30n * gwei,
      maxPriorityFeePerGas: gwei,
      preVerificationGas: 150_000n,
      verificationGasLimit: 3_000_000n
    },
    kind,
    sequence
  })
})
type Signed = Awaited<ReturnType<typeof signEvidence>>

const rootEvidence = await signEvidence()
const deviceEvidence = await signEvidence({ by: phone, kind: "device" })
const rootStop = await signStop({ by: main })
const deviceStop = await signStop({ by: phone, kind: "device" })

const entryOf = (signed: Pick<Signed, "signer" | "userOperation">) =>
  serializeSliceWalletRecoveryStopEntry(signed)
/** An entry with fields of its own. Nothing past the shape is read. */
const entryWith = (
  fields: Record<string, unknown>,
  signed: Signed = rootEvidence
) => {
  const entry = entryOf(signed)
  return {
    signer: entry.signer,
    userOperation: { ...entry.userOperation, ...fields }
  }
}
const refuses = (entry: unknown) => {
  expect(() => parseSliceWalletRecoveryStopEvidence(entry)).toThrow()
  // No entry at all: it is no one-prompt stop either.
  expect(() => parseSliceWalletRecoveryStopEntry(entry)).toThrow()
}
const withCalls = (calls: readonly SliceKernelCall[]) =>
  entryWith({ callData: encodeKernelCalls(calls) })

describe("reading the evidence of a fee-paying stop", () => {
  test("answers the requests it ends and its signer, whatever its fee and gas", async () => {
    expect(parseSliceWalletRecoveryStopEvidence(entryOf(rootEvidence))).toEqual(
      { ...rootEvidence, requests: [request] }
    )
    expect(
      parseSliceWalletRecoveryStopEvidence(entryOf(deviceEvidence))
    ).toEqual({ ...deviceEvidence, requests: [request] })
    // Its fee and its gas are the account's own, and not judged: above the
    // relayer's terms, and with none at all.
    expect(rootEvidence.userOperation.callGasLimit).toBeGreaterThan(
      sliceWalletRelayLimits.operation.callGasLimit
    )
    expect(
      parseSliceWalletRecoveryStopEvidence(
        entryWith({ maxFeePerGas: "0x0", maxPriorityFeePerGas: "0x0" })
      ).requests
    ).toEqual([request])
    // Burns alone, two requests in one change, and a cancel for each.
    for (const [calls, requests] of [
      [burns, [request]],
      [
        [...burns, otherBurn, otherBurn],
        [request, other]
      ],
      [
        [otherBurn, cancel, burn, otherBurn, cancel, burn],
        [other, request]
      ],
      // A key burned three times ends its request once.
      [[burn, burn, burn], [request]],
      // One burned once ends none, beside one burned twice.
      [[...burns, otherBurn], [request]]
    ] as const)
      expect(
        parseSliceWalletRecoveryStopEvidence(withCalls(calls)).requests
      ).toEqual([...requests])
  })

  test("takes exactly a signer and its operation", () => {
    const entry = entryOf(rootEvidence)
    refuses({ ...entry, chainId: null })
    refuses({ ...entry, requests: [request] })
    refuses({ userOperation: entry.userOperation })
    refuses({ signer: entry.signer })
    refuses([entry])
    refuses(null)
    refuses(entryWith({ chainId: toHex(chainId) }))
    refuses(entryWith({ factory: account, factoryData: "0x" }))
    refuses(
      entryWith({
        paymaster: account,
        paymasterData: "0x",
        paymasterPostOpGasLimit: "0x0",
        paymasterVerificationGasLimit: "0x0"
      })
    )
    refuses({
      signer: { ...entry.signer, kind: "guardian" },
      userOperation: entry.userOperation
    })
  })

  test("refuses any call but the account's own proposal cancels and request burns", () => {
    const [marker] = markersOf(targetOf())
    const proposal = buildRecoveryProposalCall({
      callData: "0xc0ffee",
      nonce: (requestKeyOf() << 64n) | 1n,
      permissionId: recovery.permissionId
    })
    const key = (value: bigint): SliceKernelCall => ({
      ...burn,
      data: `0x0bd28e3b${toHex(value, { size: 32 }).slice(2)}` as Hex
    })
    const others: SliceKernelCall[] = [
      // What an account change may hold and a stop does not: a marker, an
      // install, a proposal.
      marker,
      installOf(phone),
      proposal,
      // A call with value, and one to another contract.
      { ...burn, value: 1n },
      { ...cancel, value: 1n },
      { ...burn, to: account },
      { ...cancel, to: entryPoint09Address },
      { data: "0x" as Hex, to: account, value: 0n },
      // A cancel of another account's proposal.
      buildRecoveryCancelCall({
        account: "0x00000000000000000000000000000000000000b2",
        callData: "0xc0ffee",
        nonce: (requestKeyOf() << 64n) | 1n,
        permissionId: recovery.permissionId
      }),
      // A burn of a key that is no request's: the signer's change key, a
      // root's key, another form of a permission's key, the ordinary mode.
      key(nonceOf(main, "root") >> 64n),
      key(nonceOf(phone, "device") >> 64n),
      key(getKernelReplayableRootNonceKey(7n)),
      key(requestKeyOf() | (1n << 16n)),
      key(
        getKernelPermissionNonceKey({
          customKey: 7n,
          permissionId: recovery.permissionId
        })
      ),
      // A call's data with bytes after it.
      { ...burn, data: `${burn.data}00` as Hex },
      { ...cancel, data: `${cancel.data}00` as Hex }
    ]
    for (const call of others) refuses(withCalls([...burns, call]))
    refuses(entryWith({ callData: "0x" }))
    // The same batch, with bytes after it.
    refuses(entryWith({ callData: `${rootEvidence.userOperation.callData}00` }))
  })

  test("refuses a change that burns no request's key twice", () => {
    for (const calls of [
      [cancel],
      [burn],
      [cancel, burn],
      [burn, otherBurn],
      [cancel, cancel]
    ])
      refuses(withCalls(calls))
  })

  test("refuses any nonce but the signer's own change key", async () => {
    const nonce = (key: bigint, sequence = 0n) => toHex((key << 64n) | sequence)
    // Under a request's own nonce key it is a one-prompt stop or nothing,
    // and these calls with a cancel are none.
    refuses(entryWith({ nonce: nonce(stopKeyOf(main)) }))
    refuses(entryWith({ nonce: nonce(getKernelReplayableRootNonceKey(7n)) }))
    // The request's own key, where its guardians' operations run.
    refuses(entryWith({ nonce: nonce(requestKeyOf()) }))
    // The ordinary mode, which names one chain.
    refuses(entryWith({ nonce: nonce(getKernelRootNonceKey()) }))
    refuses(
      entryWith(
        {
          nonce: nonce(
            getKernelPermissionNonceKey({
              permissionId: phoneId,
              replayable: false
            })
          )
        },
        deviceEvidence
      )
    )
    // Another validation than the signer's: a device's key for the main
    // passkey, the root's for a device, another device's.
    refuses(entryWith({ nonce: toHex(nonceOf(phone, "device")) }))
    refuses(entryWith({ nonce: toHex(nonceOf(main, "root")) }, deviceEvidence))
    refuses(
      entryWith({ nonce: toHex(nonceOf(laterMain, "device")) }, deviceEvidence)
    )
    // Any sequence of its key: EntryPoint took the next where it ran.
    for (const sequence of [0n, 9n])
      expect(
        parseSliceWalletRecoveryStopEvidence(
          entryOf(await signEvidence({ sequence }))
        ).requests
      ).toEqual([request])
  })

  test("holds an entry to the bounds of a stored stop", () => {
    const { callDataBytes, signatureBytes } = sliceWalletRecoveryStopLimits
    expect([callDataBytes, signatureBytes]).toEqual([4_096, 2_048])
    // Seventeen burns are 3,972 bytes; eighteen are past the bound.
    const within = encodeKernelCalls(Array(17).fill(burn))
    const past = encodeKernelCalls(Array(18).fill(burn))
    expect(size(within)).toBeLessThanOrEqual(callDataBytes)
    expect(size(past)).toBeGreaterThan(callDataBytes)
    expect(
      parseSliceWalletRecoveryStopEvidence(entryWith({ callData: within }))
        .requests
    ).toEqual([request])
    refuses(entryWith({ callData: past }))
    expect(
      parseSliceWalletRecoveryStopEvidence(
        entryWith({ signature: `0x${"00".repeat(signatureBytes)}` })
      ).requests
    ).toEqual([request])
    refuses(entryWith({ signature: `0x${"00".repeat(signatureBytes + 1)}` }))
  })
})

describe("verifying the evidence of a fee-paying stop", () => {
  const verify = (evidence: Pick<Signed, "signer" | "userOperation">) =>
    verifySliceWalletRecoveryStopEvidence({ evidence, idOrigin })

  test("takes the signer's own signature, as the main passkey and as a device", () => {
    expect(verify(rootEvidence)).toBe(true)
    expect(verify(deviceEvidence)).toBe(true)
  })

  test("refuses the signature of another passkey, at another origin, or under the other validation", async () => {
    const byLater = await signEvidence({ by: laterMain })
    expect(
      verify({
        signer: rootEvidence.signer,
        userOperation: {
          ...rootEvidence.userOperation,
          signature: byLater.userOperation.signature
        }
      })
    ).toBe(false)
    // The key the entry names is the one that must have signed.
    expect(
      verify({
        signer: { ...rootEvidence.signer, publicKey: laterMain.publicKey },
        userOperation: rootEvidence.userOperation
      })
    ).toBe(false)
    // A device's assertion alone, without its permission's encoding.
    const asRoot = await signEvidence({ by: phone })
    expect(
      verify({
        signer: deviceEvidence.signer,
        userOperation: {
          ...deviceEvidence.userOperation,
          signature: asRoot.userOperation.signature
        }
      })
    ).toBe(false)
    expect(
      verify({
        signer: rootEvidence.signer,
        userOperation: { ...rootEvidence.userOperation, signature: "0x" }
      })
    ).toBe(false)
  })

  test("refuses a signature made for another operation, and anything that is no evidence", async () => {
    const elsewhere = await signEvidence({ sequence: 3n })
    const wider = await signEvidence({
      calls: [...burns, otherBurn, otherBurn]
    })
    for (const { userOperation } of [elsewhere, wider])
      expect(
        verify({
          signer: rootEvidence.signer,
          userOperation: {
            ...rootEvidence.userOperation,
            signature: userOperation.signature
          }
        })
      ).toBe(false)
    // Every field the hash covers is signed: the fee among them.
    expect(
      verify({
        signer: rootEvidence.signer,
        userOperation: { ...rootEvidence.userOperation, maxFeePerGas: 1n }
      })
    ).toBe(false)
    // A validly signed change that is no stop, and a one-prompt stop.
    const change = await signEvidence({
      calls: [...burns, installOf(phone)]
    })
    expect(verify(change)).toBe(false)
    expect(verify(rootStop)).toBe(false)
  })
})

describe("an entry of an account's stored stops", () => {
  const entries = [rootStop, deviceStop, rootEvidence, deviceEvidence]

  test("is one of two forms, told by the nonce key its operation runs on", () => {
    expect(
      entries.map((entry) => parseSliceWalletRecoveryStopEntry(entryOf(entry)))
    ).toEqual([
      { form: "stop", ...rootStop },
      { form: "stop", ...deviceStop },
      { form: "evidence", ...rootEvidence, requests: [request] },
      { form: "evidence", ...deviceEvidence, requests: [request] }
    ])
    // A one-prompt stop is no evidence, and the evidence no one-prompt stop.
    expect(() =>
      parseSliceWalletRecoveryStopEvidence(entryOf(rootStop))
    ).toThrow()
    expect(() => parseSliceWalletRecoveryStop(entryOf(rootEvidence))).toThrow()
  })

  test("is neither for any other operation of the account", async () => {
    // A target's change, an install, and a stop's two burns with a marker.
    for (const calls of [
      markersOf(targetOf()),
      [installOf(phone)],
      [...burns, ...markersOf(targetOf())]
    ])
      expect(() =>
        parseSliceWalletRecoveryStopEntry(
          entryOf({
            signer: rootEvidence.signer,
            userOperation: {
              ...rootEvidence.userOperation,
              callData: encodeKernelCalls(calls)
            }
          })
        )
      ).toThrow()
    // A one-prompt stop with a fee, and one with a cancel beside its burns.
    for (const fields of [
      { maxFeePerGas: "0x1" },
      { callData: encodeKernelCalls([cancel, ...burns]) }
    ])
      expect(() =>
        parseSliceWalletRecoveryStopEntry({
          signer: entryOf(rootStop).signer,
          userOperation: { ...entryOf(rootStop).userOperation, ...fields }
        })
      ).toThrow()
  })

  test("is stored as plain JSON that reads back as it was", () => {
    for (const entry of entries) {
      const stored = JSON.parse(JSON.stringify(entryOf(entry))) as unknown
      expect(stored).toEqual(entryOf(entry))
      const { form: _form, ...read } = parseSliceWalletRecoveryStopEntry(stored)
      expect(entryOf(read)).toEqual(entryOf(entry))
    }
    expect(Object.keys(entryOf(rootStop)).sort()).toEqual([
      "signer",
      "userOperation"
    ])
    expect(() =>
      serializeSliceWalletRecoveryStopEntry({
        signer: { ...rootStop.signer, kind: "guardian" as never },
        userOperation: rootStop.userOperation
      })
    ).toThrow()
  })

  test("is named by its operation and the passkey that signed it", async () => {
    const hash = hashSliceWalletRecoveryStopEntry
    // Every entry here is another one.
    expect(new Set(entries.map(hash)).size).toBe(entries.length)
    // The same passkey signing the same stop again: other bytes, one entry.
    const again = await signStop({ by: main })
    expect(again.userOperation.signature).not.toBe(
      rootStop.userOperation.signature
    )
    expect(hash(again)).toBe(hash(rootStop))
    // The main passkey before a change and the one after sign the same
    // operation, and each one's entry is its own.
    const byLater = await signStop({ by: laterMain })
    expect(getSliceWalletReplayableOperationHash(byLater.userOperation)).toBe(
      getSliceWalletReplayableOperationHash(rootStop.userOperation)
    )
    expect(hash(byLater)).not.toBe(hash(rootStop))
    // Another request, and another sequence of the same key.
    expect(hash(await signStop({ by: main, request: other }))).not.toBe(
      hash(rootStop)
    )
    expect(hash(await signStop({ by: main, sequence: 1n }))).not.toBe(
      hash(rootStop)
    )
    // The credential is read in any case.
    expect(
      hash({
        signer: {
          ...rootStop.signer,
          credentialIdHash:
            rootStop.signer.credentialIdHash.toUpperCase() as Hex
        },
        userOperation: rootStop.userOperation
      })
    ).toBe(hash(rootStop))
  })

  test("is verified by its form, and nothing that is neither verifies", async () => {
    const verify = (
      entry: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">
    ) => verifySliceWalletRecoveryStopEntry({ entry, idOrigin })
    expect(entries.map(verify)).toEqual([true, true, true, true])
    expect(
      verifySliceWalletRecoveryStopEntry({
        entry: rootStop,
        idOrigin: "https://id.example.com"
      })
    ).toBe(false)
    // Another passkey's signature of each form.
    for (const [entry, signed] of [
      [rootStop, await signStop({ by: laterMain })],
      [rootEvidence, await signEvidence({ by: laterMain })]
    ] as const)
      expect(
        verify({
          signer: entry.signer,
          userOperation: {
            ...entry.userOperation,
            signature: signed.userOperation.signature
          }
        })
      ).toBe(false)
    // A validly signed change of the account that is no entry.
    expect(verify(await signEvidence({ calls: markersOf(targetOf()) }))).toBe(
      false
    )
  })

  test("ends the requests its call data burns twice, and no other", () => {
    const requestsOf = getSliceWalletRecoveryStopRequests
    expect(requestsOf(rootStop)).toEqual([rootStop.request])
    expect(requestsOf(deviceStop)).toEqual([request])
    expect(requestsOf(rootEvidence)).toEqual([request])
    const calls = (batch: readonly SliceKernelCall[]) => ({
      userOperation: { callData: encodeKernelCalls(batch) }
    })
    expect(requestsOf(calls([otherBurn, burn, otherBurn, burn]))).toEqual([
      other,
      request
    ])
    expect(requestsOf(calls([burn, otherBurn, cancel]))).toEqual([])
    // What is no batch of the account's ends nothing.
    expect(requestsOf({ userOperation: { callData: "0x" } })).toEqual([])
    expect(requestsOf({ userOperation: { callData: "0x1234" } })).toEqual([])
    // A burn with value, or of another contract's nonce, is none.
    expect(
      requestsOf(
        calls([
          { ...burn, value: 1n },
          { ...burn, value: 1n }
        ])
      )
    ).toEqual([])
    expect(
      requestsOf(
        calls([
          { ...burn, to: account },
          { ...burn, to: account }
        ])
      )
    ).toEqual([])
  })
})
