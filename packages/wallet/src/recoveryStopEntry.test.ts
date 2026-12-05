import { describe, expect, test } from "bun:test"
import { type Hex, size, toHex } from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { encodeKernelCalls } from "./kernel/execution"
import { buildSliceWalletAccountTargetMarkerCalls } from "./protocol/accountTargetMarkers"
import type { SliceKernelCall } from "./protocol/index"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "./protocol/kernel"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "./protocol/rotationNonce"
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
import { getSliceWalletReplayableOperationHash } from "./rotation/operation"
import {
  account,
  added,
  chainId,
  first,
  idOrigin,
  recoveredInstallHash,
  recoveryPermissionId,
  requestKeyOf,
  requestOf,
  signEvidence,
  signStop,
  stopKeyOf
} from "./test/recoveryStopFixtures"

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
  permissionId: recoveryPermissionId
})
/** A target's two markers: what an account change ends with. */
const markers = buildSliceWalletAccountTargetMarkerCalls({
  account,
  targetHash: `0x${"7e".repeat(32)}`,
  version: 3
})
/** An owner's addition: a change no stop makes. */
const ownerAddition: SliceKernelCall = {
  data: "0x6310492f",
  to: account,
  value: 0n
}

const firstEvidence = await signEvidence({
  by: first,
  calls: [cancel, ...burns]
})
const addedEvidence = await signEvidence({
  by: added,
  calls: [cancel, ...burns]
})
const firstStop = await signStop({ by: first })
const addedStop = await signStop({ by: added })
type Evidence = typeof firstEvidence

const entryOf = (
  signed: Parameters<typeof serializeSliceWalletRecoveryStopEntry>[0]
) => serializeSliceWalletRecoveryStopEntry(signed)
/** An entry with fields of its own. Nothing past the shape is read. */
const entryWith = (
  fields: Record<string, unknown>,
  signed: Evidence = firstEvidence
) => {
  const entry = serializeSliceWalletRecoveryStopEntry(signed)
  return { ...entry, userOperation: { ...entry.userOperation, ...fields } }
}
const refuses = (entry: unknown) => {
  expect(() => parseSliceWalletRecoveryStopEvidence(entry)).toThrow()
  // No entry at all: it is no one-prompt stop either.
  expect(() => parseSliceWalletRecoveryStopEntry(entry)).toThrow()
}
const withCalls = (calls: readonly SliceKernelCall[]) =>
  entryWith({ callData: encodeKernelCalls(calls) })

describe("reading the evidence of a fee-paying stop", () => {
  test("answers its chain, the requests it ends and its signer, whatever its fee and gas", () => {
    expect(
      parseSliceWalletRecoveryStopEvidence(entryOf(firstEvidence))
    ).toEqual({ ...firstEvidence, requests: [request] })
    expect(
      parseSliceWalletRecoveryStopEvidence(entryOf(addedEvidence))
    ).toEqual({ ...addedEvidence, requests: [request] })
    expect(firstEvidence.chainId).toBe(chainId)
    expect(firstEvidence.userOperation.nonce).toBe(
      sliceWalletChainRotationNonceKey << 64n
    )
    // Its fee and its gas are the account's own, and not judged.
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

  test("takes exactly a chain, a signer and its operation", () => {
    const entry = entryOf(firstEvidence)
    refuses({ ...entry, chainId: null })
    refuses({ ...entry, chainId: toHex(chainId) })
    refuses({ ...entry, requests: [request] })
    refuses({ chainId, userOperation: entry.userOperation })
    refuses({ chainId, signer: entry.signer })
    refuses([entry])
    refuses(null)
    refuses({
      ...entry,
      signer: { ...entry.signer, kind: "root" }
    })
    const { installHash: _installHash, ...withoutInstall } = entry.signer
    refuses({ ...entry, signer: withoutInstall })
  })

  test("refuses any call but the account's own proposal cancels and request burns", () => {
    const proposal = buildRecoveryProposalCall({
      callData: "0xc0ffee",
      nonce: (requestKeyOf() << 64n) | 1n,
      permissionId: recoveryPermissionId
    })
    const key = (value: bigint): SliceKernelCall => ({
      ...burn,
      data: `0x0bd28e3b${toHex(value, { size: 32 }).slice(2)}` as Hex
    })
    const others: SliceKernelCall[] = [
      // What an account change may hold and a stop does not: a marker, an
      // owner change, a proposal.
      markers[0],
      ownerAddition,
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
        permissionId: recoveryPermissionId
      }),
      // A burn of a key that is no request's: a rotation key, a root's
      // key, another form of a permission's key, the ordinary mode.
      key(sliceWalletChainRotationNonceKey),
      key(sliceWalletReplayableRotationNonceKey),
      key(getKernelReplayableRootNonceKey(7n)),
      key(requestKeyOf() | (1n << 16n)),
      key(
        getKernelPermissionNonceKey({
          customKey: 7n,
          permissionId: recoveryPermissionId
        })
      ),
      // A call's data with bytes after it.
      { ...burn, data: `${burn.data}00` as Hex },
      { ...cancel, data: `${cancel.data}00` as Hex }
    ]
    for (const call of others) refuses(withCalls([...burns, call]))
    refuses(entryWith({ callData: "0x" }))
    // The same batch, with bytes after it.
    refuses(
      entryWith({ callData: `${firstEvidence.userOperation.callData}00` })
    )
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

  test("refuses any nonce but the chain-bound rotation key", async () => {
    const nonce = (key: bigint, sequence = 0n) => toHex((key << 64n) | sequence)
    // A stop's own key, another request's, the request's own, the copies'
    // key and everyday key 0.
    refuses(entryWith({ nonce: nonce(stopKeyOf()) }))
    refuses(entryWith({ nonce: nonce(getKernelReplayableRootNonceKey(7n)) }))
    refuses(entryWith({ nonce: nonce(requestKeyOf()) }))
    refuses(entryWith({ nonce: nonce(sliceWalletReplayableRotationNonceKey) }))
    refuses(entryWith({ nonce: nonce(getKernelRootNonceKey()) }))
    // Any sequence of its key: EntryPoint took the next where it ran.
    for (const sequence of [0n, 9n])
      expect(
        parseSliceWalletRecoveryStopEvidence(
          entryOf(
            await signEvidence({
              by: first,
              calls: burns,
              nonce: (sliceWalletChainRotationNonceKey << 64n) | sequence
            })
          )
        ).requests
      ).toEqual([request])
  })

  test("holds an entry to the bounds of a stored stop", () => {
    const { callDataBytes, signatureBytes } = sliceWalletRecoveryStopLimits
    expect([callDataBytes, signatureBytes]).toEqual([4_096, 32_768])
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
  const verify = (evidence: Evidence) =>
    verifySliceWalletRecoveryStopEvidence({ evidence, idOrigin })

  test("takes each owner's own signature, for the chain it names", () => {
    expect(verify(firstEvidence)).toBe(true)
    expect(verify(addedEvidence)).toBe(true)
  })

  test("refuses another passkey's signature, another chain or another install hash", () => {
    expect(
      verify({
        ...firstEvidence,
        userOperation: {
          ...firstEvidence.userOperation,
          signature: addedEvidence.userOperation.signature
        }
      })
    ).toBe(false)
    // The key the entry names is the one that must have signed.
    expect(
      verify({
        ...firstEvidence,
        signer: { ...firstEvidence.signer, publicKey: added.publicKey }
      })
    ).toBe(false)
    // Bound to its chain: on another, it is another operation.
    expect(verify({ ...firstEvidence, chainId: 8453 })).toBe(false)
    expect(
      verify({
        ...firstEvidence,
        signer: { ...firstEvidence.signer, installHash: recoveredInstallHash }
      })
    ).toBe(false)
    expect(
      verify({
        ...firstEvidence,
        userOperation: { ...firstEvidence.userOperation, signature: "0x" }
      })
    ).toBe(false)
  })

  test("refuses a signature made for another operation, and anything that is no evidence", async () => {
    const wider = await signEvidence({
      by: first,
      calls: [...burns, otherBurn, otherBurn]
    })
    expect(
      verify({
        ...firstEvidence,
        userOperation: {
          ...firstEvidence.userOperation,
          signature: wider.userOperation.signature
        }
      })
    ).toBe(false)
    // Every field the hash covers is signed: the fee among them.
    expect(
      verify({
        ...firstEvidence,
        userOperation: { ...firstEvidence.userOperation, maxFeePerGas: 1n }
      })
    ).toBe(false)
    // A validly signed change that is no stop.
    expect(
      verify(
        await signEvidence({ by: first, calls: [...burns, ownerAddition] })
      )
    ).toBe(false)
  })
})

describe("an entry of an account's stored stops", () => {
  test("is one of two forms, told by whether it names its chain", () => {
    expect(
      [firstStop, addedStop].map((entry) =>
        parseSliceWalletRecoveryStopEntry(entryOf(entry))
      )
    ).toEqual([
      { form: "stop", ...firstStop },
      { form: "stop", ...addedStop }
    ])
    expect(
      [firstEvidence, addedEvidence].map((entry) =>
        parseSliceWalletRecoveryStopEntry(entryOf(entry))
      )
    ).toEqual([
      { form: "evidence", ...firstEvidence, requests: [request] },
      { form: "evidence", ...addedEvidence, requests: [request] }
    ])
    // A one-prompt stop is no evidence, and the evidence no one-prompt stop.
    expect(() =>
      parseSliceWalletRecoveryStopEvidence(entryOf(firstStop))
    ).toThrow()
    const { signer, userOperation } = entryOf(firstEvidence)
    expect(() =>
      parseSliceWalletRecoveryStop({ signer, userOperation })
    ).toThrow()
  })

  test("is neither for any other operation of the account", () => {
    // A target's change, an owner change, and a stop's two burns with markers.
    for (const calls of [markers, [ownerAddition], [...burns, ...markers]])
      expect(() =>
        parseSliceWalletRecoveryStopEntry(withCalls(calls))
      ).toThrow()
    // A one-prompt stop with a fee, and one with a cancel beside its burns.
    for (const fields of [
      { maxFeePerGas: "0x1" },
      { callData: encodeKernelCalls([cancel, ...burns]) }
    ])
      expect(() =>
        parseSliceWalletRecoveryStopEntry({
          signer: entryOf(firstStop).signer,
          userOperation: { ...entryOf(firstStop).userOperation, ...fields }
        })
      ).toThrow()
  })

  test("is stored as plain JSON that reads back as it was", () => {
    for (const entry of [firstStop, addedStop, firstEvidence, addedEvidence]) {
      const stored = JSON.parse(JSON.stringify(entryOf(entry))) as unknown
      expect(stored).toEqual(entryOf(entry))
      const { form: _form, ...read } = parseSliceWalletRecoveryStopEntry(stored)
      expect(entryOf(read)).toEqual(entryOf(entry))
    }
    expect(Object.keys(entryOf(firstStop)).sort()).toEqual([
      "signer",
      "userOperation"
    ])
    expect(Object.keys(entryOf(firstEvidence)).sort()).toEqual([
      "chainId",
      "signer",
      "userOperation"
    ])
  })

  test("is named by its operation and the passkey that signed it", async () => {
    const hash = hashSliceWalletRecoveryStopEntry
    const entries = [firstStop, addedStop, firstEvidence, addedEvidence]
    // Every entry here is another one.
    expect(new Set(entries.map(hash)).size).toBe(entries.length)
    // The same passkey signing the same stop again: other bytes, one entry.
    const again = await signStop({ by: first })
    expect(again.userOperation.signature).not.toBe(
      firstStop.userOperation.signature
    )
    expect(hash(again)).toBe(hash(firstStop))
    // Every owner signs the same operation of a stop, and each one's entry
    // is its own.
    expect(getSliceWalletReplayableOperationHash(addedStop.userOperation)).toBe(
      getSliceWalletReplayableOperationHash(firstStop.userOperation)
    )
    expect(hash(addedStop)).not.toBe(hash(firstStop))
    // Another request, another sequence, and evidence on another chain.
    expect(hash(await signStop({ by: first, request: other }))).not.toBe(
      hash(firstStop)
    )
    expect(hash(await signStop({ by: first, sequence: 1n }))).not.toBe(
      hash(firstStop)
    )
    expect(
      hash(
        await signEvidence({ by: first, calls: [cancel, ...burns], chainId: 1 })
      )
    ).not.toBe(hash(firstEvidence))
    // The credential is read in any case.
    expect(
      hash({
        signer: {
          ...firstStop.signer,
          credentialIdHash:
            firstStop.signer.credentialIdHash.toUpperCase() as Hex
        },
        userOperation: firstStop.userOperation
      })
    ).toBe(hash(firstStop))
  })

  test("is verified by its form, and nothing that is neither verifies", async () => {
    const verify = (
      entry: Parameters<typeof verifySliceWalletRecoveryStopEntry>[0]["entry"]
    ) => verifySliceWalletRecoveryStopEntry({ entry, idOrigin })
    expect(
      [firstStop, addedStop, firstEvidence, addedEvidence].map(verify)
    ).toEqual([true, true, true, true])
    expect(
      verifySliceWalletRecoveryStopEntry({
        entry: firstStop,
        idOrigin: "https://id.example.com"
      })
    ).toBe(false)
    // Another passkey's signature of each form.
    expect(
      verify({
        signer: firstStop.signer,
        userOperation: {
          ...firstStop.userOperation,
          signature: addedStop.userOperation.signature
        }
      })
    ).toBe(false)
    expect(
      verify({
        ...firstEvidence,
        userOperation: {
          ...firstEvidence.userOperation,
          signature: addedEvidence.userOperation.signature
        }
      })
    ).toBe(false)
    // A validly signed change of the account that is no entry.
    expect(verify(await signEvidence({ by: first, calls: markers }))).toBe(
      false
    )
  })

  test("ends the requests its call data burns twice, and no other", () => {
    const requestsOf = getSliceWalletRecoveryStopRequests
    expect(requestsOf(firstStop)).toEqual([firstStop.request])
    expect(requestsOf(addedStop)).toEqual([request])
    expect(requestsOf(firstEvidence)).toEqual([request])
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
