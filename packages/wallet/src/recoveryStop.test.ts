import { describe, expect, test } from "bun:test"
import { type Hex, pad, size, toHex } from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { encodeKernelCalls } from "./kernel/execution"
import { verifySliceWalletSignedOperation } from "./protocol/accountTarget"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "./protocol/kernel"
import { sliceWalletReplayableRotationNonceKey } from "./protocol/rotationNonce"
import {
  buildRecoveryCancelCall,
  buildRecoveryRequestBurnCalls,
  getSliceWalletRecoveryNonceKey
} from "./recovery"
import {
  buildSliceWalletRecoveryStop,
  getSliceWalletRecoveryStopNonceKey,
  isSliceWalletRecoveryStopCalls,
  parseSliceWalletRecoveryStop,
  resolveSliceWalletRecoveryStopAction,
  verifySliceWalletRecoveryStop
} from "./recoveryStop"
import { sliceWalletRelayLimits } from "./relay/limits"
import { getSliceWalletReplayableOperationHash } from "./rotation/operation"
import {
  account,
  added,
  approvalOf,
  chainId,
  first,
  idOrigin,
  recoveredInstallHash,
  recoveryPermissionId,
  requestKeyOf,
  requestOf,
  signerOf,
  signStop,
  stateWith,
  stopEntryOf,
  stopKeyOf,
  stranger
} from "./test/recoveryStopFixtures"
import type { SliceWalletRecoveryStop } from "./types/recoveryStop"

/**
 * The values `OnePromptStop.t.sol` runs through Kernel and EntryPoint: its
 * request key and its recovery permission.
 */
const foundry = {
  recoveryId: "0x7ec0ae42",
  requestKey: 0x51cen
} as const
const foundryRequest = {
  permissionId: foundry.recoveryId,
  requestKey: foundry.requestKey
}
/** The request's key as `incrementNonce` takes it: a `uint192`, padded. */
const foundryBurn = `0bd28e3b${"00".repeat(8)}40027ec0ae42${"00".repeat(16)}51ce`
/** One call of the account's batch: EntryPoint, no value, the burn. */
const foundryCall = [
  pad(entryPoint09Address, { size: 32 }).slice(2).toLowerCase(),
  toHex(0n, { size: 32 }).slice(2),
  toHex(0x60n, { size: 32 }).slice(2),
  toHex(0x24n, { size: 32 }).slice(2),
  foundryBurn.padEnd(128, "0")
].join("")
/** `execute(batch, abi.encode(calls))` of the two burns: 612 bytes. */
const foundryCallData = `0xe9ae5c53${[
  `01${"00".repeat(31)}`,
  toHex(0x40n, { size: 32 }).slice(2),
  toHex(0x200n, { size: 32 }).slice(2),
  toHex(0x20n, { size: 32 }).slice(2),
  toHex(2n, { size: 32 }).slice(2),
  toHex(0x40n, { size: 32 }).slice(2),
  toHex(0x100n, { size: 32 }).slice(2),
  foundryCall,
  foundryCall
].join("")}` as Hex

const gas = sliceWalletRelayLimits.signedGas
const firstStop = await signStop({ by: first })
const addedStop = await signStop({ by: added })
const request = requestOf()
/** The second stop on the same nonce key. */
const laterStop = await signStop({ by: first, sequence: 1n })

/** A stop's entry with fields of its own. Nothing past the shape is read. */
const entryWith = (
  fields: Record<string, unknown>,
  stop: SliceWalletRecoveryStop = firstStop
) => {
  const entry = stopEntryOf(stop)
  return {
    signer: entry.signer,
    userOperation: { ...entry.userOperation, ...fields }
  }
}
const refuses = (entry: unknown) => {
  expect(() => parseSliceWalletRecoveryStop(entry)).toThrow()
}

describe("a stop's own key", () => {
  test("is the root's replayable key under the request's nonce key, as the contract test pins it", () => {
    const key = getSliceWalletRecoveryStopNonceKey({
      requestKey: foundry.requestKey
    })
    expect(key).toBe((0x40n << 184n) | foundry.requestKey)
    // The request's own, under the recovery permission.
    const requestKey = getSliceWalletRecoveryNonceKey(foundryRequest)
    expect(requestKey).toBe(
      (0x4002n << 176n) | (0x7ec0ae42n << 144n) | foundry.requestKey
    )
    // Neither the key catch-up copies run on, nor the request's.
    expect(key).not.toBe(sliceWalletReplayableRotationNonceKey)
    expect(key).not.toBe(requestKey)
  })

  test("is no key for nonce key 0 or past 65,535", () => {
    for (const requestKey of [0n, 65_536n])
      expect(() => getSliceWalletRecoveryStopNonceKey({ requestKey })).toThrow()
    expect(getSliceWalletRecoveryStopNonceKey({ requestKey: 65_535n })).toBe(
      (0x40n << 184n) | 65_535n
    )
  })
})

describe("a stop's calls", () => {
  const burns = buildRecoveryRequestBurnCalls(foundryRequest)
  const [burn] = burns
  if (burn === undefined) throw new Error("A request has burns.")
  const cancelOf = (of: Hex) =>
    buildRecoveryCancelCall({
      account: of,
      callData: "0x",
      nonce: 1n,
      permissionId: foundry.recoveryId
    })
  const stops = (
    calls: Parameters<typeof encodeKernelCalls>[0],
    callData?: Hex
  ) =>
    isSliceWalletRecoveryStopCalls({
      userOperation: {
        callData: callData ?? encodeKernelCalls(calls),
        sender: account
      }
    })

  test("are burns of requests' keys and the account's own cancels, and nothing else", () => {
    expect(stops([], foundryCallData)).toBe(true)
    expect(stops(burns)).toBe(true)
    expect(stops([...burns, cancelOf(account)])).toBe(true)
    expect(stops([cancelOf(account)])).toBe(true)
    // Anything else mixed in makes it a change like any other.
    expect(stops([...burns, { data: "0x", to: account, value: 0n }])).toBe(
      false
    )
    expect(stops([...burns, { ...burn, value: 1n }])).toBe(false)
    // Another account's cancel, no call at all, and no batch at all.
    expect(
      stops([cancelOf("0x00000000000000000000000000000000000000aa")])
    ).toBe(false)
    expect(stops([], "0x")).toBe(false)
    expect(stops([], "0x1234")).toBe(false)
  })
})

describe("building a stop", () => {
  test("gives the 612 bytes the contract test sends, at no fee and the given gas", () => {
    const { hash, userOperation } = buildSliceWalletRecoveryStop({
      account,
      gas,
      request: foundryRequest,
      sequence: 0n,
      signer: signerOf(first)
    })
    expect(size(userOperation.callData)).toBe(612)
    expect(userOperation.callData).toBe(foundryCallData)
    expect(userOperation).toEqual({
      callData: foundryCallData,
      callGasLimit: 1_000_000n,
      maxFeePerGas: 0n,
      maxPriorityFeePerGas: 0n,
      nonce: ((0x40n << 184n) | foundry.requestKey) << 64n,
      preVerificationGas: 0n,
      sender: account,
      signature: "0x",
      verificationGasLimit: 800_000n
    })
    expect(hash).toBe(getSliceWalletReplayableOperationHash(userOperation))
  })

  test("is determined by the account, the request and the sequence, whichever owner signs it", () => {
    const build = (
      given: Partial<Parameters<typeof buildSliceWalletRecoveryStop>[0]> = {}
    ) =>
      buildSliceWalletRecoveryStop({
        account,
        gas,
        request,
        sequence: 0n,
        signer: signerOf(first),
        ...given
      })
    const hashes = [
      build(),
      build({ sequence: 1n }),
      build({ request: requestOf(7n) }),
      build({ account: "0x00000000000000000000000000000000000000b2" })
    ].map(({ hash }) => hash)
    expect(new Set(hashes).size).toBe(4)
    // Every owner of the root signs the same operation.
    expect(build({ signer: signerOf(added) }).hash).toBe(hashes[0] as Hex)
    expect(build({ sequence: 1n }).userOperation.nonce).toBe(
      (stopKeyOf() << 64n) | 1n
    )
    // What it would not read back, it does not build.
    expect(() => build({ request: requestOf(0n) })).toThrow()
    expect(() => build({ request: requestOf(65_536n) })).toThrow()
    expect(() => build({ sequence: -1n })).toThrow()
    expect(() => build({ sequence: 1n << 64n })).toThrow()
    expect(() => build({ gas: { ...gas, callGasLimit: 1_000_001n } })).toThrow()
  })
})

describe("reading a stop", () => {
  test("answers its request, its signer and its sequence", async () => {
    for (const stop of [
      firstStop,
      addedStop,
      await signStop({ by: first, request: requestOf(7n), sequence: 3n })
    ])
      expect(parseSliceWalletRecoveryStop(stopEntryOf(stop))).toEqual(stop)
    expect(firstStop.request).toEqual({
      permissionId: recoveryPermissionId,
      requestKey: 0x51cen
    })
    expect(addedStop.signer).toEqual({
      credentialIdHash: added.credentialIdHash,
      installHash: signerOf(added).installHash,
      publicKey: added.publicKey
    })
  })

  test("takes exactly a signer and its operation", () => {
    const entry = stopEntryOf(firstStop)
    refuses({ ...entry, chainId: null })
    refuses({ ...entry, request })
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
    // A signer without the install hash its approval binds, or with a kind.
    const { installHash: _installHash, ...withoutInstall } = entry.signer
    refuses({ signer: withoutInstall, userOperation: entry.userOperation })
    refuses({
      signer: { ...entry.signer, kind: "root" },
      userOperation: entry.userOperation
    })
    refuses(entryWith({ signature: `0x${"00".repeat(10_241)}` }))
    expect(
      parseSliceWalletRecoveryStop(
        entryWith({ signature: `0x${"00".repeat(10_240)}` })
      ).request
    ).toEqual(request)
  })

  test("refuses any call data but the two burns of one request's key", () => {
    const [burn] = buildRecoveryRequestBurnCalls(request)
    const [other] = buildRecoveryRequestBurnCalls(requestOf(7n))
    if (burn === undefined || other === undefined) throw new Error("No burn.")
    const cancel = buildRecoveryCancelCall({
      account,
      callData: "0x",
      nonce: requestKeyOf() << 64n,
      permissionId: recoveryPermissionId
    })
    const key = (value: bigint) => ({
      ...burn,
      data: `0x0bd28e3b${toHex(value, { size: 32 }).slice(2)}` as Hex
    })
    for (const calls of [
      // A third call, a cancel, one burn, two different keys.
      [burn, burn, burn],
      [burn, burn, cancel],
      [cancel, burn, burn],
      [burn],
      [burn, other],
      // A burn with value, and one of another contract's nonce.
      [{ ...burn, value: 1n }, burn],
      [burn, { ...burn, to: account }],
      // A key that is no request's: the copies' key, a root's key, another
      // form of a permission's key, the ordinary mode.
      Array(2).fill(key(sliceWalletReplayableRotationNonceKey)),
      Array(2).fill(key(getKernelReplayableRootNonceKey(7n))),
      Array(2).fill(key(requestKeyOf() | (1n << 16n))),
      Array(2).fill(
        key(
          getKernelPermissionNonceKey({
            customKey: 7n,
            permissionId: recoveryPermissionId
          })
        )
      )
    ])
      refuses(entryWith({ callData: encodeKernelCalls(calls) }))
    refuses(entryWith({ callData: "0x" }))
    // The same two burns, with bytes after them.
    refuses(entryWith({ callData: `${firstStop.userOperation.callData}00` }))
  })

  test("refuses any nonce but the root's replayable key under the request's", () => {
    const nonce = (key: bigint, sequence = 0n) => toHex((key << 64n) | sequence)
    // The key catch-up copies run on.
    refuses(entryWith({ nonce: nonce(sliceWalletReplayableRotationNonceKey) }))
    // Another request's key, the request's own key.
    refuses(entryWith({ nonce: nonce(getKernelReplayableRootNonceKey(7n)) }))
    refuses(entryWith({ nonce: nonce(requestKeyOf()) }))
    // The ordinary key binds an operation to its chain; enable mode
    // installs modules inline; a key in another form is another key.
    refuses(entryWith({ nonce: nonce(getKernelRootNonceKey(0x51cen)) }))
    refuses(entryWith({ nonce: nonce(stopKeyOf() | (0x08n << 184n)) }))
    refuses(entryWith({ nonce: nonce(stopKeyOf() | (1n << 16n)) }))
    // Any sequence of the right key is read.
    expect(
      parseSliceWalletRecoveryStop(entryWith({ nonce: nonce(stopKeyOf(), 9n) }))
        .sequence
    ).toBe(9n)
  })

  test("refuses a fee, and gas above the relayer's terms", () => {
    refuses(entryWith({ maxFeePerGas: "0x1" }))
    refuses(entryWith({ maxPriorityFeePerGas: "0x1" }))
    // At no fee: the gas Slice signs such an operation with, and the
    // relay's pre-verification cap.
    const caps = {
      callGasLimit: sliceWalletRelayLimits.signedGas.callGasLimit,
      preVerificationGas: sliceWalletRelayLimits.operation.preVerificationGas,
      verificationGasLimit:
        sliceWalletRelayLimits.signedGas.verificationGasLimit
    }
    for (const field of [
      "callGasLimit",
      "preVerificationGas",
      "verificationGasLimit"
    ] as const) {
      refuses(entryWith({ [field]: toHex(caps[field] + 1n) }))
      expect(
        parseSliceWalletRecoveryStop(entryWith({ [field]: toHex(caps[field]) }))
          .userOperation[field]
      ).toBe(caps[field])
    }
  })
})

describe("verifying a stop", () => {
  const verify = (
    stop: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">
  ) => verifySliceWalletRecoveryStop({ idOrigin, stop })

  test("takes each owner's own signature under the install hash it names", async () => {
    expect(verify(firstStop)).toBe(true)
    expect(verify(addedStop)).toBe(true)
    // After a recovery the same owner signs under the recovery's install.
    expect(
      verify(await signStop({ by: first, installHash: recoveredInstallHash }))
    ).toBe(true)
  })

  test("refuses the signature of another passkey, at another origin, or under another install hash", async () => {
    expect(
      verify({
        signer: firstStop.signer,
        userOperation: {
          ...firstStop.userOperation,
          signature: addedStop.userOperation.signature
        }
      })
    ).toBe(false)
    // The key the entry names is the one that must have signed.
    expect(
      verify({
        signer: { ...firstStop.signer, publicKey: added.publicKey },
        userOperation: firstStop.userOperation
      })
    ).toBe(false)
    expect(
      verify(await signStop({ by: first, origin: "https://id.example.com" }))
    ).toBe(false)
    // Signed under the creation's install, named under the recovery's.
    expect(
      verify({
        signer: { ...firstStop.signer, installHash: recoveredInstallHash },
        userOperation: firstStop.userOperation
      })
    ).toBe(false)
    expect(
      verify({
        signer: firstStop.signer,
        userOperation: { ...firstStop.userOperation, signature: "0x" }
      })
    ).toBe(false)
  })

  test("refuses a signature made for another stop, and anything that is no stop", async () => {
    const other = await signStop({ by: first, request: requestOf(7n) })
    for (const signature of [
      other.userOperation.signature,
      laterStop.userOperation.signature
    ])
      expect(
        verify({
          signer: firstStop.signer,
          userOperation: { ...firstStop.userOperation, signature }
        })
      ).toBe(false)
    expect(
      verify({
        signer: firstStop.signer,
        userOperation: { ...firstStop.userOperation, maxFeePerGas: 1n }
      })
    ).toBe(false)
    // The same two burns on the copies' key, signed by the owner: its
    // signature holds, and it is no one-prompt stop.
    const onCopyKey = {
      ...firstStop.userOperation,
      nonce: sliceWalletReplayableRotationNonceKey << 64n,
      signature: "0x" as Hex
    }
    const signed = {
      ...onCopyKey,
      signature: await approvalOf({
        by: first,
        chainId: null,
        hash: getSliceWalletReplayableOperationHash(onCopyKey)
      })
    }
    expect(
      verifySliceWalletSignedOperation({
        idOrigin,
        operation: {
          chainId: null,
          signer: firstStop.signer,
          userOperation: signed
        }
      })
    ).toBe(true)
    expect(verify({ signer: firstStop.signer, userOperation: signed })).toBe(
      false
    )
  })
})

describe("what a stop comes to on a chain", () => {
  const resolve = (
    state: ReturnType<typeof stateWith>,
    stop: SliceWalletRecoveryStop
  ) => resolveSliceWalletRecoveryStopAction({ state, stop })

  test("is nothing where the account has no code", () => {
    expect(resolve(stateWith({ deployed: false }), firstStop)).toBe("no_code")
    expect(resolve(stateWith({ deployed: false }), addedStop)).toBe("no_code")
  })

  test("is sent where its signer is an owner, wherever the request stands below 2", () => {
    expect(resolve(stateWith(), firstStop)).toBe("send")
    expect(resolve(stateWith({ owners: [first, added] }), addedStop)).toBe(
      "send"
    )
    // The proposal ran here: the key stands at 1, and the stop takes it to 3.
    expect(
      resolve(stateWith({ sequences: [[requestKeyOf(), 1n]] }), firstStop)
    ).toBe("send")
    // Whatever the account's changes ran here before.
    expect(
      resolve(
        stateWith({
          sequences: [[sliceWalletReplayableRotationNonceKey, 3n]]
        }),
        firstStop
      )
    ).toBe("send")
  })

  test("is ended where a stop at sequence 0 finds the request's key at 2 or more", () => {
    for (const stands of [2n, 3n, 5n])
      expect(
        resolve(stateWith({ sequences: [[requestKeyOf(), stands]] }), firstStop)
      ).toBe("ended")
    // Whether these bytes did it or another owner's.
    expect(
      resolve(
        stateWith({
          sequences: [
            [requestKeyOf(), 2n],
            [stopKeyOf(), 1n]
          ]
        }),
        firstStop
      )
    ).toBe("ended")
    // And before the signer is asked about: a chain that doesn't hold it.
    expect(
      resolve(stateWith({ sequences: [[requestKeyOf(), 2n]] }), addedStop)
    ).toBe("ended")
  })

  test("is spent past its sequence, and waits short of it", () => {
    // Another request on the same nonce key took sequence 0 of the stop's
    // key: the request is not ended, and these bytes never will run.
    expect(
      resolve(stateWith({ sequences: [[stopKeyOf(), 1n]] }), firstStop)
    ).toBe("spent")
    // A later stop: sent at its own sequence, wherever the request stands.
    expect(
      resolve(
        stateWith({
          sequences: [
            [requestKeyOf(), 3n],
            [stopKeyOf(), 1n]
          ]
        }),
        laterStop
      )
    ).toBe("send")
    expect(
      resolve(
        stateWith({
          sequences: [
            [requestKeyOf(), 5n],
            [stopKeyOf(), 2n]
          ]
        }),
        laterStop
      )
    ).toBe("spent")
    // The first stop never reached this chain.
    expect(resolve(stateWith(), laterStop)).toBe("earlier_stop_missing")
  })

  test("is refused where its signer is no owner under the install it signed under", async () => {
    // A passkey the chain doesn't hold: not added there yet, or removed.
    expect(resolve(stateWith(), addedStop)).toBe("signer_without_authority")
    expect(resolve(stateWith(), await signStop({ by: stranger }))).toBe(
      "signer_without_authority"
    )
    // An owner whose approval binds an install the chain no longer holds: a
    // recovery installed another, and voided every approval before it.
    expect(
      resolve(stateWith({ installHash: recoveredInstallHash }), firstStop)
    ).toBe("signer_without_authority")
    expect(
      resolve(
        stateWith({ installHash: recoveredInstallHash }),
        await signStop({ by: first, installHash: recoveredInstallHash })
      )
    ).toBe("send")
  })

  test("needs the stop's keys in the read", () => {
    const state = stateWith()
    expect(() => resolve({ ...state, nonces: new Map() }, firstStop)).toThrow()
  })
})
