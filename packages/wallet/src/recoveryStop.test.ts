import { describe, expect, test } from "bun:test"
import { type Hex, pad, size, toHex } from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { encodeKernelCalls } from "./kernel/execution"
import { verifySliceWalletSignedOperation } from "./protocol/accountTarget"
import { getSliceWalletDevicePermissionId } from "./protocol/devicePermission"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "./protocol/kernel"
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
import { getSliceWalletRelayScope } from "./relay/plan"
import {
  account,
  approve,
  chainId,
  chainWith,
  credentialOf,
  deviceKeyOf,
  idOrigin,
  laterMain,
  main,
  nonceOf,
  phone,
  readState,
  recovery,
  requestKeyOf,
  requestOf,
  signerOf,
  signOperation,
  signStop,
  stopEntryOf,
  stopKeyOf,
  tablet
} from "./relay/test/relayFixtures"
import { getSliceWalletReplayableOperationHash } from "./rotation/operation"
import type { SliceWalletDeviceApproval } from "./types/device"
import type { SliceWalletRecoveryStop } from "./types/recoveryStop"

/**
 * The values `OnePromptStop.t.sol` runs through Kernel and EntryPoint: its
 * request key, its recovery permission and its device permission.
 */
const foundry = {
  deviceId: "0xde71ce01",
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
const rootStop = await signStop({ by: main })
const deviceStop = await signStop({ by: phone, kind: "device" })
const request = requestOf()
/** The main passkey's second stop on the same nonce key. */
const laterStop = await signStop({ by: main, sequence: 1n })

/** A stop's entry with fields of its own. Nothing past the shape is read. */
const entryWith = (
  fields: Record<string, unknown>,
  stop: SliceWalletRecoveryStop = rootStop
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
  test("is the signer's replayable key under the request's nonce key, as the contract test pins it", () => {
    const root = getSliceWalletRecoveryStopNonceKey({
      requestKey: foundry.requestKey,
      signer: signerOf(main, "root")
    })
    expect(root).toBe((0x40n << 184n) | foundry.requestKey)
    // A device's: its permission id after the mode and the type.
    expect(
      getKernelPermissionNonceKey({
        customKey: foundry.requestKey,
        permissionId: foundry.deviceId,
        replayable: true
      })
    ).toBe((0x4002n << 176n) | (0xde71ce01n << 144n) | foundry.requestKey)
    const device = getSliceWalletRecoveryStopNonceKey({
      requestKey: foundry.requestKey,
      signer: signerOf(phone, "device")
    })
    expect(device).toBe(
      (0x4002n << 176n) |
        (BigInt(getSliceWalletDevicePermissionId(phone.credentialIdHash)) <<
          144n) |
        foundry.requestKey
    )
    // The request's own, under the recovery permission.
    const requestKey = getSliceWalletRecoveryNonceKey(foundryRequest)
    expect(requestKey).toBe(
      (0x4002n << 176n) | (0x7ec0ae42n << 144n) | foundry.requestKey
    )
    // Neither the key the signer's changes run on, nor the request's.
    expect(root).not.toBe(getKernelReplayableRootNonceKey())
    expect(device).not.toBe(nonceOf(phone, "device") >> 64n)
    expect(device).not.toBe(requestKey)
  })

  test("is no key for nonce key 0, past 65,535, or another kind of signer", () => {
    const signer = signerOf(main, "root")
    for (const requestKey of [0n, 65_536n])
      expect(() =>
        getSliceWalletRecoveryStopNonceKey({ requestKey, signer })
      ).toThrow()
    expect(
      getSliceWalletRecoveryStopNonceKey({ requestKey: 65_535n, signer })
    ).toBe((0x40n << 184n) | 65_535n)
    expect(() =>
      getSliceWalletRecoveryStopNonceKey({
        requestKey: 1n,
        signer: { ...signer, kind: "guardian" as never }
      })
    ).toThrow()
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
      signer: signerOf(main, "root")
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

  test("is determined by the account, the signer, the request and the sequence", () => {
    const build = (
      given: Partial<Parameters<typeof buildSliceWalletRecoveryStop>[0]> = {}
    ) =>
      buildSliceWalletRecoveryStop({
        account,
        gas,
        request,
        sequence: 0n,
        signer: signerOf(main, "root"),
        ...given
      })
    const hashes = [
      build(),
      build({ sequence: 1n }),
      build({ request: requestOf(7n) }),
      build({ signer: signerOf(phone, "device") }),
      build({ account: "0x00000000000000000000000000000000000000b2" })
    ].map(({ hash }) => hash)
    expect(new Set(hashes).size).toBe(5)
    expect(build().hash).toBe(hashes[0] as Hex)
    expect(build({ sequence: 1n }).userOperation.nonce).toBe(
      (stopKeyOf(main) << 64n) | 1n
    )
    // What it would not read back, it does not build.
    expect(() => build({ request: requestOf(0n) })).toThrow()
    expect(() => build({ request: requestOf(65_536n) })).toThrow()
    expect(() => build({ sequence: -1n })).toThrow()
    expect(() => build({ sequence: 1n << 64n })).toThrow()
    expect(() => build({ gas: { ...gas, callGasLimit: 1_000_001n } })).toThrow()
    expect(() =>
      build({
        request: {
          permissionId: getSliceWalletDevicePermissionId(
            phone.credentialIdHash
          ),
          requestKey: 7n
        },
        signer: signerOf(phone, "device")
      })
    ).toThrow()
  })
})

describe("reading a stop", () => {
  test("answers its request, its signer and its sequence", async () => {
    for (const stop of [
      rootStop,
      deviceStop,
      await signStop({ by: main, request: requestOf(7n), sequence: 3n })
    ])
      expect(parseSliceWalletRecoveryStop(stopEntryOf(stop))).toEqual(stop)
    expect(rootStop.request).toEqual({
      permissionId: recovery.permissionId,
      requestKey: 0x51cen
    })
  })

  test("takes exactly a signer and its operation", () => {
    const entry = stopEntryOf(rootStop)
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
    refuses({
      signer: { ...entry.signer, kind: "guardian" },
      userOperation: entry.userOperation
    })
    refuses(entryWith({ signature: `0x${"00".repeat(2_049)}` }))
    expect(
      parseSliceWalletRecoveryStop(
        entryWith({ signature: `0x${"00".repeat(2_048)}` })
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
      permissionId: recovery.permissionId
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
      // A key that is no request's: nonce key 0, a root's key, another
      // form of a permission's key, the ordinary mode.
      Array(2).fill(key(nonceOf(phone, "device") >> 64n)),
      Array(2).fill(key(getKernelReplayableRootNonceKey(7n))),
      Array(2).fill(key(requestKeyOf() | (1n << 16n))),
      Array(2).fill(
        key(
          getKernelPermissionNonceKey({
            customKey: 7n,
            permissionId: recovery.permissionId
          })
        )
      )
    ])
      refuses(entryWith({ callData: encodeKernelCalls(calls) }))
    refuses(entryWith({ callData: "0x" }))
    // The same two burns, with bytes after them.
    refuses(entryWith({ callData: `${rootStop.userOperation.callData}00` }))
  })

  test("refuses any nonce but the signer's own key under the request's", () => {
    const nonce = (key: bigint, sequence = 0n) => toHex((key << 64n) | sequence)
    // The signer's key 0, where its account changes run.
    refuses(entryWith({ nonce: nonce(getKernelReplayableRootNonceKey()) }))
    refuses(entryWith({ nonce: toHex(nonceOf(phone, "device")) }, deviceStop))
    // Another request's key, the request's own key, another signer's key.
    refuses(entryWith({ nonce: nonce(getKernelReplayableRootNonceKey(7n)) }))
    refuses(entryWith({ nonce: nonce(requestKeyOf()) }))
    refuses(entryWith({ nonce: nonce(stopKeyOf(phone, "device")) }))
    refuses(
      entryWith({ nonce: nonce(stopKeyOf(tablet, "device")) }, deviceStop)
    )
    refuses(entryWith({ nonce: nonce(stopKeyOf(main)) }, deviceStop))
    // The ordinary key binds an operation to its chain; enable mode
    // installs modules inline; a key in another form is another key.
    refuses(entryWith({ nonce: nonce(getKernelRootNonceKey(0x51cen)) }))
    refuses(entryWith({ nonce: nonce(stopKeyOf(main) | (0x08n << 184n)) }))
    refuses(entryWith({ nonce: nonce(stopKeyOf(main) | (1n << 16n)) }))
    refuses(
      entryWith(
        { nonce: nonce(stopKeyOf(phone, "device") | (1n << 16n)) },
        deviceStop
      )
    )
    // Any sequence of the right key is read.
    expect(
      parseSliceWalletRecoveryStop(
        entryWith({ nonce: nonce(stopKeyOf(main), 9n) })
      ).sequence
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

  test("refuses a device whose permission is the request's own", async () => {
    // The key such a stop would run on is the request's.
    const own = {
      permissionId: getSliceWalletDevicePermissionId(phone.credentialIdHash),
      requestKey: 7n
    }
    refuses(
      entryWith(
        {
          callData: encodeKernelCalls(buildRecoveryRequestBurnCalls(own)),
          nonce: toHex(getSliceWalletRecoveryNonceKey(own) << 64n)
        },
        deviceStop
      )
    )
    // The main passkey stops a request of that permission like any other.
    const byMain = await signStop({ by: main, request: own })
    expect(parseSliceWalletRecoveryStop(stopEntryOf(byMain)).request).toEqual(
      own
    )
  })
})

describe("verifying a stop", () => {
  const verify = (
    stop: Pick<SliceWalletRecoveryStop, "signer" | "userOperation">
  ) => verifySliceWalletRecoveryStop({ idOrigin, stop })

  test("takes the signer's own signature, as the main passkey and as a device", () => {
    expect(verify(rootStop)).toBe(true)
    expect(verify(deviceStop)).toBe(true)
  })

  test("refuses the signature of another passkey, at another origin, or under the other validation", async () => {
    const byLater = await signStop({ by: laterMain })
    expect(
      verify({
        signer: rootStop.signer,
        userOperation: {
          ...rootStop.userOperation,
          signature: byLater.userOperation.signature
        }
      })
    ).toBe(false)
    // The key the entry names is the one that must have signed.
    expect(
      verify({
        signer: { ...rootStop.signer, publicKey: laterMain.publicKey },
        userOperation: rootStop.userOperation
      })
    ).toBe(false)
    expect(
      verify(await signStop({ by: main, origin: "https://id.example.com" }))
    ).toBe(false)
    // A device's assertion alone, without its permission's encoding.
    const asRoot = await signStop({ by: phone })
    expect(
      verify({
        signer: deviceStop.signer,
        userOperation: {
          ...deviceStop.userOperation,
          signature: asRoot.userOperation.signature
        }
      })
    ).toBe(false)
    expect(
      verify({
        signer: deviceStop.signer,
        userOperation: { ...deviceStop.userOperation, signature: "0x" }
      })
    ).toBe(false)
  })

  test("refuses a signature made for another stop, and anything that is no stop", async () => {
    const other = await signStop({ by: main, request: requestOf(7n) })
    const later = await signStop({ by: main, sequence: 1n })
    for (const signature of [
      other.userOperation.signature,
      later.userOperation.signature
    ])
      expect(
        verify({
          signer: rootStop.signer,
          userOperation: { ...rootStop.userOperation, signature }
        })
      ).toBe(false)
    expect(
      verify({
        signer: rootStop.signer,
        userOperation: { ...rootStop.userOperation, maxFeePerGas: 1n }
      })
    ).toBe(false)
    expect(
      verify({
        signer: rootStop.signer,
        userOperation: {
          ...rootStop.userOperation,
          nonce: getKernelReplayableRootNonceKey() << 64n
        }
      })
    ).toBe(false)
    // The same two burns on the signer's change key, signed by it: its
    // signature holds, and it is no one-prompt stop.
    const onChangeKey = await signOperation({
      by: main,
      calls: buildRecoveryRequestBurnCalls(request)
    })
    expect(
      verifySliceWalletSignedOperation({
        idOrigin,
        operation: {
          chainId: null,
          signer: rootStop.signer,
          userOperation: onChangeKey
        }
      })
    ).toBe(true)
    expect(
      verify({ signer: rootStop.signer, userOperation: onChangeKey })
    ).toBe(false)
  })
})

describe("what a stop comes to on a chain", () => {
  const stops = [rootStop, deviceStop, laterStop]
  const resolve = async (
    chain: ReturnType<typeof chainWith>,
    stop: SliceWalletRecoveryStop,
    approvals: readonly SliceWalletDeviceApproval[] = []
  ) =>
    resolveSliceWalletRecoveryStopAction({
      approvals,
      idOrigin,
      state: await readState(
        chain,
        getSliceWalletRelayScope({
          creation: null,
          passkeys: [{ approvals, credential: credentialOf(phone) }],
          row: null,
          stops: [...stops, stop]
        })
      ),
      stop
    })
  const standing = (
    chain: ReturnType<typeof chainWith>,
    sequences: readonly (readonly [bigint, bigint])[]
  ) => {
    chain.model.mutate(({ nonces }) => {
      for (const [key, sequence] of sequences) nonces.set(key, sequence)
    })
    return chain
  }

  test("is nothing where the account has no code", async () => {
    expect(await resolve(chainWith([], false), rootStop)).toBe("no_code")
    expect(await resolve(chainWith([], false), deviceStop)).toBe("no_code")
  })

  test("is sent where the chain holds its signer, wherever the request stands below 2", async () => {
    expect(await resolve(chainWith(), rootStop)).toBe("send")
    expect(await resolve(chainWith([phone]), deviceStop)).toBe("send")
    // The proposal ran here: the key stands at 1, and the stop takes it to 3.
    expect(
      await resolve(standing(chainWith(), [[requestKeyOf(), 1n]]), rootStop)
    ).toBe("send")
    // Whatever the signer's own changes ran here before.
    expect(
      await resolve(
        standing(chainWith(), [[getKernelReplayableRootNonceKey(), 3n]]),
        rootStop
      )
    ).toBe("send")
  })

  test("is ended where a stop at sequence 0 finds the request's key at 2 or more", async () => {
    for (const stands of [2n, 3n, 5n])
      expect(
        await resolve(
          standing(chainWith(), [[requestKeyOf(), stands]]),
          rootStop
        )
      ).toBe("ended")
    // Whether these bytes did it or another passkey's.
    expect(
      await resolve(
        standing(chainWith(), [
          [requestKeyOf(), 2n],
          [stopKeyOf(main), 1n]
        ]),
        rootStop
      )
    ).toBe("ended")
    // And before the signer is asked about: a chain that removed it.
    expect(
      await resolve(standing(chainWith(), [[requestKeyOf(), 2n]]), deviceStop)
    ).toBe("ended")
  })

  test("is spent past its sequence, and waits short of it", async () => {
    // Another request on the same nonce key took sequence 0 of the stop's
    // key: the request is not ended, and these bytes never will run.
    expect(
      await resolve(standing(chainWith(), [[stopKeyOf(main), 1n]]), rootStop)
    ).toBe("spent")
    // A later stop: sent at its own sequence, wherever the request stands.
    const again = [
      [requestKeyOf(), 3n],
      [stopKeyOf(main), 1n]
    ] as const
    expect(await resolve(standing(chainWith(), again), laterStop)).toBe("send")
    expect(
      await resolve(
        standing(chainWith(), [
          [requestKeyOf(), 5n],
          [stopKeyOf(main), 2n]
        ]),
        laterStop
      )
    ).toBe("spent")
    // The first stop never reached this chain.
    expect(await resolve(chainWith(), laterStop)).toBe("earlier_stop_missing")
  })

  test("is refused where the chain does not hold its signer the way it signed", async () => {
    // A device the chain never held, with no approval.
    expect(await resolve(chainWith(), deviceStop)).toBe(
      "signer_without_authority"
    )
    // The main passkey's stop where the chain's root is another passkey.
    const byLater = await signStop({ by: laterMain })
    expect(await resolve(chainWith([phone]), byLater)).toBe(
      "signer_without_authority"
    )
    // A device's signature by the passkey the chain holds as its root, and
    // the main passkey's by one it holds as a device.
    expect(
      await resolve(chainWith(), await signStop({ by: main, kind: "device" }))
    ).toBe("signer_without_authority")
    expect(
      await resolve(chainWith([phone]), await signStop({ by: phone }))
    ).toBe("signer_without_authority")
  })

  test("installs first a device the chain's main passkey approved", async () => {
    const approval = await approve(main, phone)
    expect(await resolve(chainWith(), deviceStop, [approval])).toBe(
      "install_then_send"
    )
    // Installed already, the approval is not asked about.
    expect(await resolve(chainWith([phone]), deviceStop, [approval])).toBe(
      "send"
    )
    // An approval of another main passkey, a spent one, and none.
    expect(
      await resolve(chainWith(), deviceStop, [await approve(laterMain, phone)])
    ).toBe("signer_without_authority")
    const spent = chainWith()
    spent.model.mutate(({ installNonces }) =>
      installNonces.set(deviceKeyOf(phone), 1n)
    )
    expect(await resolve(spent, deviceStop, [approval])).toBe(
      "signer_without_authority"
    )
    expect(await resolve(chainWith(), deviceStop)).toBe(
      "signer_without_authority"
    )
  })

  test("needs the stop's keys in the read", async () => {
    const state = await readState(
      chainWith(),
      getSliceWalletRelayScope({ creation: null, passkeys: [], row: null })
    )
    expect(() =>
      resolveSliceWalletRecoveryStopAction({ idOrigin, state, stop: rootStop })
    ).toThrow()
  })
})
