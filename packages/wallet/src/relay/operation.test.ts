import { describe, expect, test } from "bun:test"
import { encodeFunctionData } from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { buildSliceWalletAccountChangeCopyCalls } from "../accountTargetCalls"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelStakerFactoryArgs,
  resolveSliceWalletDeployment
} from "../protocol/kernel"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import {
  isSliceWalletRelayChangeNonce,
  isSliceWalletRelayCopyNonce
} from "./changeOperation"
import { sliceWalletRelayLimits } from "./limits"
import {
  getSliceWalletRelayStoredCopies,
  parseSliceWalletRelayOperation,
  readSliceWalletRelayOperation
} from "./operation"
import { isSliceWalletRelayStopNonce } from "./stop"
import {
  account,
  addOwnerOf,
  chainId,
  changeOf,
  changeOperation,
  copyOf,
  creation,
  credentialOf,
  first,
  idOrigin,
  markersOf,
  requestKeyOf,
  rowOf,
  second,
  signedCopy,
  signerOf,
  signStop,
  signTogether,
  stopOperation,
  storedRow,
  targetAt,
  third,
  wireOf
} from "./test/relayFixtures"

const passkeys = [rowOf(first), rowOf(second), rowOf(third)]

/** The row of the account's first target, proven by its copy. */
const firstRow = async () =>
  storedRow(targetAt(1), await signedCopy({ by: first, version: 1 }))

describe("the keys each kind runs on", () => {
  test("a change on the chain-bound rotation key, a copy on the replayable one, a stop under a request's key", () => {
    const change = sliceWalletChainRotationNonceKey << 64n
    const copy = sliceWalletReplayableRotationNonceKey << 64n
    const stop = getKernelReplayableRootNonceKey(7n) << 64n
    const request = requestKeyOf() << 64n
    expect(
      [change, copy, stop, request, 0n].map((nonce) => [
        isSliceWalletRelayChangeNonce(nonce),
        isSliceWalletRelayCopyNonce(nonce),
        isSliceWalletRelayStopNonce(nonce)
      ])
    ).toEqual([
      [true, false, false],
      [false, true, false],
      [false, false, true],
      // A recovery request's own operations run under its permission.
      [false, false, false],
      // Everyday operations run on key 0.
      [false, false, false]
    ])
    // A permission's replayable key under a request key is no stop's.
    expect(
      isSliceWalletRelayStopNonce(
        getKernelPermissionNonceKey({
          customKey: 7n,
          permissionId: "0x0000c0de",
          replayable: true
        }) << 64n
      )
    ).toBe(false)
  })
})

describe("a chain's own operation of a change", () => {
  test("is admitted for its one chain, signed under one approval of several", async () => {
    const row = await firstRow()
    const own = changeOf({
      calls: [addOwnerOf(second), ...markersOf(targetAt(1))]
    })
    // Signed together with the copy: two leaves under one approval.
    const [signed, copy] = await signTogether({
      by: first,
      operations: [
        { chainId, userOperation: own },
        { chainId: null, userOperation: copyOf(1) }
      ]
    })
    if (signed === undefined || copy === undefined) throw new Error("Unsigned.")
    // The signature is the prefix, the root, a proof of one level and the approval.
    expect(signed.userOperation.signature.slice(0, 4)).toBe("0xff")
    expect(signed.userOperation.signature.slice(68, 70)).toBe("01")
    const request = {
      chainIds: [chainId],
      signer: signerOf(first),
      userOperation: signed.userOperation
    }
    const parsed = parseSliceWalletRelayOperation({
      account,
      idOrigin,
      operation: request,
      passkeys,
      row
    })
    expect(parsed).toEqual({
      operation: { ...request, kind: "change" }
    })
    // Its wire form reads back as it was, for its chain.
    expect(readSliceWalletRelayOperation(wireOf(request))).toEqual(request)
    // And the copy signed with it is admitted as one.
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: {
          chainIds: [chainId, 10],
          signer: signerOf(first),
          userOperation: copy.userOperation
        },
        passkeys,
        row
      })
    ).toMatchObject({ operation: { kind: "copy", version: 1 } })
  })

  test("with no fee, for one chain, at a change's limits: another chain's operation pays for it", async () => {
    const row = await firstRow()
    // Past what a copy or a stop is signed with, within a change's.
    const free = changeOf({
      calls: [addOwnerOf(second), ...markersOf(targetAt(1))],
      fields: {
        callGasLimit: 1_200_000n,
        maxFeePerGas: 0n,
        maxPriorityFeePerGas: 0n
      }
    })
    const [signed] = await signTogether({
      by: first,
      operations: [
        { chainId, userOperation: free },
        { chainId: null, userOperation: copyOf(1) }
      ]
    })
    if (signed === undefined) throw new Error("Unsigned.")
    const request = {
      chainIds: [chainId],
      signer: signerOf(first),
      userOperation: signed.userOperation
    }
    const parse = (operation: typeof request) =>
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation,
        passkeys,
        row
      })
    expect(parse(request)).toEqual({
      operation: { ...request, kind: "change" }
    })
    // Still for its one chain alone, and a priority fee with no fee is none.
    expect(parse({ ...request, chainIds: [chainId, 10] })).toEqual({
      refused: "not_admitted"
    })
    expect(
      parse({
        ...request,
        userOperation: { ...request.userOperation, maxPriorityFeePerGas: 1n }
      })
    ).toEqual({ refused: "fee_above_cap" })
  })

  test("deploys only the account itself, through the chain's Slice Staker", async () => {
    const row = await firstRow()
    const { staker } = resolveSliceWalletDeployment({ chainId })
    if (staker === null) throw new Error("No Staker on the local chain.")
    const deploying = await changeOperation({
      by: first,
      userOperation: changeOf({
        calls: [addOwnerOf(second), ...markersOf(targetAt(1))],
        fields: getKernelStakerFactoryArgs({
          factory: creation.call.factory,
          factoryData: creation.call.factoryData,
          staker
        })
      })
    })
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: deploying,
        passkeys,
        row
      })
    ).toMatchObject({ operation: { kind: "change" } })
    // KernelFactory itself, not the Staker: refused.
    const direct = await changeOperation({
      by: first,
      userOperation: changeOf({
        calls: [addOwnerOf(second), ...markersOf(targetAt(1))],
        fields: {
          factory: creation.call.factory,
          factoryData: creation.call.factoryData
        }
      })
    })
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: direct,
        passkeys,
        row
      })
    ).toEqual({ refused: "not_admitted" })
  })

  test("refuses another chain count, another target, another signer and calls past the account's administration", async () => {
    const row = await firstRow()
    const own = await changeOperation({
      by: first,
      userOperation: changeOf({
        calls: [addOwnerOf(second), ...markersOf(targetAt(1))]
      })
    })
    const parse = (
      operation: typeof own,
      options: { passkeys?: typeof passkeys; row?: typeof row | null } = {}
    ) =>
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation,
        passkeys: options.passkeys ?? passkeys,
        row: options.row === undefined ? row : options.row
      })
    expect(parse({ ...own, chainIds: [chainId, 10] })).toEqual({
      refused: "not_admitted"
    })
    expect(parse(own, { row: null })).toEqual({ refused: "target_missing" })
    const later = await changeOperation({
      by: first,
      userOperation: changeOf({
        calls: [addOwnerOf(third), ...markersOf(targetAt(2))]
      })
    })
    expect(parse(later)).toEqual({ refused: "target_mismatch" })
    // Claimed by another passkey than the one that signed it.
    expect(parse({ ...own, signer: signerOf(second) })).toEqual({
      refused: "signature_invalid"
    })
    expect(parse(own, { passkeys: [rowOf(second)] })).toEqual({
      refused: "signer_unknown"
    })
    expect(parse(own, { passkeys: [rowOf(first, { removed: true })] })).toEqual(
      { refused: "signer_removed" }
    )
    // A transfer out of the account is no account change.
    const transfer = await changeOperation({
      by: first,
      userOperation: changeOf({
        calls: [
          {
            data: "0x",
            to: "0x0000000000000000000000000000000000000Bad",
            value: 1n
          }
        ]
      })
    })
    expect(parse(transfer)).toEqual({ refused: "not_admitted" })
    // Its fee within the chain's caps, its gas within the relay's.
    expect(
      parse({
        ...own,
        userOperation: {
          ...own.userOperation,
          maxPriorityFeePerGas: 3_000_000_000n
        }
      })
    ).toEqual({ refused: "fee_above_cap" })
    expect(
      parse({
        ...own,
        userOperation: { ...own.userOperation, callGasLimit: 1_300_001n }
      })
    ).toEqual({ refused: "gas_above_cap" })
    expect(
      parse({
        ...own,
        userOperation: {
          ...own.userOperation,
          sender: "0x0000000000000000000000000000000000000ACc"
        }
      })
    ).toEqual({ refused: "not_account_operation" })
  })
})

describe("a catch-up copy", () => {
  test("is the move on the chain-bound key, the change and its markers, at its version's index", async () => {
    const row = storedRow(
      targetAt(3),
      await signedCopy({ by: second, version: 3 })
    )
    // The copy of the first change, admitted beside a later stored target.
    const copy = await signedCopy({ by: first, version: 1 })
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: copy,
        passkeys,
        row
      })
    ).toEqual({ operation: { ...copy, kind: "copy", version: 1 } })
    // The same calls at another index of the copies: no copy.
    const [moved] = await signTogether({
      by: first,
      operations: [
        {
          chainId: null,
          userOperation: {
            ...copyOf(1),
            nonce: (sliceWalletReplayableRotationNonceKey << 64n) | 4n
          }
        }
      ]
    })
    if (moved === undefined) throw new Error("Unsigned.")
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: { ...copy, userOperation: moved.userOperation },
        passkeys,
        row
      })
    ).toEqual({ refused: "not_admitted" })
    // Without the move on the chain-bound key first: no copy.
    const [unmoved] = await signTogether({
      by: first,
      operations: [
        {
          chainId: null,
          userOperation: {
            ...copyOf(1),
            callData: encodeKernelCalls([
              addOwnerOf(second),
              ...markersOf(targetAt(1))
            ])
          }
        }
      ]
    })
    if (unmoved === undefined) throw new Error("Unsigned.")
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: { ...copy, userOperation: unmoved.userOperation },
        passkeys,
        row
      })
    ).toEqual({ refused: "not_admitted" })
    // A copy above the stored target's version names no stored target.
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: await signedCopy({ by: first, version: 2 }),
        passkeys,
        row: await firstRow()
      })
    ).toEqual({ refused: "target_mismatch" })
  })

  test("is signed with the call gas its calls take, a change's at most, and a stop with what Slice signs one with", async () => {
    const row = await firstRow()
    const copyAt = async (
      gas: Pick<
        ReturnType<typeof copyOf>,
        "callGasLimit" | "verificationGasLimit"
      >
    ) => {
      const [signed] = await signTogether({
        by: first,
        operations: [{ chainId: null, userOperation: { ...copyOf(1), ...gas } }]
      })
      if (signed === undefined) throw new Error("Unsigned.")
      const operation = {
        chainIds: [chainId],
        signer: signerOf(first),
        userOperation: signed.userOperation
      }
      return parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation,
        passkeys,
        row
      })
    }
    const { operation, signedGas } = sliceWalletRelayLimits
    // A recovery of sixteen guardians takes a change's most call gas.
    const widest = {
      callGasLimit: operation.callGasLimit,
      verificationGasLimit: 400_000n
    }
    expect(await copyAt(widest)).toMatchObject({
      operation: { kind: "copy", version: 1 }
    })
    expect(
      await copyAt({ ...widest, callGasLimit: operation.callGasLimit + 1n })
    ).toEqual({ refused: "gas_above_cap" })
    // No copy deploys: its verification gas stays within a stop's.
    expect(
      await copyAt({
        callGasLimit: signedGas.callGasLimit,
        verificationGasLimit: signedGas.verificationGasLimit + 1n
      })
    ).toEqual({ refused: "gas_above_cap" })
    // Its transaction within the relayer's: 1,300,000, 800,000 and
    // EntryPoint's 200,000 fit 2,500,000.
    expect(
      await copyAt({
        callGasLimit: operation.callGasLimit,
        verificationGasLimit: signedGas.verificationGasLimit
      })
    ).toMatchObject({ operation: { kind: "copy", version: 1 } })
    const stop = stopOperation(await signStop({ by: first }))
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: {
          ...stop,
          userOperation: {
            ...stop.userOperation,
            callGasLimit: signedGas.callGasLimit + 1n
          }
        },
        passkeys,
        row: null
      })
    ).toEqual({ refused: "gas_above_cap" })
  })

  test("may make no change, where the target keeps the settings it starts from: the key's move and the markers alone", async () => {
    // The creation's owners and recovery method again: a removal of a
    // method only an index knew of changes nothing a copy carries.
    const kept = {
      ...targetAt(1),
      owners: [credentialOf(first)],
      recovery: creation.recovery
    }
    const unsigned = {
      ...copyOf(1),
      callData: encodeKernelCalls(
        buildSliceWalletAccountChangeCopyCalls({
          chainId,
          next: kept,
          previous: { owners: creation.owners, recovery: creation.recovery }
        })
      )
    }
    expect(decodeKernelCalls(unsigned.callData)).toHaveLength(3)
    const [signed] = await signTogether({
      by: first,
      operations: [{ chainId: null, userOperation: unsigned }]
    })
    if (signed === undefined) throw new Error("Unsigned.")
    const copy = {
      chainIds: [chainId],
      signer: signerOf(first),
      userOperation: signed.userOperation
    }
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: copy,
        passkeys,
        row: storedRow(kept, copy)
      })
    ).toEqual({ operation: { ...copy, kind: "copy", version: 1 } })
    // The key's move alone, without the markers, is still no copy.
    const [bare] = await signTogether({
      by: first,
      operations: [
        {
          chainId: null,
          userOperation: {
            ...unsigned,
            callData: encodeKernelCalls(
              decodeKernelCalls(unsigned.callData)
                .slice(0, 1)
                .map(({ data, to, value }) => ({
                  data: data ?? "0x",
                  to,
                  value: value ?? 0n
                }))
            )
          }
        }
      ]
    })
    if (bare === undefined) throw new Error("Unsigned.")
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: { ...copy, userOperation: bare.userOperation },
        passkeys,
        row: storedRow(kept, copy)
      })
    ).toEqual({ refused: "not_admitted" })
  })

  test("stored copies are read in the order of their versions, one each, whoever signed them", async () => {
    const row = storedRow(
      targetAt(3),
      await signedCopy({ by: second, version: 3 })
    )
    const wire = async (by: typeof first, version: number) => {
      const { signer, userOperation } = wireOf(
        await signedCopy({ by, version })
      )
      return { signer, userOperation }
    }
    const entries = [
      await wire(second, 3),
      await wire(first, 1),
      await wire(first, 2)
    ]
    const read = (given: readonly unknown[]) =>
      getSliceWalletRelayStoredCopies({
        account,
        chainIds: [chainId],
        entries: given,
        idOrigin,
        row
      }).map(({ signer, version }) => [version, signer.credentialIdHash])
    expect(read(entries)).toEqual([
      [1, first.credentialIdHash],
      [2, first.credentialIdHash],
      [3, second.credentialIdHash]
    ])
    // Another copy of a version held already, and an entry that is none,
    // are left out.
    expect(
      read([entries[1], await wire(second, 1), { signer: "nobody" }])
    ).toEqual([[1, first.credentialIdHash]])
    // More entries than the target has versions are no account's list.
    expect(read([...entries, entries[0]])).toEqual([])
    // With no target stored there are no copies to send.
    expect(
      getSliceWalletRelayStoredCopies({
        account,
        chainIds: [chainId],
        entries,
        idOrigin,
        row: null
      })
    ).toEqual([])
  })
})

describe("a one-prompt stop", () => {
  test("is any owner's, at no fee, and a recovery request's own operation is refused", async () => {
    const stop = await signStop({ by: second })
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: stopOperation(stop),
        passkeys,
        row: null
      })
    ).toEqual({
      operation: {
        ...stopOperation(stop),
        kind: "stop",
        request: stop.request
      }
    })
    // The burns of a request's key signed on its own permission's key.
    const burn = {
      data: encodeFunctionData({
        abi: entryPoint09Abi,
        args: [requestKeyOf()],
        functionName: "incrementNonce"
      }),
      to: entryPoint09Address,
      value: 0n
    }
    expect(
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: {
          ...stopOperation(stop),
          userOperation: {
            ...stop.userOperation,
            callData: encodeKernelCalls([burn, burn]),
            nonce: requestKeyOf() << 64n
          }
        },
        passkeys,
        row: null
      })
    ).toEqual({ refused: "not_admitted" })
  })
})
