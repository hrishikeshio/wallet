import { describe, expect, test } from "bun:test"
import { type Address, type Hex, toHex } from "viem"
import { encodeKernelCalls } from "../kernel/execution"
import { hashSliceWalletAccountTarget } from "../protocol/accountTarget"
import { buildSliceWalletAccountTargetMarkerCalls } from "../protocol/accountTargetMarkers"
import {
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "../protocol/devicePermission"
import { isAcceptedSliceRotationUserOperation } from "../protocol/execution/utils/sliceUserOperationPolicy"
import {
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "../protocol/kernel"
import {
  buildRecoveryCancelCall,
  buildRecoveryProposalCall,
  buildRecoveryRequestBurnCalls,
  getSliceWalletRecoveryNonceKey
} from "../recovery"
import { getSliceWalletRotationNonceKey } from "../rotation/operation"
import type {
  SliceWalletRelayOperationRefusal,
  SliceWalletRelayOperationRequest
} from "../types/relay"
import { sliceWalletRelayLimits } from "./limits"
import {
  getSliceWalletRelayStoredOperation,
  isSliceWalletRelayChangeNonce,
  parseSliceWalletRelayOperation,
  readSliceWalletRelayOperation,
  readSliceWalletRelayTargetOperation
} from "./operation"
import {
  account,
  chainId,
  credentialOf,
  idOrigin,
  laterMain,
  main,
  phone,
  recovery,
  rotationTo,
  rowOf,
  signerOf,
  signOperation,
  spare,
  storedRow,
  tablet,
  targetOf,
  targetOperation,
  wireOf
} from "./test/relayFixtures"

/** The stored target: its first, removing the spare passkey. */
const target = targetOf({
  removed: [{ credentialIdHash: spare.credentialIdHash, version: 1 }]
})
const burn = encodeSliceWalletDeviceApprovalBurnCall({
  account,
  permissionId: getSliceWalletDevicePermissionId(spare.credentialIdHash)
})
/** The change the main passkey signed for it, once for every chain. */
const admitted = await targetOperation({ by: main, calls: [burn], target })
const row = storedRow(target, admitted)
const passkeys = [rowOf(main), rowOf(phone), rowOf(spare, { removed: true })]

const parse = (
  operation: SliceWalletRelayOperationRequest,
  given: Partial<Parameters<typeof parseSliceWalletRelayOperation>[0]> = {}
) =>
  parseSliceWalletRelayOperation({
    account,
    idOrigin,
    operation,
    passkeys,
    row,
    ...given
  })
const refusal = (
  operation: SliceWalletRelayOperationRequest,
  given?: Partial<Parameters<typeof parseSliceWalletRelayOperation>[0]>
): SliceWalletRelayOperationRefusal | "admitted" => {
  const parsed = parse(operation, given)
  return "refused" in parsed ? parsed.refused : "admitted"
}
/** The admitted operation with fields of its own, signed again. */
const resigned = (
  fields: Parameters<typeof signOperation>[0]["fields"],
  sequence?: bigint
) =>
  targetOperation({
    by: main,
    calls: [burn],
    fields,
    ...(sequence === undefined ? {} : { sequence }),
    target
  })
/** An operation on another nonce: nothing past its nonce is read. */
const at = (
  nonce: bigint,
  callData: Hex = admitted.userOperation.callData
): SliceWalletRelayOperationRequest => ({
  ...admitted,
  userOperation: { ...admitted.userOperation, callData, nonce }
})

describe("reading a relay request's operation", () => {
  test("takes the wire shape of a proof signed for no chain, and nothing else", () => {
    const wire = wireOf(admitted)
    expect(readSliceWalletRelayOperation(wire)).toEqual(admitted)
    expect(
      readSliceWalletRelayOperation(JSON.parse(JSON.stringify(wire)))
    ).toEqual(admitted)
    for (const malformed of [
      null,
      [],
      {},
      // A chain of its own: an operation bound to one chain.
      { ...wire, chainId: 8453 },
      { ...wire, account },
      // A deployment, a paymaster.
      {
        ...wire,
        userOperation: {
          ...wire.userOperation,
          factory: account,
          factoryData: "0x"
        }
      },
      {
        ...wire,
        userOperation: {
          ...wire.userOperation,
          paymaster: account,
          paymasterData: "0x",
          paymasterPostOpGasLimit: "0x0",
          paymasterVerificationGasLimit: "0x0"
        }
      },
      { ...wire, userOperation: { ...wire.userOperation, initCode: "0x" } },
      // Quantities are hex in their one spelling.
      { ...wire, userOperation: { ...wire.userOperation, nonce: 1 } },
      { ...wire, userOperation: { ...wire.userOperation, nonce: "0x01" } },
      { ...wire, signer: { ...wire.signer, kind: "guardian" } },
      // One to eight distinct chains.
      { ...wire, chainIds: [] },
      { ...wire, chainIds: [8453, 8453] },
      { ...wire, chainIds: [0] },
      { ...wire, chainIds: ["8453"] },
      { ...wire, chainIds: [1, 2, 3, 4, 5, 6, 7, 8, 9] },
      { ...wire, chainIds: 8453 }
    ])
      expect(readSliceWalletRelayOperation(malformed)).toBeNull()
  })
})

describe("admitting an operation to the relayer", () => {
  test("admits another proof of the stored target, signed with no fee", async () => {
    expect(parse(admitted)).toEqual({
      operation: { ...admitted, kind: "target" }
    })
    // Any passkey of the account may have signed it: a device here, for
    // several chains.
    const byDevice = await targetOperation({
      by: phone,
      calls: [burn],
      chainIds: [1, 10, 8453],
      kind: "device",
      target
    })
    expect(parse(byDevice)).toEqual({
      operation: { ...byDevice, kind: "target" }
    })
    // Whatever is given beside the fields it is hashed with is not kept.
    const parsed = parse({
      ...admitted,
      userOperation: { ...admitted.userOperation, extra: 1 } as never
    })
    expect("operation" in parsed && parsed.operation.userOperation).toEqual(
      admitted.userOperation
    )
  })

  test("refuses what is past the relay's size bounds", async () => {
    const limits = sliceWalletRelayLimits.operation
    expect(
      refusal({
        ...admitted,
        userOperation: {
          ...admitted.userOperation,
          callData: toHex(new Uint8Array(limits.callData + 1))
        }
      })
    ).toBe("malformed")
    expect(
      refusal({
        ...admitted,
        userOperation: {
          ...admitted.userOperation,
          signature: toHex(new Uint8Array(limits.signature + 1))
        }
      })
    ).toBe("malformed")
    expect(refusal({ ...admitted, chainIds: [] })).toBe("malformed")
    expect(refusal({ ...admitted, chainIds: [8453, 8453] })).toBe("malformed")
  })

  test("admits a fee as a change the account pays for, and refuses a tip with no fee", async () => {
    const paid = await resigned({ maxFeePerGas: 1n })
    expect(parse(paid)).toMatchObject({ operation: { kind: "change" } })
    expect(refusal(await resigned({ maxPriorityFeePerGas: 1n }))).toBe(
      "fee_above_cap"
    )
  })

  test("refuses each gas limit one above its cap, and takes it at the cap", async () => {
    // At no fee: the gas Slice signs such an operation with, and the
    // relay's pre-verification cap.
    const limits = {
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
      expect(refusal(await resigned({ [field]: limits[field] }))).toBe(
        "admitted"
      )
      expect(refusal(await resigned({ [field]: limits[field] + 1n }))).toBe(
        "gas_above_cap"
      )
    }
  })

  test("refuses a deployment and a paymaster", () => {
    for (const extra of [
      { factory: account, factoryData: "0x" },
      { paymaster: account },
      { initCode: "0x" },
      { paymasterAndData: "0x" }
    ])
      expect(
        refusal({
          ...admitted,
          userOperation: { ...admitted.userOperation, ...extra } as never
        })
      ).toBe("not_replayable")
  })

  test("refuses another account's operation", async () => {
    const other = "0x7100000000000000000000000000000000000001" as Address
    expect(refusal(await resigned({ sender: other }))).toBe(
      "not_account_operation"
    )
    expect(refusal(admitted, { account: other })).toBe("not_account_operation")
  })

  test("refuses the ordinary key, which binds an operation to its chain", () => {
    expect(refusal(at(getKernelRootNonceKey() << 64n))).toBe("not_replayable")
    // Enable mode with the replayable bit: it would install modules inline.
    expect(
      refusal(at((getKernelReplayableRootNonceKey() << 64n) | (0x08n << 248n)))
    ).toBe("not_replayable")
  })

  test("refuses a recovery's proposal and its execution, which the account-change policy admits", () => {
    const request = getSliceWalletRecoveryNonceKey({
      permissionId: recovery.permissionId,
      requestKey: 7n
    })
    const execution = {
      callData: encodeKernelCalls(rotationTo(laterMain)),
      nonce: (request << 64n) | 1n
    }
    const proposal = {
      callData: encodeKernelCalls([
        buildRecoveryProposalCall({
          ...execution,
          permissionId: recovery.permissionId
        })
      ]),
      nonce: request << 64n
    }
    for (const { callData, nonce } of [proposal, execution]) {
      expect(
        isAcceptedSliceRotationUserOperation({
          chainId,
          userOperation: { callData, nonce: toHex(nonce), sender: account }
        })
      ).toBe(true)
      expect(refusal(at(nonce, callData))).toBe("not_admitted")
    }
  })

  test("sends for the root's change key and a device's, and for no other", () => {
    const request = getSliceWalletRecoveryNonceKey({
      permissionId: recovery.permissionId,
      requestKey: 7n
    })
    const device = getSliceWalletRotationNonceKey({
      kind: "permission",
      permissionId: getSliceWalletDevicePermissionId(phone.credentialIdHash)
    })
    for (const sequence of [0n, 1n, 41n]) {
      expect(
        isSliceWalletRelayChangeNonce(
          (getKernelReplayableRootNonceKey() << 64n) | sequence
        )
      ).toBe(true)
      expect(isSliceWalletRelayChangeNonce((device << 64n) | sequence)).toBe(
        true
      )
      // A recovery request's proposal and execution, on its own nonce key.
      expect(isSliceWalletRelayChangeNonce((request << 64n) | sequence)).toBe(
        false
      )
    }
    for (const nonce of [
      getKernelReplayableRootNonceKey(1n) << 64n,
      (getKernelReplayableRootNonceKey() << 64n) | (1n << 100n),
      getKernelRootNonceKey() << 64n,
      (device << 64n) | (1n << 100n),
      getKernelPermissionNonceKey({
        permissionId: recovery.permissionId
      }) << 64n,
      getKernelPermissionNonceKey({
        enable: true,
        permissionId: recovery.permissionId,
        replayable: true
      }) << 64n
    ])
      expect(isSliceWalletRelayChangeNonce(nonce)).toBe(false)
  })

  test("refuses nonce key 1 on the root's key, and a key in another form", () => {
    expect(refusal(at(getKernelReplayableRootNonceKey(1n) << 64n))).toBe(
      "not_admitted"
    )
    // Bytes Kernel ignores after the root's type.
    expect(
      refusal(at((getKernelReplayableRootNonceKey() << 64n) | (1n << 100n)))
    ).toBe("not_admitted")
  })

  test("refuses a call outside the account-change policy", async () => {
    const outside = { data: "0x" as Hex, to: account, value: 1n }
    expect(
      refusal(await targetOperation({ by: main, calls: [outside], target }))
    ).toBe("not_admitted")
  })

  test("refuses markers of another version and of another hash", async () => {
    const later = { ...target, version: 2 }
    expect(
      refusal(await targetOperation({ by: main, calls: [burn], target: later }))
    ).toBe("target_mismatch")
    const other = { ...target, removed: [] }
    expect(
      refusal(await targetOperation({ by: main, calls: [burn], target: other }))
    ).toBe("target_mismatch")
    // The stored version under another target's hash.
    const mixed = await signOperation({
      by: main,
      calls: [
        burn,
        ...buildSliceWalletAccountTargetMarkerCalls({
          account,
          targetHash: hashSliceWalletAccountTarget(other),
          version: target.version
        })
      ]
    })
    expect(refusal({ ...admitted, userOperation: mixed })).toBe(
      "target_mismatch"
    )
    // The stored target's hash under another version.
    const ahead = await signOperation({
      by: main,
      calls: [
        burn,
        ...buildSliceWalletAccountTargetMarkerCalls({
          account,
          targetHash: hashSliceWalletAccountTarget(target),
          version: target.version + 1
        })
      ]
    })
    expect(refusal({ ...admitted, userOperation: ahead })).toBe(
      "target_mismatch"
    )
    // The markers of a row that is another account's target.
    const foreign = {
      ...target,
      account: "0x7100000000000000000000000000000000000001" as Address
    }
    const named = await signOperation({
      by: main,
      calls: [
        burn,
        ...buildSliceWalletAccountTargetMarkerCalls({
          account,
          targetHash: hashSliceWalletAccountTarget(foreign),
          version: foreign.version
        })
      ]
    })
    expect(
      refusal(
        { ...admitted, userOperation: named },
        { row: { ...row, target: foreign } }
      )
    ).toBe("target_mismatch")
  })

  test("refuses a target operation of an account with no target stored", () => {
    expect(refusal(admitted, { row: null })).toBe("target_missing")
  })

  test("refuses a change without markers, a stop among them", async () => {
    // A device's uninstall alone: the outage path of a removal.
    const uninstall = encodeKernelPermissionUninstallCalls(
      account,
      getSliceWalletDevicePermissionData(credentialOf(tablet))
    ).map((call) => ({ ...call, value: 0n }))
    const stop = buildRecoveryRequestBurnCalls({
      permissionId: recovery.permissionId,
      requestKey: 7n
    })
    const cancel = buildRecoveryCancelCall({
      account,
      callData: "0x1234",
      nonce: 1n,
      permissionId: recovery.permissionId
    })
    for (const calls of [uninstall, stop, [cancel, ...stop]]) {
      const userOperation = await signOperation({ by: main, calls })
      // The account-change policy takes each: no kind of the relayer's does.
      expect(
        isAcceptedSliceRotationUserOperation({
          chainId,
          userOperation: {
            callData: userOperation.callData,
            nonce: toHex(userOperation.nonce),
            sender: account
          }
        })
      ).toBe(true)
      expect(refusal({ ...admitted, userOperation })).toBe("not_admitted")
      // With no target stored it is refused all the same.
      expect(refusal({ ...admitted, userOperation }, { row: null })).toBe(
        "not_admitted"
      )
    }
  })

  test("refuses a signature by another key", async () => {
    // The phone signs as the root, and as the main passkey's own device.
    const forged = await targetOperation({ by: phone, calls: [burn], target })
    expect(refusal({ ...forged, signer: signerOf(main, "root") })).toBe(
      "signature_invalid"
    )
    const byDevice = await targetOperation({
      by: phone,
      calls: [burn],
      kind: "device",
      target
    })
    expect(
      refusal({
        ...byDevice,
        signer: { ...byDevice.signer, publicKey: tablet.publicKey }
      })
    ).toBe("signature_invalid")
    // A device's signature under the root's key, and the reverse.
    expect(
      refusal({ ...admitted, signer: { ...admitted.signer, kind: "device" } })
    ).toBe("signature_invalid")
    expect(refusal({ ...byDevice, signer: signerOf(phone, "root") })).toBe(
      "signature_invalid"
    )
    // Signed at another origin than Slice ID's.
    expect(refusal(admitted, { idOrigin: "https://example.com" })).toBe(
      "signature_invalid"
    )
  })

  test("refuses a signer the rows do not hold, or hold with another key", async () => {
    const stranger = await targetOperation({
      by: tablet,
      calls: [burn],
      kind: "device",
      target
    })
    expect(refusal(stranger)).toBe("signer_unknown")
    // The key it really signed with, under a passkey the account holds.
    expect(
      refusal({
        ...stranger,
        signer: { ...stranger.signer, credentialIdHash: phone.credentialIdHash }
      })
    ).toBe("signature_invalid")
    expect(
      refusal(admitted, {
        passkeys: [rowOf({ ...main, publicKey: laterMain.publicKey })]
      })
    ).toBe("signer_unknown")
  })

  test("refuses a removed signer", async () => {
    const removed = await targetOperation({
      by: spare,
      calls: [burn],
      kind: "device",
      target
    })
    expect(refusal(removed)).toBe("signer_removed")
    expect(refusal(removed, { passkeys: [rowOf(spare)] })).toBe("admitted")
  })
})

describe("a target operation", () => {
  const read = (
    operation: SliceWalletRelayOperationRequest,
    given: Partial<
      Parameters<typeof readSliceWalletRelayTargetOperation>[0]
    > = {}
  ) =>
    readSliceWalletRelayTargetOperation({
      account,
      idOrigin,
      operation,
      row,
      ...given
    })

  test("is one whose batch ends with a target's markers", async () => {
    expect(read(admitted)).toEqual({ kind: "target" })
    const unmarked = await signOperation({ by: main, calls: [burn, burn] })
    expect(read({ ...admitted, userOperation: unmarked })).toBeNull()
    expect(
      read({ ...admitted, userOperation: unmarked }, { row: null })
    ).toBeNull()
  })

  test("is admitted only as a proof of the stored target", async () => {
    expect(read(admitted, { row: null })).toEqual({
      refused: "target_missing"
    })
    expect(
      read(admitted, { row: { ...row, target: { ...target, removed: [] } } })
    ).toEqual({ refused: "target_mismatch" })
    // A row that is another account's, or holds no target.
    expect(
      read(admitted, {
        row: {
          ...row,
          target: {
            ...target,
            account: "0x7100000000000000000000000000000000000001"
          }
        }
      })
    ).toEqual({ refused: "target_mismatch" })
    expect(
      read(admitted, { row: { ...row, target: { version: 1 } as never } })
    ).toEqual({ refused: "target_mismatch" })
    expect(
      read({
        ...admitted,
        signer: signerOf(phone, "root")
      })
    ).toEqual({ refused: "signature_invalid" })
  })
})

describe("the stored proof as an operation", () => {
  const stored = (given: Partial<typeof row.proof> = {}) =>
    getSliceWalletRelayStoredOperation({
      account,
      chainIds: [1, 8453],
      idOrigin,
      passkeys,
      row: { ...row, proof: { ...row.proof, ...given } }
    })

  test("is relayed when it is zero-fee and signed for every chain", () => {
    expect(stored()).toEqual({
      ...admitted,
      chainIds: [1, 8453],
      kind: "target"
    })
  })

  test("is a change the account pays for when it has a fee", async () => {
    const paid = await resigned({ maxFeePerGas: 1_000_000n })
    expect(stored({ userOperation: paid.userOperation })).toMatchObject({
      chainIds: [1, 8453],
      kind: "change"
    })
  })

  test("is not when it is bound to a chain or its signer was removed", async () => {
    expect(stored({ chainId: 8453 })).toBeNull()
    expect(
      getSliceWalletRelayStoredOperation({
        account,
        chainIds: [8453],
        idOrigin,
        passkeys: [rowOf(main, { removed: true })],
        row
      })
    ).toBeNull()
    // Past the relay's bounds, although within a proof's.
    const wide = await resigned({ callGasLimit: 2_000_000n })
    expect(stored({ userOperation: wide.userOperation })).toBeNull()
  })
})
