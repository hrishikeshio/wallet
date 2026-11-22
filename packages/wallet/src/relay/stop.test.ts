import { describe, expect, test } from "bun:test"
import {
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey
} from "../protocol/kernel"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import { getSliceWalletRelayStoredStops } from "./operation"
import { planSliceWalletRelay } from "./plan"
import { getSliceWalletRelayScope } from "./scope"
import {
  isSliceWalletRelayStopNonce,
  readSliceWalletRelayStopOperation
} from "./stop"
import {
  account,
  chainWith,
  creation,
  first,
  idOrigin,
  readState,
  requestOf,
  rowOf,
  second,
  signStop,
  stopEntryOf,
  third
} from "./test/relayFixtures"

const passkeys = [rowOf(first), rowOf(second), rowOf(third)]

/** A chain's plan with only stored `stops`, read through the relay's scope. */
const planStops = async (
  chain: ReturnType<typeof chainWith>,
  stops: readonly SliceWalletRecoveryStop[]
) =>
  planSliceWalletRelay({
    account,
    creation,
    row: null,
    sponsored: true,
    state: await readState(
      chain,
      getSliceWalletRelayScope({ creation, passkeys, row: null, stops })
    ),
    stops
  })

describe("the keys a stop runs on", () => {
  test("are the root's replayable keys under a request's nonce key, and no other", () => {
    expect(
      isSliceWalletRelayStopNonce(getKernelReplayableRootNonceKey(1n) << 64n)
    ).toBe(true)
    expect(
      isSliceWalletRelayStopNonce(
        (getKernelReplayableRootNonceKey(0xffffn) << 64n) | 3n
      )
    ).toBe(true)
    for (const nonce of [
      // Copies run under nonce key 0.
      getKernelReplayableRootNonceKey() << 64n,
      // Bound to a chain.
      getKernelRootNonceKey(1n) << 64n,
      // A permission's, where a recovery request's own operations run.
      getKernelPermissionNonceKey({
        customKey: 1n,
        permissionId: "0x0000c0de",
        replayable: true
      }) << 64n,
      -1n,
      1n << 256n
    ])
      expect(isSliceWalletRelayStopNonce(nonce)).toBe(false)
  })
})

describe("admitting a stop", () => {
  test("admits the two burns of one request signed by any owner", async () => {
    for (const by of [first, second]) {
      const stop = await signStop({ by })
      expect(
        readSliceWalletRelayStopOperation({ idOrigin, operation: stop })
      ).toEqual({ kind: "stop", request: requestOf() })
    }
  })

  test("refuses a signature that is not its signer's, and calls wider than the burns", async () => {
    const stop = await signStop({ by: first })
    const other = await signStop({ by: second })
    expect(
      readSliceWalletRelayStopOperation({
        idOrigin,
        operation: { signer: other.signer, userOperation: stop.userOperation }
      })
    ).toEqual({ refused: "signature_invalid" })
    // Made at another origin.
    const elsewhere = await signStop({
      by: first,
      origin: "https://evil.example"
    })
    expect(
      readSliceWalletRelayStopOperation({ idOrigin, operation: elsewhere })
    ).toEqual({ refused: "signature_invalid" })
    // A fee, or another request's key under this one's nonce: no stop.
    expect(
      readSliceWalletRelayStopOperation({
        idOrigin,
        operation: {
          ...stop,
          userOperation: { ...stop.userOperation, maxFeePerGas: 1n }
        }
      })
    ).toBeNull()
    const another = await signStop({ by: first, request: requestOf(0x77n) })
    expect(
      readSliceWalletRelayStopOperation({
        idOrigin,
        operation: {
          ...stop,
          userOperation: {
            ...stop.userOperation,
            callData: another.userOperation.callData
          }
        }
      })
    ).toBeNull()
  })
})

describe("the account's stored stops", () => {
  test("are the entries that read as its own stops, whoever signed them", async () => {
    const byFirst = await signStop({ by: first })
    const bySecond = await signStop({ by: second, request: requestOf(0x77n) })
    expect(
      getSliceWalletRelayStoredStops({
        account,
        entries: [stopEntryOf(byFirst), stopEntryOf(bySecond), { nothing: 1 }],
        idOrigin
      }).map(({ request, signer }) => [
        request.requestKey,
        signer.credentialIdHash
      ])
    ).toEqual([
      [requestOf().requestKey, first.credentialIdHash],
      [0x77n, second.credentialIdHash]
    ])
    // Another account's, and one signed elsewhere, are left out.
    expect(
      getSliceWalletRelayStoredStops({
        account: "0x0000000000000000000000000000000000000ACc",
        entries: [stopEntryOf(byFirst)],
        idOrigin
      })
    ).toEqual([])
    expect(
      getSliceWalletRelayStoredStops({
        account,
        entries: [
          stopEntryOf(
            await signStop({ by: first, origin: "https://evil.example" })
          )
        ],
        idOrigin
      })
    ).toEqual([])
  })
})

describe("the relayer's plan with stored stops", () => {
  test("sends the first that has something to do, signed by an owner the chain holds", async () => {
    const ended = await signStop({ by: first })
    const byThird = await signStop({ by: third, request: requestOf(0x77n) })
    const bySecond = await signStop({ by: second, request: requestOf(0x78n) })
    // `second` is an owner here; `third` is not.
    const chain = chainWith({ added: [second] })
    chain.model.mutate(({ nonces }) =>
      nonces.set(
        getKernelPermissionNonceKey({
          customKey: requestOf().requestKey,
          permissionId: requestOf().permissionId,
          replayable: true
        }),
        2n
      )
    )
    const plan = await planStops(chain, [ended, byThird, bySecond])
    expect(
      plan.status === "planned" &&
        plan.steps.map((step) =>
          step.kind === "operation" && step.operation.kind === "stop"
            ? [step.source, step.operation.request.requestKey]
            : step.kind
        )
    ).toEqual([["stop", 0x78n]])
    // With none to do, the chain is current: no stop deploys anything.
    expect(await planStops(chainWith({ deployed: false }), [bySecond])).toEqual(
      {
        status: "current"
      }
    )
  })
})
