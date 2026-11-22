import { describe, expect, test } from "bun:test"
import { createPublicClient, custom } from "viem"
import { getSliceWalletAccountTargetScope } from "../accountTarget"
import { verifySliceWalletAccountTargetProof } from "../protocol/accountTarget"
import { sliceWalletChainRotationNonceKey } from "../protocol/rotationNonce"
import {
  getSliceWalletAccountChangeApproval,
  getSliceWalletAccountChangeProof,
  prepareSliceWalletAccountChange,
  signSliceWalletAccountChange
} from "../rotation/change"
import { readSliceWalletAccountState } from "../rotation/state"
import { createAccountChain } from "../rotation/test/accountChain"
import { signTestPasskeyApproval } from "../test/passkeyApproval"
import type { SliceWalletPublicClient } from "../types/account"
import { getSliceWalletRelayOperationHash } from "./batch"
import { parseSliceWalletRelayOperation } from "./operation"
import { planSliceWalletRelay } from "./plan"
import { getSliceWalletRelayQuote } from "./quote"
import { getSliceWalletRelayScope } from "./scope"
import { simulateSliceWalletRelay } from "./simulation"
import {
  account,
  chainId,
  chainWith,
  createRelayChainNode,
  creation,
  credentialOf,
  first,
  idOrigin,
  installHash,
  ownerOf,
  previousOf,
  readState,
  rowOf,
  second,
  signerOf,
  targetAt
} from "./test/relayFixtures"
import { buildSliceWalletRelayTransactions } from "./transactions"

const rollup = 10
const passkeys = [rowOf(first), rowOf(second)]
const sender = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f"
const quoteOf = (on: number) => {
  const quote = getSliceWalletRelayQuote({
    baseFeePerGas: 1_000_000n,
    chainId: on,
    dataFeePerByteWei: 0n,
    maxPriorityFeePerGas: 1_000_000n
  })
  if (quote === null) throw new Error("The chain can't be priced.")
  return quote
}

describe("adding a passkey on two chains with one approval", () => {
  test("signs each chain's own operation and the copy once, and the relay takes each where it belongs", async () => {
    const target = targetAt(1)
    // The account has code here, and none yet on the rollup.
    const local = chainWith()
    const elsewhere = createAccountChain({
      account,
      chainId: rollup,
      creation: creation.call
    })
    // What a passkey reads of each chain to build the change.
    const scope = getSliceWalletAccountTargetScope({
      passkeys: [credentialOf(first), credentialOf(second)],
      recoveryMethods: creation.recovery === null ? [] : [creation.recovery],
      target
    })
    const states = new Map([
      [chainId, await readState(local, scope)],
      [rollup, await readSliceWalletStateOn(elsewhere, scope)]
    ])
    const prepared = prepareSliceWalletAccountChange({
      chains: [chainId, rollup].map((on) => ({
        chainId: on,
        quote: quoteOf(on),
        state: states.get(on) ?? fail()
      })),
      creation,
      previous: previousOf(1),
      signer: credentialOf(first),
      target
    })
    expect(prepared.skipped).toEqual([])
    const [onLocal, onRollup] = prepared.operations
    if (onLocal === undefined || onRollup === undefined) return fail()
    // Each its own chain's: the rollup's deploys the account through its
    // Staker, the local one runs on the code it has, both at the
    // chain-bound key's first sequence.
    expect(onLocal.userOperation.factory).toBeUndefined()
    expect(onRollup.userOperation.factory).toBeDefined()
    expect(
      [onLocal, onRollup].map(({ userOperation }) => userOperation.nonce)
    ).toEqual([
      sliceWalletChainRotationNonceKey << 64n,
      sliceWalletChainRotationNonceKey << 64n
    ])

    // One prompt: the passkey approves the root of all three.
    const operations = [
      ...prepared.operations,
      { chainId: null, userOperation: prepared.copy }
    ]
    const approval = getSliceWalletAccountChangeApproval({
      installHash,
      operations
    })
    expect(approval.proofs.map((proof) => proof.length)).toEqual([2, 2, 1])
    const signed = signSliceWalletAccountChange({
      approval: await signTestPasskeyApproval({
        challenge: approval.challenge,
        key: first.key,
        origin: idOrigin,
        publicKey: first.publicKey
      }),
      operations,
      proofs: approval.proofs,
      proposals: approval.proposals,
      root: approval.root
    })
    const [local1, rollup1, copy] = signed
    if (local1 === undefined || rollup1 === undefined || copy === undefined)
      return fail()

    // The copy proves the target.
    const proof = getSliceWalletAccountChangeProof({
      copy: copy.userOperation,
      installHash,
      signer: credentialOf(first)
    })
    expect(
      verifySliceWalletAccountTargetProof({ idOrigin, proof, target })
    ).toBe(true)
    const row = { proof, target }

    // Each chain's operation is admitted for its own chain alone.
    const admit = (operation: (typeof signed)[number], chainIds: number[]) =>
      parseSliceWalletRelayOperation({
        account,
        idOrigin,
        operation: {
          chainIds,
          signer: signerOf(first),
          userOperation: operation.userOperation
        },
        passkeys,
        row
      })
    const admitted = admit(local1, [chainId])
    expect(admitted).toMatchObject({ operation: { kind: "change" } })
    expect(admit(rollup1, [rollup])).toMatchObject({
      operation: { kind: "change" }
    })
    expect(admit(copy, [chainId, rollup])).toMatchObject({
      operation: { kind: "copy", version: 1 }
    })
    // Taken to the other chain, its signature is for none there.
    expect(admit(local1, [rollup])).toEqual({ refused: "signature_invalid" })
    if (!("operation" in admitted)) return fail()

    // The local plan is the operation alone; the rollup's deploys itself.
    const plan = planSliceWalletRelay({
      account,
      creation,
      operation: { operation: admitted.operation, source: 0 },
      row,
      sponsored: false,
      state: await readState(
        local,
        getSliceWalletRelayScope({ creation, passkeys, row })
      )
    })
    expect(
      plan.status === "planned" && plan.steps.map(({ kind }) => kind)
    ).toEqual(["operation"])
    if (plan.status !== "planned") return fail()

    // Run, it makes `second` an owner and marks the target.
    const transactions = buildSliceWalletRelayTransactions({
      account,
      chainId,
      creation,
      sender,
      steps: plan.steps
    })
    const node = createRelayChainNode(
      local,
      new Map([
        [
          local1.userOperation.nonce,
          getSliceWalletRelayOperationHash({
            chainId,
            userOperation: local1.userOperation
          })
        ]
      ])
    )
    const client: SliceWalletPublicClient = createPublicClient({
      transport: custom({
        request: ({ method, params }) => node.request(method, params ?? [])
      })
    })
    const simulated = await simulateSliceWalletRelay({
      account,
      chainId,
      client,
      scope: getSliceWalletRelayScope({ creation, passkeys, row }),
      sender,
      steps: plan.steps,
      transactions
    })
    expect(simulated.ok).toBe(true)
    if (!simulated.ok) return fail()
    expect(
      simulated.state.root.owners.map((owner) => owner.toLowerCase()).sort()
    ).toEqual(
      [ownerOf(first), ownerOf(second)]
        .map((owner) => owner.toLowerCase())
        .sort()
    )
    expect(simulated.operation?.success).toBe(true)
  })
})

const fail = (): never => {
  throw new Error("The change did not come out as expected.")
}

/** A chain's state read through `scope`, on a chain other than the local one. */
const readSliceWalletStateOn = (
  chain: ReturnType<typeof createAccountChain>,
  scope: Parameters<typeof readState>[1]
) =>
  readSliceWalletAccountState({
    account,
    chainId: chain.chainId,
    client: chain.client,
    scope
  })
