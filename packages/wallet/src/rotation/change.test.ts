import { describe, expect, test } from "bun:test"
import { parseGwei } from "viem"
import { buildSliceWalletAccountChangeCopyCalls } from "../accountTargetCalls"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import {
  verifySliceWalletAccountTargetProof,
  verifySliceWalletSignedOperation
} from "../protocol/accountTarget"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { getSliceWalletUserOperationFactoryArgs } from "../protocol/factoryValidation"
import { splitKernelNonce } from "../protocol/kernel"
import {
  getSliceWalletAccountChangeCopyNonce,
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import type { SliceWalletAccountTarget } from "../protocol/types/accountTarget"
import { getSliceWalletRootOperationsApprovalHash } from "../protocol/weightedOperations"
import { getSliceWalletRelayOperationSize } from "../relay/batch"
import {
  getSliceWalletRelayCatchUpGas,
  getSliceWalletRelayOperationCost
} from "../relay/cover"
import {
  getSliceWalletRelayOperationGas,
  getSliceWalletRelayQuote
} from "../relay/quote"
import { signTestPasskeyApproval } from "../test/passkeyApproval"
import type {
  SliceWalletAccountChangeChain,
  SliceWalletAccountChangeProofed
} from "../types/rotation"
import {
  getSliceWalletAccountChangeApproval,
  getSliceWalletAccountChangeProof,
  prepareSliceWalletAccountChange,
  signSliceWalletAccountChange
} from "./change"
import { getSliceWalletAccountChangeDummySignature } from "./changeSponsorship"
import { getSliceWalletAccountChangeGas } from "./estimate"
import { signRootAccountChange } from "./test/accountChain"
import { addOwnerCall } from "./test/accountChangeFixtures"
import {
  account,
  type Chain,
  chainWith,
  coordinatesOf,
  creation,
  creationCall,
  credentialOf,
  first,
  firstRecovery,
  idOrigin,
  installHash,
  markerNames,
  nameOf,
  nextRecovery,
  type Passkey,
  phone,
  stateFor,
  tablet,
  target,
  watch
} from "./test/accountTargetWorld"

/** What a decoded call of an operation does. */
const callName = ({
  data,
  to,
  value
}: ReturnType<typeof decodeKernelCalls>[number]) =>
  nameOf({ data: data ?? "0x", to, value: value ?? 0n })

/** The relayer's quote on a chain at `baseFee`, with no data fee. */
const quoteOf = (chainId: number, baseFee: string) => {
  const quote = getSliceWalletRelayQuote({
    baseFeePerGas: parseGwei(baseFee),
    chainId,
    dataFeePerByteWei: 0n,
    maxPriorityFeePerGas: parseGwei("0.001")
  })
  if (quote === null) throw new Error(`No quote on ${chainId}.`)
  return quote
}

const fullCreation = { ...creation, call: creationCall }

/** A chain the account lives on, at `chainId`, with `owners` added. */
const on = (
  chainId: number,
  owners: readonly Passkey[] = [],
  deployed = true
) => chainWith(owners, deployed, chainId)

const stateOf = async (
  chain: Chain,
  of: SliceWalletAccountTarget,
  chainId: number,
  baseFee = "0.01"
): Promise<SliceWalletAccountChangeChain> => ({
  chainId,
  quote: quoteOf(chainId, baseFee),
  state: (
    await stateFor(chain, of, {
      passkeys: [first, phone, tablet, watch].map(credentialOf)
    })
  ).state
})

/** The account's first change: the creation's passkey adds phone. */
const addPhone = target({
  owners: [credentialOf(first), credentialOf(phone)]
})

describe("an account change's operations", () => {
  test("are each chain's own, at its own nonce and fees, and one copy for every chain", async () => {
    const base = on(8453)
    const optimism = on(10)
    // Optimism ran a change of its own before: its rotation key is further.
    optimism.model.mutate(({ nonces }) =>
      nonces.set(sliceWalletChainRotationNonceKey, 2n)
    )
    const chains = [
      await stateOf(base, addPhone, 8453, "0.01"),
      await stateOf(optimism, addPhone, 10, "0.02")
    ]
    const prepared = prepareSliceWalletAccountChange({
      chains,
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: addPhone
    })
    expect(prepared.skipped).toEqual([])
    const [onBase, onOptimism] = prepared.operations
    if (onBase === undefined || onOptimism === undefined)
      throw new Error("Missing operations.")
    expect([onBase.chainId, onOptimism.chainId]).toEqual([8453, 10])
    // The chain-bound rotation key, where each chain stands.
    expect(splitKernelNonce(onBase.userOperation.nonce)).toEqual({
      key: sliceWalletChainRotationNonceKey,
      sequence: 0n
    })
    expect(splitKernelNonce(onOptimism.userOperation.nonce)).toEqual({
      key: sliceWalletChainRotationNonceKey,
      sequence: 2n
    })
    // Each at its own quote, with room for the base fee to double.
    expect(onBase.userOperation.maxFeePerGas).toBeGreaterThanOrEqual(
      2n * parseGwei("0.01")
    )
    expect(onOptimism.userOperation.maxFeePerGas).toBeGreaterThan(
      onBase.userOperation.maxFeePerGas
    )
    // The calls the chain needs, its gas from them and the root's owners.
    const calls = decodeKernelCalls(onBase.userOperation.callData)
    expect(calls.map(callName)).toEqual([
      nameOf(addOwnerCall(phone)),
      ...markerNames
    ])
    expect({
      callGasLimit: onBase.userOperation.callGasLimit,
      verificationGasLimit: onBase.userOperation.verificationGasLimit
    }).toEqual(
      getSliceWalletAccountChangeGas({
        calls: decodeKernelCalls(onBase.userOperation.callData).map(
          ({ data, to }) => ({ data: data ?? "0x", to })
        ),
        chainId: 8453,
        owners: 1,
        // Two chains' operations and the copy: a tree two levels deep.
        proofLevels: 2
      })
    )
    expect(onBase.userOperation.factory).toBeUndefined()
    // The copy: replayable at the change's index, charging nothing.
    expect(prepared.copy).toMatchObject({
      callData: encodeKernelCalls(
        buildSliceWalletAccountChangeCopyCalls({
          chainId: 8453,
          next: addPhone,
          previous: creation
        })
      ),
      maxFeePerGas: 0n,
      maxPriorityFeePerGas: 0n,
      nonce: getSliceWalletAccountChangeCopyNonce(1),
      sender: account,
      signature: "0x"
    })
    expect(splitKernelNonce(prepared.copy.nonce)).toEqual({
      key: sliceWalletReplayableRotationNonceKey,
      sequence: 0n
    })
  })

  test("deploy the account, through the chain's Staker, where it has no code and the signer is one of its creation's owners", async () => {
    const ethereum = on(1, [], false)
    const prepared = prepareSliceWalletAccountChange({
      chains: [await stateOf(ethereum, addPhone, 1, "10")],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: addPhone
    })
    const [operation] = prepared.operations
    expect(operation?.userOperation).toMatchObject(
      getSliceWalletUserOperationFactoryArgs({
        chainId: 1,
        factory: creationCall.factory,
        factoryData: creationCall.factoryData
      }) ?? {}
    )
    expect(operation?.userOperation.factory).toBeDefined()
    // Ethereum's fees, far above a rollup's.
    expect(operation?.userOperation.maxFeePerGas).toBeGreaterThanOrEqual(
      parseGwei("20")
    )
  })

  test("leave out a chain that needs nothing, one the signer can't act on, one with too many calls and one the quote doesn't price", async () => {
    // A chain where phone's addition already ran as a copy: in line.
    const current = on(8453)
    expect(
      current.execute(
        buildSliceWalletAccountChangeCopyCalls({
          chainId: 8453,
          next: addPhone,
          previous: creation
        })
      )
    ).toBe(true)
    // Phone signs the next change; a chain that ran an own operation of
    // its own (its copies no longer line up) and never added phone.
    const stranger = on(10)
    stranger.model.mutate(({ nonces }) =>
      nonces.set(sliceWalletChainRotationNonceKey, 1n)
    )
    expect(
      stranger.execute([
        ...buildSliceWalletAccountChangeCopyCalls({
          chainId: 10,
          next: target({ recovery: null, version: 1 }),
          previous: creation
        }).slice(1)
      ])
    ).toBe(true)
    const addTablet = target({
      owners: [credentialOf(first), credentialOf(phone), credentialOf(tablet)],
      version: 2
    })
    const prepared = prepareSliceWalletAccountChange({
      chains: [
        await stateOf(current, addPhone, 8453),
        await stateOf(stranger, addTablet, 10)
      ],
      creation: fullCreation,
      previous: addPhone,
      signer: credentialOf(phone),
      target: addTablet
    })
    expect(prepared.skipped).toContainEqual({
      chainId: 10,
      reason: "signer_not_owner"
    })
    const done = prepareSliceWalletAccountChange({
      chains: [await stateOf(current, addPhone, 8453)],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: addPhone
    })
    expect(done.skipped).toEqual([{ chainId: 8453, reason: "current" }])
    expect(done.operations).toEqual([])

    // Three owners to add, a recovery to swap and a stop: past one batch.
    const crowded = target({
      owners: [first, phone, tablet, watch].map(credentialOf),
      recovery: nextRecovery
    })
    const stop = { permissionId: firstRecovery.permissionId, requestKey: 7n }
    const wide = on(8453)
    const busy = prepareSliceWalletAccountChange({
      chains: [
        {
          ...(await stateOf(wide, crowded, 8453)),
          state: (
            await stateFor(wide, crowded, {
              passkeys: [first, phone, tablet, watch].map(credentialOf),
              stops: [stop]
            })
          ).state
        }
      ],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      stops: [stop],
      target: crowded
    })
    expect(busy.skipped).toEqual([{ chainId: 8453, reason: "too_many_calls" }])

    // A quote above the chain's caps prices nothing.
    const pricey = prepareSliceWalletAccountChange({
      chains: [
        {
          ...(await stateOf(on(8453), addPhone, 8453)),
          quote: {
            ...quoteOf(8453, "0.01"),
            preVerificationGas: { fixed: 10_000_000n, perByte: 0n }
          }
        }
      ],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: addPhone
    })
    expect(pricey.skipped).toEqual([{ chainId: 8453, reason: "not_priced" }])
  })

  test("uninstall the recovery method a change replaces, named by the settings it starts from", async () => {
    const swapped = target({ recovery: nextRecovery })
    const prepared = prepareSliceWalletAccountChange({
      chains: [await stateOf(on(8453), swapped, 8453)],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: swapped
    })
    const [operation] = prepared.operations
    if (operation === undefined) throw new Error("Missing operation.")
    expect(
      decodeKernelCalls(operation.userOperation.callData).map(callName)
    ).toEqual([
      "uninstall:timelockPolicy",
      "uninstall:scopedCallPolicy",
      "uninstall:weightedSigner",
      "installModule",
      ...markerNames
    ])
    // The copy swaps it the same way, between the rotation key and the
    // markers.
    expect(decodeKernelCalls(prepared.copy.callData).map(callName)).toEqual([
      "incrementNonce:rotation",
      "uninstall:timelockPolicy",
      "uninstall:scopedCallPolicy",
      "uninstall:weightedSigner",
      "installModule",
      ...markerNames
    ])
  })

  test("are the change itself on top of the copies a chain brought up by copies alone lacks", async () => {
    // The second change, by phone: a chain without code, and one deployed
    // but never changed, both answer only to the creation's passkey.
    const addTablet = target({
      owners: [credentialOf(first), credentialOf(phone), credentialOf(tablet)],
      version: 2
    })
    const empty = on(42_161, [], false)
    const bare = on(10)
    const prepared = prepareSliceWalletAccountChange({
      chains: [
        await stateOf(empty, addTablet, 42_161),
        await stateOf(bare, addTablet, 10)
      ],
      creation: fullCreation,
      previous: addPhone,
      signer: credentialOf(phone),
      target: addTablet
    })
    expect(prepared.skipped).toEqual([])
    for (const { chainId, repaysGas, userOperation } of prepared.operations) {
      // It repays the catch-up the relay sends before it: the copy, priced
      // as this change and its copy, and on the chain without code the
      // relay's deployment.
      const signature = getSliceWalletAccountChangeDummySignature({
        chainId,
        proofLevels: prepared.proofLevels
      })
      expect(repaysGas).toBe(
        getSliceWalletRelayCatchUpGas({
          copies: 1,
          copy: {
            callGasLimit: userOperation.callGasLimit,
            size: getSliceWalletRelayOperationSize({
              ...prepared.copy,
              signature
            }),
            verificationGasLimit: userOperation.verificationGasLimit
          },
          deployment: chainId === 42_161 ? creationCall.factoryData : null,
          quote: quoteOf(chainId, "0.01")
        })
      )
      const alone = getSliceWalletRelayOperationGas({
        ...userOperation,
        chainId,
        quote: quoteOf(chainId, "0.01"),
        size: getSliceWalletRelayOperationSize({ ...userOperation, signature })
      })
      expect(
        alone === null ? null : getSliceWalletRelayOperationCost(alone)
      ).toBeLessThan(getSliceWalletRelayOperationCost(userOperation))
      // One copy first: the rotation key at the sequence it leaves.
      expect(splitKernelNonce(userOperation.nonce)).toEqual({
        key: sliceWalletChainRotationNonceKey,
        sequence: 1n
      })
      // The deployment is the relay's: these run after the copies.
      expect(userOperation.factory).toBeUndefined()
      expect(decodeKernelCalls(userOperation.callData).map(callName)).toEqual([
        nameOf(addOwnerCall(tablet)),
        ...markerNames
      ])
    }
    // The first change's copy runs there, then the chain's own operation,
    // signed by phone: tablet is an owner.
    expect(
      bare.execute(
        buildSliceWalletAccountChangeCopyCalls({
          chainId: 10,
          next: addPhone,
          previous: creation
        })
      )
    ).toBe(true)
    const own = prepared.operations.find(({ chainId }) => chainId === 10)
    if (own === undefined) throw new Error("Missing operation.")
    const tree = getSliceWalletAccountChangeApproval({
      installHash,
      operations: [own]
    })
    const [signed] = signSliceWalletAccountChange({
      ...tree,
      approval: signRootAccountChange(tree.challenge, coordinatesOf(phone)),
      operations: [own]
    })
    if (signed === undefined) throw new Error("Missing signed operation.")
    expect(bare.include(signed.userOperation).success).toBe(true)
    const { state } = await stateFor(bare, addTablet, {
      passkeys: [first, phone, tablet].map(credentialOf)
    })
    expect(state.root.owners).toHaveLength(3)
  })
})

describe("one approval of a change", () => {
  test("covers every chain's operation and the copy, each with its proof, and proves the target", async () => {
    const base = on(8453)
    const ethereum = on(1, [], false)
    const prepared = prepareSliceWalletAccountChange({
      chains: [
        await stateOf(base, addPhone, 8453),
        await stateOf(ethereum, addPhone, 1, "10")
      ],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: addPhone
    })
    const operations: SliceWalletAccountChangeProofed[] = [
      { chainId: null, userOperation: prepared.copy },
      ...prepared.operations
    ]
    const { challenge, proofs, proposals, root } =
      getSliceWalletAccountChangeApproval({
        installHash,
        operations
      })
    expect(challenge).toBe(
      getSliceWalletRootOperationsApprovalHash({
        root,
        validator: sliceWalletKernelAddresses.weightedValidator
      })
    )
    expect(proofs.map((proof) => proof.length)).toEqual([2, 2, 1])
    const approval = await signTestPasskeyApproval({
      challenge,
      key: first.key,
      origin: idOrigin,
      publicKey: first.publicKey
    })
    const signed = signSliceWalletAccountChange({
      approval,
      operations,
      proofs,
      proposals,
      root
    })
    const signer = { ...credentialOf(first), installHash }
    for (const operation of signed)
      expect(
        verifySliceWalletSignedOperation({
          idOrigin,
          operation: { ...operation, signer }
        })
      ).toBe(true)
    // Under another install, nothing verifies.
    for (const operation of signed)
      expect(
        verifySliceWalletSignedOperation({
          idOrigin,
          operation: {
            ...operation,
            signer: { ...signer, installHash: `0x${"c1".repeat(32)}` }
          }
        })
      ).toBe(false)
    // The copy proves the target, with no chain read.
    const [copy] = signed
    if (copy === undefined) throw new Error("Missing copy.")
    const proof = getSliceWalletAccountChangeProof({
      copy: copy.userOperation as typeof prepared.copy,
      installHash,
      signer: credentialOf(first)
    })
    expect(proof.chainId).toBeNull()
    expect(
      verifySliceWalletAccountTargetProof({ idOrigin, proof, target: addPhone })
    ).toBe(true)
    expect(() =>
      signSliceWalletAccountChange({
        approval,
        operations,
        proofs: proofs.slice(1),
        proposals: proposals.slice(1),
        root
      })
    ).toThrow("has its proof")
  })

  test("runs each chain's operation, and the copy on a chain at the creation, under the one approval", async () => {
    const base = on(8453)
    const ethereum = on(1, [], false)
    const fresh = on(10)
    const prepared = prepareSliceWalletAccountChange({
      chains: [
        await stateOf(base, addPhone, 8453),
        await stateOf(ethereum, addPhone, 1, "10")
      ],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: addPhone
    })
    const operations: SliceWalletAccountChangeProofed[] = [
      { chainId: null, userOperation: prepared.copy },
      ...prepared.operations
    ]
    const tree = getSliceWalletAccountChangeApproval({
      installHash,
      operations
    })
    // The chain model's form of the creation passkey's approval.
    const [copy, onBase, onEthereum] = signSliceWalletAccountChange({
      ...tree,
      approval: signRootAccountChange(tree.challenge, coordinatesOf(first)),
      operations
    })
    if (copy === undefined || onBase === undefined || onEthereum === undefined)
      throw new Error("Missing operations.")
    expect(base.include(onBase.userOperation).success).toBe(true)
    // Ethereum's operation deploys the account first.
    expect(ethereum.include(onEthereum.userOperation).success).toBe(true)
    expect(ethereum.model.deployed).toBe(true)
    expect(fresh.include(copy.userOperation).success).toBe(true)
    for (const chain of [base, ethereum, fresh]) {
      const { state } = await stateFor(chain, addPhone, {
        passkeys: [credentialOf(first), credentialOf(phone)]
      })
      expect(state.root.owners).toHaveLength(2)
      expect(state.root.installHash).toBe(installHash)
    }
    // The copy moved the chain-bound rotation key on where it ran, so an
    // operation built from that chain's state before never runs after it.
    const { state: after } = await stateFor(fresh, addPhone)
    expect(after.nonces.get(sliceWalletChainRotationNonceKey)).toBe(1n)
    expect(after.nonces.get(sliceWalletReplayableRotationNonceKey)).toBe(1n)
    // Each runs once: its nonce is spent.
    expect(() => base.include(onBase.userOperation)).toThrow("AA25")
    // A chain's operation is that chain's alone.
    expect(() => on(10).include(onBase.userOperation)).toThrow("AA24")
  })
})
