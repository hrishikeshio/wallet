import { describe, expect, test } from "bun:test"
import { type Hex, pad, parseGwei, toHex } from "viem"
import { buildSliceWalletAccountChangeCopyCalls } from "../accountTargetCalls"
import { decodeKernelCalls, encodeKernelCalls } from "../kernel/execution"
import {
  verifySliceWalletAccountTargetProof,
  verifySliceWalletSignedOperation
} from "../protocol/accountTarget"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import { getSliceWalletUserOperationFactoryArgs } from "../protocol/factoryValidation"
import { splitKernelNonce } from "../protocol/kernel"
import { createRecoveryPermission } from "../protocol/recovery"
import {
  getSliceWalletAccountChangeCopyNonce,
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import type { SliceWalletAccountTarget } from "../protocol/types/accountTarget"
import type { SliceWalletRecoveryGuardians } from "../protocol/types/recovery"
import {
  encodeSliceWalletRootOperationsSignature,
  getSliceWalletRootOperationsApprovalHash,
  readSliceWalletRootOperationsSignature
} from "../protocol/weightedOperations"
import { encodeSliceWalletRootInstallData } from "../protocol/weightedRoot"
import {
  getSliceWalletRelayOperationBatchGas,
  getSliceWalletRelayOperationSize
} from "../relay/batch"
import {
  getSliceWalletRelayCatchUpGas,
  getSliceWalletRelayOperationCost
} from "../relay/cover"
import { sliceWalletRelayLimits } from "../relay/limits"
import {
  getSliceWalletRelayOperationGas,
  getSliceWalletRelayQuote
} from "../relay/quote"
import { signTestOwnerApproval } from "../test/testOwner"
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
import {
  getSliceWalletAccountChangeDummySignature,
  isWithinSliceWalletRelayBounds
} from "./changeSponsorship"
import { getSliceWalletAccountChangeGas } from "./estimate"
import { signRootAccountChange } from "./test/accountChain"
import {
  addOwnerCall,
  passkey,
  removeOwnerCall
} from "./test/accountChangeFixtures"
import {
  account,
  type Chain,
  chainWith,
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
    // Its gas from its own calls, the same on every chain: the move on the
    // rotation key (35,000), phone's addition (55,000), the markers
    // (2 × 35,000) and Kernel's batch (40,000); its approval checked
    // without the precompile (385,000), and its leanSPHINCS key's (250,000),
    // with a proof two levels deep.
    expect({
      callGasLimit: prepared.copy.callGasLimit,
      preVerificationGas: prepared.copy.preVerificationGas,
      verificationGasLimit: prepared.copy.verificationGasLimit
    }).toEqual({
      callGasLimit: 200_000n,
      preVerificationGas: 0n,
      verificationGasLimit: 639_000n
    })
  })

  test("sign the copy at the gas its calls take, within what the relayer's transaction executes", async () => {
    // Sixteen guardians: the most call gas a change takes.
    const sixteen: SliceWalletRecoveryGuardians = {
      guardians: Array.from({ length: 16 }, (_, index) => ({
        address: pad(toHex(index + 1), { size: 20 }),
        weight: 1
      })),
      threshold: 1
    }
    const wide = target({
      recovery: {
        permissionId: createRecoveryPermission({
          chainId: 8453,
          recoveryGuardians: sixteen
        }).id,
        recoveryGuardians: sixteen
      }
    })
    const prepared = prepareSliceWalletAccountChange({
      chains: [await stateOf(on(8453), wide, 8453)],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: wide
    })
    const { copy } = prepared
    expect({
      callGasLimit: copy.callGasLimit,
      verificationGasLimit: copy.verificationGasLimit
    }).toEqual(
      getSliceWalletAccountChangeGas({
        calls: decodeKernelCalls(copy.callData).map(({ data, to }) => ({
          data: data ?? "0x",
          to
        })),
        chainId: null,
        owners: 1,
        proofLevels: 1
      })
    )
    // Past the call gas a stop is signed with, at a change's most, and its
    // transaction within the relayer's.
    expect(copy.callGasLimit).toBeGreaterThan(
      sliceWalletRelayLimits.signedGas.callGasLimit
    )
    expect(copy.callGasLimit).toBe(
      sliceWalletRelayLimits.operation.callGasLimit
    )
    // Without the precompile, with the leanSPHINCS key's, one level deep.
    expect(copy.verificationGasLimit).toBe(637_000n)
    expect(getSliceWalletRelayOperationBatchGas(copy)).toBeLessThanOrEqual(
      sliceWalletRelayLimits.transactionGas
    )
  })

  test("sign a copy of more calls than one chain's operation holds: a recovered passkey's first change", async () => {
    // The stored target names nine passkeys; a recovery replaced them all
    // with phone. Phone's first change copies from those settings: the
    // key's move, phone's addition, nine removals and the markers.
    const replaced = [
      credentialOf(first),
      ...Array.from({ length: 8 }, (_, index) => {
        const { credentialIdHash, publicKey } = passkey(0x40 + index)
        return { credentialIdHash, publicKey }
      })
    ]
    const previous = target({ owners: replaced })
    const recovered = target({
      owners: [credentialOf(phone)],
      removed: replaced.map((owner) => ({ ...owner, version: 2 })),
      version: 2
    })
    const chain = on(8453)
    chain.model.mutate(({ setRootData }) =>
      setRootData(
        encodeSliceWalletRootInstallData({
          owners: [phone],
          salt: `0x${"5a".repeat(32)}`
        })
      )
    )
    const prepared = prepareSliceWalletAccountChange({
      chains: [await stateOf(chain, recovered, 8453)],
      creation: fullCreation,
      previous,
      signer: credentialOf(phone),
      target: recovered
    })
    expect(prepared.skipped).toEqual([])
    expect(prepared.operations.map(({ chainId }) => chainId)).toEqual([8453])
    const calls = decodeKernelCalls(prepared.copy.callData)
    expect(calls.length).toBe(13)
    expect(calls.map(callName)).toEqual([
      "incrementNonce:rotation",
      nameOf(addOwnerCall(phone)),
      ...replaced.map((owner) => nameOf(removeOwnerCall(owner))).sort(),
      ...markerNames
    ])
    // Kernel's batch (40,000), the key's move (35,000), phone's addition
    // (55,000), nine removals of nine owners (9 × 62,000) and the markers
    // (2 × 35,000); its approval without the precompile, with its
    // leanSPHINCS key's, one level deep.
    expect({
      callGasLimit: prepared.copy.callGasLimit,
      verificationGasLimit: prepared.copy.verificationGasLimit
    }).toEqual({ callGasLimit: 758_000n, verificationGasLimit: 637_000n })
    expect(
      getSliceWalletRelayOperationBatchGas(prepared.copy)
    ).toBeLessThanOrEqual(sliceWalletRelayLimits.transactionGas)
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

  test("leave out, before the prompt, an operation the relayer's transaction can't execute and one priced past its chain's envelope", async () => {
    // A recovery swap that deploys the account: its creation and the swap
    // take more gas than the relayer's transaction executes.
    const swapped = target({ recovery: nextRecovery })
    const deploying = prepareSliceWalletAccountChange({
      chains: [
        await stateOf(on(8453), swapped, 8453),
        await stateOf(on(10, [], false), swapped, 10)
      ],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: swapped
    })
    expect(deploying.skipped).toEqual([
      { chainId: 10, reason: "too_many_calls" }
    ])
    expect(deploying.operations.map(({ chainId }) => chainId)).toEqual([8453])
    // The same swap on Ethereum at 20 gwei: its price passes the chain's
    // cost ceiling. The other chains' operations are still prepared.
    const pricey = prepareSliceWalletAccountChange({
      chains: [
        await stateOf(on(8453), swapped, 8453),
        await stateOf(on(1), swapped, 1, "20")
      ],
      creation: fullCreation,
      previous: creation,
      signer: credentialOf(first),
      target: swapped
    })
    expect(pricey.skipped).toEqual([{ chainId: 1, reason: "not_priced" }])
    expect(pricey.operations.map(({ chainId }) => chainId)).toEqual([8453])
    // Every operation prepared is one the relayer admits.
    for (const { chainId, userOperation } of [
      ...deploying.operations,
      ...pricey.operations
    ])
      expect(isWithinSliceWalletRelayBounds(chainId, userOperation)).toBe(true)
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

  test("go behind no more copies than a relay sends before one operation", async () => {
    // A chain at the creation, on the copy track; phone, added by an
    // earlier change, signs the next.
    const behind = async (lacking: number) => {
      const previous = target({
        owners: [credentialOf(first), credentialOf(phone)],
        version: lacking
      })
      const next = target({
        owners: [
          credentialOf(first),
          credentialOf(phone),
          credentialOf(tablet)
        ],
        version: lacking + 1
      })
      return prepareSliceWalletAccountChange({
        chains: [await stateOf(on(8453), next, 8453)],
        creation: fullCreation,
        previous,
        signer: credentialOf(phone),
        target: next
      })
    }
    const most = await behind(sliceWalletRelayLimits.copies)
    expect(most.skipped).toEqual([])
    expect(
      splitKernelNonce(most.operations[0]?.userOperation.nonce ?? 0n)
    ).toEqual({
      key: sliceWalletChainRotationNonceKey,
      sequence: BigInt(sliceWalletRelayLimits.copies)
    })
    expect((await behind(sliceWalletRelayLimits.copies + 1)).skipped).toEqual([
      { chainId: 8453, reason: "signer_not_owner" }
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
          deployment:
            chainId === 42_161
              ? { factoryData: creationCall.factoryData, guardians: 1 }
              : null,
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
      approval: signRootAccountChange(tree.hash, phone),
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
    const { hash, proofs, proposals, root } =
      getSliceWalletAccountChangeApproval({
        installHash,
        operations
      })
    expect(hash).toBe(
      getSliceWalletRootOperationsApprovalHash({
        root,
        validator: sliceWalletKernelAddresses.weightedValidator
      })
    )
    expect(proofs.map((proof) => proof.length)).toEqual([2, 2, 1])
    const approval = await signTestOwnerApproval({
      hash,
      origin: idOrigin,
      owner: first.owner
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
      approval: signRootAccountChange(tree.hash, first),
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

  test("validates only where both of an operation's proofs lead to the roots it names, as WeightedValidator does", async () => {
    const prepared = prepareSliceWalletAccountChange({
      chains: [await stateOf(on(8453), addPhone, 8453)],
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
    const [, signed] = signSliceWalletAccountChange({
      ...tree,
      approval: signRootAccountChange(tree.hash, first),
      operations
    })
    if (signed === undefined) throw new Error("Missing operation.")
    const read = readSliceWalletRootOperationsSignature(
      signed.userOperation.signature
    )
    if (read === null) throw new Error("Not one approval of several.")
    const withProposal = (proposal: { proof: Hex[]; root: Hex }) => ({
      ...signed.userOperation,
      signature: encodeSliceWalletRootOperationsSignature({
        approvals: read.approvals,
        proof: read.proof,
        proposal,
        root: read.root
      })
    })
    // Another proposals' root, and a proof from the operation's proposal
    // hash that reaches none.
    expect(() =>
      on(8453).include(
        withProposal({ proof: [], root: `0x${"ab".repeat(32)}` })
      )
    ).toThrow("AA24")
    expect(() =>
      on(8453).include(
        withProposal({
          proof: [`0x${"cd".repeat(32)}`],
          root: read.proposal.root
        })
      )
    ).toThrow("AA24")
    expect(
      on(8453).include(withProposal({ proof: [], root: read.proposal.root }))
        .success
    ).toBe(true)
  })
})
