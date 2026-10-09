import { describe, expect, test } from "bun:test"
import { type Address, decodeAbiParameters, type Hex, pad } from "viem"
import { encodeKernelCalls } from "./kernel/execution"
import { getKernelPermissionNonceKey } from "./protocol/kernel"
import {
  attachSliceWalletRecoverySignature,
  buildRecoveryNoOpCallData,
  buildRecoveryRotationCalls,
  encodeRecoveryProposalSignature,
  getSliceWalletRecoveryNonceKey,
  prepareSliceWalletRecoveryExecution,
  prepareSliceWalletRecoveryProposal
} from "./recovery"
import { getSliceWalletReplayableOperationHash } from "./rotation/operation"
import type { SliceWalletRotationLog } from "./types/rotation"

const account = "0x7100000000000000000000000000000000000001" as Address
const permissionId = "0xabcdef01" as Hex
const log: SliceWalletRotationLog = {
  account,
  creation: {
    account,
    factory: "0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d",
    factoryData: "0x"
  },
  entries: []
}
const gas = (fee: bigint) => ({
  callGasLimit: 700_000n,
  maxFeePerGas: fee,
  maxPriorityFeePerGas: 1_000n,
  preVerificationGas: 150_000n,
  verificationGasLimit: 3_000_000n
})
const chainGas = [
  { chainId: 1, gas: gas(10_000_000_000n) },
  { chainId: 10, gas: gas(1_000_000n) },
  { chainId: 8453, gas: gas(2_000_000n) },
  { chainId: 42_161, gas: gas(10_000_000n) }
]
const calls = buildRecoveryRotationCalls({
  credentialIdHash: pad("0x01", { size: 32 }),
  publicKey: `0x04${"11".repeat(64)}`
})
const signerSignature = pad("0x1b", { size: 65 })

const decodeSignature = (signature: Hex) =>
  decodeAbiParameters([{ type: "bytes[]" }], signature)[0]

describe("replayable recovery", () => {
  test("a proposal is a no-op at the next nonce proposing the one after", () => {
    const { groups, proposal } = prepareSliceWalletRecoveryProposal({
      account,
      calls,
      chainGas,
      log,
      permissionId
    })
    const key = getKernelPermissionNonceKey({ permissionId, replayable: true })
    expect(getSliceWalletRecoveryNonceKey(permissionId)).toBe(key)
    expect(proposal).toEqual({
      callData: encodeKernelCalls(calls),
      nonce: (key << 64n) | 1n
    })
    // Two signatures for four chains: Ethereum, then every rollup.
    expect(groups.map(({ chainIds }) => chainIds)).toEqual([
      [1],
      [10, 8453, 42_161]
    ])
    for (const group of groups) {
      expect(group.userOperation.nonce).toBe(key << 64n)
      expect(group.userOperation.callData).toBe(buildRecoveryNoOpCallData())
      expect(group.hash).toBe(
        getSliceWalletReplayableOperationHash(group.userOperation)
      )
    }
  })

  test("attaching fills the timelock slot for a proposal and leaves the hash alone", () => {
    const { groups, proposal } = prepareSliceWalletRecoveryProposal({
      account,
      calls,
      chainGas,
      log,
      permissionId
    })
    const group = groups[1]
    if (group === undefined) throw new Error("missing group")
    const signed = attachSliceWalletRecoverySignature({
      proposal,
      signerSignature,
      userOperation: group.userOperation
    })
    expect(decodeSignature(signed.signature)).toEqual([
      "0x",
      encodeRecoveryProposalSignature(proposal),
      signerSignature
    ])
    expect(getSliceWalletReplayableOperationHash(signed)).toBe(group.hash)
    // A proposal must propose the operation's next nonce.
    expect(() =>
      attachSliceWalletRecoverySignature({
        proposal: { ...proposal, nonce: proposal.nonce + 1n },
        signerSignature,
        userOperation: group.userOperation
      })
    ).toThrow()
  })

  test("an execution runs exactly the proposal, with an empty timelock slot", () => {
    const { proposal } = prepareSliceWalletRecoveryProposal({
      account,
      calls,
      chainGas,
      log,
      permissionId
    })
    const groups = prepareSliceWalletRecoveryExecution({
      account,
      chainGas,
      proposal
    })
    for (const group of groups) {
      expect(group.userOperation.callData).toBe(proposal.callData)
      expect(group.userOperation.nonce).toBe(proposal.nonce)
    }
    const group = groups[0]
    if (group === undefined) throw new Error("missing group")
    expect(
      decodeSignature(
        attachSliceWalletRecoverySignature({
          signerSignature,
          userOperation: group.userOperation
        }).signature
      )
    ).toEqual(["0x", "0x", signerSignature])
    // An execution is not a no-op: it can't carry a proposal.
    expect(() =>
      attachSliceWalletRecoverySignature({
        proposal,
        signerSignature,
        userOperation: group.userOperation
      })
    ).toThrow()
  })
})
