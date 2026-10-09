import { describe, expect, test } from "bun:test"
import { type Address, decodeAbiParameters, type Hex, pad } from "viem"
import { encodeKernelCalls } from "./kernel/execution"
import { getKernelPermissionNonceKey } from "./protocol/kernel"
import {
  attachSliceWalletRecoverySignature,
  buildRecoveryProposalCall,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey,
  prepareSliceWalletRecoveryExecution,
  prepareSliceWalletRecoveryProposal,
  sliceWalletRecoveryOperationGas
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
const chainIds = [1, 10, 8453, 42_161]
const calls = buildRecoveryRotationCalls({
  credentialIdHash: pad("0x01", { size: 32 }),
  publicKey: `0x04${"11".repeat(64)}`
})
const signerSignature = pad("0x1b", { size: 65 })

const decodeSignature = (signature: Hex) =>
  decodeAbiParameters([{ type: "bytes[]" }], signature)[0]

describe("replayable recovery", () => {
  test("a proposal is the account's createProposal of the next nonce, at the next nonce", () => {
    const { groups, proposal } = prepareSliceWalletRecoveryProposal({
      account,
      calls,
      chainIds,
      log,
      permissionId
    })
    const key = getKernelPermissionNonceKey({ permissionId, replayable: true })
    expect(getSliceWalletRecoveryNonceKey(permissionId)).toBe(key)
    expect(proposal).toEqual({
      callData: encodeKernelCalls(calls),
      nonce: (key << 64n) | 1n
    })
    // One signature for every chain, Ethereum included.
    expect(groups.map(({ chainIds }) => chainIds)).toEqual([chainIds])
    const [group] = groups
    if (group === undefined) throw new Error("missing group")
    expect(group.userOperation.nonce).toBe(key << 64n)
    expect(group.userOperation.callData).toBe(
      encodeKernelCalls([
        buildRecoveryProposalCall({ ...proposal, permissionId })
      ])
    )
    expect(group.hash).toBe(
      getSliceWalletReplayableOperationHash(group.userOperation)
    )
  })

  test("both operations are free for the account, with fixed limits", () => {
    const { groups, proposal } = prepareSliceWalletRecoveryProposal({
      account,
      calls,
      chainIds,
      log,
      permissionId
    })
    const executions = prepareSliceWalletRecoveryExecution({
      account,
      chainIds,
      proposal
    })
    for (const { userOperation } of [...groups, ...executions]) {
      expect(userOperation).toMatchObject(sliceWalletRecoveryOperationGas)
    }
  })

  test("attaching leaves both policy slots empty and the hash alone", () => {
    const { groups } = prepareSliceWalletRecoveryProposal({
      account,
      calls,
      chainIds,
      log,
      permissionId
    })
    const [group] = groups
    if (group === undefined) throw new Error("missing group")
    const signed = attachSliceWalletRecoverySignature({
      signerSignature,
      userOperation: group.userOperation
    })
    expect(decodeSignature(signed.signature)).toEqual([
      "0x",
      "0x",
      signerSignature
    ])
    expect(getSliceWalletReplayableOperationHash(signed)).toBe(group.hash)
  })

  test("an execution runs exactly the proposal", () => {
    const { proposal } = prepareSliceWalletRecoveryProposal({
      account,
      calls,
      chainIds,
      log,
      permissionId
    })
    const groups = prepareSliceWalletRecoveryExecution({
      account,
      chainIds,
      proposal
    })
    expect(groups).toHaveLength(1)
    for (const group of groups) {
      expect(group.userOperation.callData).toBe(proposal.callData)
      expect(group.userOperation.nonce).toBe(proposal.nonce)
    }
  })

  test("development and production chains never share an operation", () => {
    expect(() =>
      prepareSliceWalletRecoveryProposal({
        account,
        calls,
        chainIds: [8453, 31_337],
        log,
        permissionId
      })
    ).toThrow()
  })
})
