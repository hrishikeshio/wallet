import { describe, expect, test } from "bun:test"
import {
  type Address,
  decodeAbiParameters,
  decodeFunctionData,
  type Hex,
  pad
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { encodeKernelCalls } from "./kernel/execution"
import { getKernelPermissionNonceKey } from "./protocol/kernel"
import {
  attachSliceWalletRecoverySignature,
  buildRecoveryProposalCall,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey,
  parseSliceWalletRecoveryNonce,
  prepareSliceWalletRecoveryExecution,
  prepareSliceWalletRecoveryProposal,
  sliceWalletRecoveryOperationGas
} from "./recovery"
import { getSliceWalletReplayableOperationHash } from "./rotation/operation"

const account = "0x7100000000000000000000000000000000000001" as Address
const permissionId = "0xabcdef01" as Hex
const requestKey = 0x2a17n
const nonce =
  getSliceWalletRecoveryNonceKey({ permissionId, requestKey }) << 64n
const chainIds = [1, 10, 8453, 42_161]
const calls = buildRecoveryRotationCalls({
  credentialIdHash: pad("0x01", { size: 32 }),
  publicKey: `0x04${"11".repeat(64)}`
})
const signerSignature = pad("0x1b", { size: 65 })

const decodeSignature = (signature: Hex) =>
  decodeAbiParameters([{ type: "bytes[]" }], signature)[0]

describe("replayable recovery", () => {
  test("a request's key is the permission's replayable key under its own nonce key, never 0", () => {
    expect(getSliceWalletRecoveryNonceKey({ permissionId, requestKey })).toBe(
      getKernelPermissionNonceKey({
        customKey: requestKey,
        permissionId,
        replayable: true
      })
    )
    // Each request key is a sequence of its own.
    expect(
      getSliceWalletRecoveryNonceKey({ permissionId, requestKey: 1n })
    ).not.toBe(getSliceWalletRecoveryNonceKey({ permissionId, requestKey }))
    for (const invalid of [0n, -1n, 65_536n])
      expect(() =>
        getSliceWalletRecoveryNonceKey({ permissionId, requestKey: invalid })
      ).toThrow()
  })

  test("reads a request's nonce back, and nothing that isn't one", () => {
    expect(parseSliceWalletRecoveryNonce(nonce | 1n)).toEqual({
      permissionId,
      requestKey,
      sequence: 1n
    })
    const changeKey = getKernelPermissionNonceKey({
      permissionId,
      replayable: true
    })
    for (const other of [
      0n,
      // The permission's own change key (nonce key 0).
      changeKey << 64n,
      // Chain-bound: not replayable.
      getKernelPermissionNonceKey({ customKey: requestKey, permissionId }) <<
        64n,
      // Bytes Kernel ignores after the permission id: another EntryPoint
      // key for the same permission, never a canonical request's.
      nonce | (1n << 100n)
    ])
      expect(parseSliceWalletRecoveryNonce(other)).toBeNull()
  })

  test("refuses another key's nonce, the permission's change key and any sequence but the first", () => {
    const changeKey = getKernelPermissionNonceKey({
      permissionId,
      replayable: true
    })
    const other = getSliceWalletRecoveryNonceKey({
      permissionId: "0xabcdef02",
      requestKey
    })
    for (const invalid of [0n, changeKey << 64n, other << 64n, nonce | 29n])
      expect(() =>
        prepareSliceWalletRecoveryProposal({
          account,
          calls,
          chainIds,
          nonce: invalid,
          permissionId
        })
      ).toThrow()
  })

  test("a stop burns the request's key twice: past its execution wherever it stands", () => {
    const burns = buildRecoveryRequestBurnCalls({ permissionId, requestKey })
    expect(burns).toHaveLength(2)
    for (const burn of burns) {
      expect(burn.to).toBe(entryPoint09Address)
      expect(burn.value).toBe(0n)
      expect(
        decodeFunctionData({ abi: entryPoint09Abi, data: burn.data })
      ).toEqual({
        args: [nonce >> 64n],
        functionName: "incrementNonce"
      })
    }
    // Sequence 0 (the proposal never ran) and 1 (it ran) both end past 1.
    for (const standing of [0n, 1n])
      expect(standing + BigInt(burns.length)).toBeGreaterThan(1n)
  })

  test("a proposal is the account's createProposal of the next nonce, at the next nonce", () => {
    const { groups, proposal } = prepareSliceWalletRecoveryProposal({
      account,
      calls,
      chainIds,
      nonce,
      permissionId
    })
    const key = getSliceWalletRecoveryNonceKey({ permissionId, requestKey })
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
      nonce,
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
      nonce,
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
      nonce,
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
        nonce,
        permissionId
      })
    ).toThrow()
  })
})
