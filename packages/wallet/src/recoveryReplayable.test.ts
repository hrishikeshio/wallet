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
import {
  getKernelPermissionNonceKey,
  sliceWalletKernelV4Ep09R1DeploymentProfileId
} from "./protocol/kernel"
import { testOwnerKey } from "./protocol/test/testOwnerKey"
import {
  attachSliceWalletRecoverySignature,
  buildRecoveryProposalCall,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey,
  parseSliceWalletRecoveryNonce,
  prepareSliceWalletRecoveryExecution,
  sliceWalletRecoveryOperationGas
} from "./recovery"
import { getSliceWalletRecoveryRequestOperations } from "./recoveryRequest"
import { getSliceWalletReplayableOperationHash } from "./rotation/operation"

const account = "0x7100000000000000000000000000000000000001" as Address
const permissionId = "0xabcdef01" as Hex
const requestKey = 0x2a17n
const nonce =
  getSliceWalletRecoveryNonceKey({ permissionId, requestKey }) << 64n
const chainIds = [1, 10, 8453, 42_161]
const replacement = {
  credentialIdHash: pad("0x01", { size: 32 }),
  // The owner's key: a passkey's, then a leanSPHINCS key.
  publicKey: testOwnerKey(`0x04${"11".repeat(64)}`),
  salt: `0x${"5a".repeat(32)}`
} as const
const calls = buildRecoveryRotationCalls({
  credential: {
    credentialIdHash: replacement.credentialIdHash,
    publicKey: replacement.publicKey
  },
  salt: replacement.salt
})
/** A request's two operations, built as the recovery runtime builds them. */
const operationsOf = (
  request: { chainIds?: readonly number[]; nonce?: bigint } = {}
) =>
  getSliceWalletRecoveryRequestOperations({
    account,
    accountIndex: 0,
    chainIds,
    configuration: `0x${"c0".repeat(32)}`,
    factoryVersion: sliceWalletKernelV4Ep09R1DeploymentProfileId,
    finalizer: "0x7200000000000000000000000000000000000002",
    nonce,
    permissionId,
    replacement,
    ...request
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
      expect(() => operationsOf({ nonce: invalid })).toThrow()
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
  })

  test("a proposal is the account's createProposal of the next nonce, at the next nonce", () => {
    const { creation, proposal } = operationsOf()
    const key = getSliceWalletRecoveryNonceKey({ permissionId, requestKey })
    expect(proposal).toEqual({
      callData: encodeKernelCalls(calls),
      nonce: (key << 64n) | 1n
    })
    // One signature for every chain, Ethereum included.
    expect(creation.chainIds).toEqual(chainIds)
    expect(creation.userOperation.nonce).toBe(key << 64n)
    expect(creation.userOperation.callData).toBe(
      encodeKernelCalls([
        buildRecoveryProposalCall({ ...proposal, permissionId })
      ])
    )
    expect(creation.hash).toBe(
      getSliceWalletReplayableOperationHash(creation.userOperation)
    )
  })

  test("both operations are free for the account, with fixed limits", () => {
    const { creation, execution } = operationsOf()
    for (const { userOperation } of [creation, execution]) {
      expect(userOperation).toMatchObject(sliceWalletRecoveryOperationGas)
    }
  })

  test("attaching leaves both policy slots empty and the hash alone", () => {
    const { creation } = operationsOf()
    const signed = attachSliceWalletRecoverySignature({
      signerSignature,
      userOperation: creation.userOperation
    })
    expect(decodeSignature(signed.signature)).toEqual([
      "0x",
      "0x",
      signerSignature
    ])
    expect(getSliceWalletReplayableOperationHash(signed)).toBe(creation.hash)
  })

  test("an execution runs exactly the proposal", () => {
    const { proposal } = operationsOf()
    const execution = prepareSliceWalletRecoveryExecution({
      account,
      chainIds,
      proposal
    })
    expect(execution.chainIds).toEqual(chainIds)
    expect(execution.userOperation.callData).toBe(proposal.callData)
    expect(execution.userOperation.nonce).toBe(proposal.nonce)
    expect(execution.hash).toBe(
      getSliceWalletReplayableOperationHash(execution.userOperation)
    )
  })

  test("development and production chains never share an operation", () => {
    expect(() => operationsOf({ chainIds: [8453, 31_337] })).toThrow(
      "A change can't span development and production chains."
    )
  })
})
