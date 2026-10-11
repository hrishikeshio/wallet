import { describe, expect, it } from "bun:test"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians,
  predictSliceWalletKernelAccountAddress
} from "../protocol/index"
import { encodeSliceWalletRecoveryCode } from "../recoveryCode"
import { getSliceWalletCredentialIdHash } from "../registry"
import type { SliceWalletAccountActivityBatchRequest } from "../types/account"
import { enumerateSliceWalletRecoveryCodeAccounts } from "./accounts"

const credentialId = "AQIDBAUGBwgJCgsMDQ4PEA"
const credentialPublicKey = `0x04${"22".repeat(64)}` as const
const recoveryPrivateKey = `0x${"33".repeat(32)}` as const
const recoveryGuardians = createSliceWalletRecoveryKeyGuardians(
  privateKeyToAccount(recoveryPrivateKey).address
)
const credential = {
  credentialIdHash: getSliceWalletCredentialIdHash(credentialId),
  publicKey: credentialPublicKey
}

/** Every account is empty, except those given a native balance. */
const batchFetch =
  (funded: readonly string[] = []) =>
  async (requests: readonly SliceWalletAccountActivityBatchRequest[]) =>
    requests.map((request) => ({
      id: request.id,
      jsonrpc: "2.0" as const,
      result:
        request.method === "eth_getCode"
          ? ("0x" as const)
          : request.method === "eth_getBalance" &&
              funded.includes(String(request.params[0]).toLowerCase())
            ? "0x1"
            : "0x0"
    }))

describe("recovery account enumeration", () => {
  it("derives the original family after a recovery key replacement", async () => {
    const originalGuardians = createSliceWalletRecoveryKeyGuardians(
      "0x4444444444444444444444444444444444444444"
    )
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      index: 7n,
      recoveryGuardians: originalGuardians
    })
    const original = await buildRecoveryPermissionInitConfig({
      chainId: base.id,
      recoveryGuardians: originalGuardians
    })
    const recoveryCode = encodeSliceWalletRecoveryCode({
      account,
      accountIndex: 7,
      chainId: base.id,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey,
      initConfig: original.initConfig,
      recoveryPrivateKey
    })
    const all = await enumerateSliceWalletRecoveryCodeAccounts({
      batchFetch: batchFetch(),
      recoveryCode,
      showAll: true
    })
    expect(all[7]?.account).toBe(account)
    expect(all[0]?.account).toBe(
      await predictSliceWalletKernelAccountAddress({
        chainId: base.id,
        credential,
        recoveryGuardians: originalGuardians
      })
    )
    // This chain may be empty while the named account lives on another home
    // chain. Its backup must still offer that exact account.
    const visible = await enumerateSliceWalletRecoveryCodeAccounts({
      batchFetch: batchFetch(),
      recoveryCode
    })
    expect(visible.map(({ accountIndex }) => accountIndex)).toEqual([0, 7])
    expect(visible[1]?.account).toBe(account)
  })
  it("lists index zero and every sibling a recovery key holds funds in, or all of them", async () => {
    const account = await predictSliceWalletKernelAccountAddress({
      chainId: base.id,
      credential,
      index: 0n,
      recoveryGuardians
    })
    const recoveryCode = encodeSliceWalletRecoveryCode({
      account,
      accountIndex: 0,
      chainId: base.id,
      credentialIdHash: credential.credentialIdHash,
      credentialPublicKey,
      recoveryPrivateKey
    })
    const all = await enumerateSliceWalletRecoveryCodeAccounts({
      batchFetch: batchFetch(),
      recoveryCode,
      showAll: true
    })
    expect(all).toHaveLength(32)
    expect(all[0]?.account).toBe(account)
    const sibling = all[3]
    if (sibling === undefined) throw new Error("Missing sibling account.")
    const active = await enumerateSliceWalletRecoveryCodeAccounts({
      batchFetch: batchFetch([sibling.account.toLowerCase()]),
      recoveryCode
    })
    expect(active.map(({ accountIndex }) => accountIndex)).toEqual([0, 3])
  })
})
