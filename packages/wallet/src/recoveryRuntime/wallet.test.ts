import { describe, expect, it } from "bun:test"
import {
  type Address,
  type EIP1193Provider,
  type Hex,
  recoverTypedDataAddress
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { resolveSliceWalletDeployment } from "../protocol/kernel/deploymentProfiles"
import { normalizeSliceWalletRecoveryGuardians } from "../protocol/recovery"
import { getSliceWalletRecoveryFinalizationTypedData } from "../protocol/recoveryGuardians"
import {
  getSliceWalletRecoveryWalletCandidates,
  parseSliceWalletRecoveryAccountAddress
} from "./unlock"
import {
  createSliceWalletRecoveryWalletSigner,
  discoverSliceWalletRecoveryInjectedWallets
} from "./wallet"

const walletKey = `0x${"77".repeat(32)}` as const
const wallet = privateKeyToAccount(walletKey)
const deployment = resolveSliceWalletDeployment({ chainId: base.id })

/** A wallet whose provider signs with a local key, as an extension would. */
const providerFor = (
  account = wallet,
  calls: { method: string; params?: unknown }[] = []
) =>
  ({
    request: async ({
      method,
      params
    }: {
      method: string
      params?: readonly unknown[]
    }) => {
      calls.push({ method, params })
      if (method === "eth_chainId") return `0x${base.id.toString(16)}`
      if (method === "eth_requestAccounts" || method === "eth_accounts")
        return [account.address]
      if (method === "personal_sign") {
        const [data] = params as [Hex, Address]
        return account.signMessage({ message: { raw: data } })
      }
      if (method === "eth_signTypedData_v4") {
        const [, json] = params as [Address, string]
        const { domain, message, primaryType, types } = JSON.parse(json)
        const { EIP712Domain: _domain, ...messageTypes } = types
        return account.signTypedData({
          domain,
          message,
          primaryType,
          types: messageTypes
        })
      }
      throw new Error(`Unexpected wallet request ${method}`)
    }
  }) as EIP1193Provider

describe("recovery wallet signer", () => {
  it("signs typed data with its own key, as a guardian finalizes an operation", async () => {
    const signer = createSliceWalletRecoveryWalletSigner({
      address: wallet.address,
      chain: base,
      provider: providerFor()
    })
    const typedData = getSliceWalletRecoveryFinalizationTypedData({
      chainId: base.id,
      configuration: `0x${"11".repeat(32)}`,
      replayable: false,
      signerModule: deployment.manifest.contracts.weightedSigner.address,
      userOperationHash: `0x${"ab".repeat(32)}`
    })
    const signature = await signer.account.signTypedData(typedData)

    expect(signature).toBe(await wallet.signTypedData(typedData))
    expect(await recoverTypedDataAddress({ ...typedData, signature })).toBe(
      wallet.address
    )
  })

  it("signs a replayable finalization with no chain in its domain, and never transacts", async () => {
    const calls: { method: string }[] = []
    const signer = createSliceWalletRecoveryWalletSigner({
      address: wallet.address,
      chain: base,
      provider: providerFor(wallet, calls)
    })
    const typedData = getSliceWalletRecoveryFinalizationTypedData({
      configuration: `0x${"11".repeat(32)}`,
      replayable: true,
      signerModule: deployment.manifest.contracts.weightedSigner.address,
      userOperationHash: `0x${"cd".repeat(32)}`
    })
    expect("chainId" in typedData.domain).toBe(false)
    const signature = await signer.account.signTypedData(typedData)
    expect(await recoverTypedDataAddress({ ...typedData, signature })).toBe(
      wallet.address
    )
    await expect(
      signer.account.signTransaction({ to: wallet.address })
    ).rejects.toThrow("doesn’t transact")
    expect(calls.map(({ method }) => method)).toEqual(["eth_signTypedData_v4"])
  })

  it("lists the browser's wallets, falling back to the injected one", async () => {
    const target = new EventTarget() as EventTarget & {
      ethereum?: EIP1193Provider
    }
    const provider = providerFor()
    target.addEventListener("eip6963:requestProvider", () => {
      target.dispatchEvent(
        new CustomEvent("eip6963:announceProvider", {
          detail: {
            info: { name: "Rabby", rdns: "io.rabby", uuid: "rabby-1" },
            provider
          }
        })
      )
    })
    expect(
      await discoverSliceWalletRecoveryInjectedWallets(
        target as unknown as Window,
        10
      )
    ).toEqual([{ id: "rabby-1", name: "Rabby", provider, rdns: "io.rabby" }])
    const quiet = new EventTarget() as EventTarget & {
      ethereum?: EIP1193Provider
    }
    quiet.ethereum = provider
    expect(
      await discoverSliceWalletRecoveryInjectedWallets(
        quiet as unknown as Window,
        10
      )
    ).toEqual([{ id: "injected", name: "Browser wallet", provider }])
  })
})

describe("a recovery wallet's account, as typed", () => {
  const checksummed = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"

  it("takes an address in its checksummed form or in one case, and returns it checksummed", () => {
    expect(parseSliceWalletRecoveryAccountAddress(`  ${checksummed}\n`)).toBe(
      checksummed
    )
    expect(
      parseSliceWalletRecoveryAccountAddress(checksummed.toLowerCase())
    ).toBe(checksummed)
    expect(
      parseSliceWalletRecoveryAccountAddress(
        `0x${checksummed.slice(2).toUpperCase()}`
      )
    ).toBe(checksummed)
  })

  it("catches a mistyped character through the checksum of a mixed-case address", () => {
    // One letter's case changed: still 40 hex digits, no longer its checksum.
    const mistyped = checksummed.replace("5aA", "5aa")
    expect(() => parseSliceWalletRecoveryAccountAddress(mistyped)).toThrow(
      "That address has a typo. Copy it again and paste it whole."
    )
    for (const value of ["", "0x1234", "slice.eth", `${checksummed}00`])
      expect(() => parseSliceWalletRecoveryAccountAddress(value)).toThrow(
        "That isn’t an account address."
      )
  })

  it("tries the wallet alone, or with the others for every number that could be needed", () => {
    const wallet = privateKeyToAccount(`0x${"44".repeat(32)}`).address
    const others = [
      privateKeyToAccount(`0x${"45".repeat(32)}`).address,
      privateKeyToAccount(`0x${"46".repeat(32)}`).address
    ]
    expect(getSliceWalletRecoveryWalletCandidates({ wallet })).toEqual([
      normalizeSliceWalletRecoveryGuardians({
        guardians: [{ address: wallet, weight: 1 }],
        threshold: 1
      })
    ])
    const shared = getSliceWalletRecoveryWalletCandidates({ others, wallet })
    expect(shared.map(({ threshold }) => threshold)).toEqual([1, 2, 3])
    for (const { guardians } of shared)
      expect(guardians.map(({ weight }) => weight)).toEqual([1, 1, 1])
  })
})
