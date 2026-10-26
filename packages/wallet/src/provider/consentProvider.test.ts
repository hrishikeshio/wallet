import { describe, expect, test } from "bun:test"
import { isWalletSelectionRequestedError } from "../userRejectedRequest"
import { createSliceWalletConsentProvider } from "./consentProvider"

describe("Slice ID's sheet alone", () => {
  test("holds no account and hands a connection to the app's wallet picker", async () => {
    const provider = createSliceWalletConsentProvider({ chainIds: [8453] })
    expect(await provider.request({ method: "eth_accounts" })).toEqual([])
    expect(await provider.request({ method: "eth_chainId" })).toBe("0x2105")
    const connecting = await provider
      .request({ method: "eth_requestAccounts" })
      .catch((error: unknown) => error)
    expect(isWalletSelectionRequestedError(connecting)).toBe(true)
    expect(await provider.request({ method: "wallet_disconnect" })).toBeNull()
    expect(provider.accountName).toBeNull()
    expect(provider.pendingCeremony).toBeNull()
  })

  test("signs nothing: every wallet method is refused", async () => {
    const provider = createSliceWalletConsentProvider({
      chainIds: [8453],
      defaultChainId: 8453
    })
    for (const method of [
      "eth_sendTransaction",
      "eth_signTypedData_v4",
      "personal_sign",
      "wallet_grantPermissions",
      "wallet_sendCalls",
      "wallet_switchEthereumChain"
    ])
      await expect(provider.request({ method })).rejects.toMatchObject({
        code: 4200
      })
    await expect(provider.switchAccount()).rejects.toMatchObject({
      code: 4200
    })
    await expect(provider.requestExtension({})).rejects.toMatchObject({
      code: 4200
    })
  })

  test("needs the app's wallet chain to name its requests", () => {
    expect(() => createSliceWalletConsentProvider()).toThrow(
      "Slice ID needs the app's wallet chain."
    )
  })
})
