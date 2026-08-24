import { describe, expect, test } from "bun:test"
import { numberToHex } from "viem"
import { anvil } from "viem/chains"
import { createSliceWalletProvider } from "./canonicalProvider"

describe("canonical Slice Wallet provider", () => {
  test("creates the provider with the resolved canonical chain config", async () => {
    const provider = createSliceWalletProvider({
      chainIds: [anvil.id],
      defaultChainId: anvil.id,
      idOrigin: "http://localhost:3003",
      transports: {
        [anvil.id]: {
          bundlerUrl: "http://localhost:3001/api/bundler",
          rpcUrl: "http://localhost:8545"
        }
      }
    })

    expect(await provider.request({ method: "eth_chainId" })).toBe(
      numberToHex(anvil.id)
    )
    expect(await provider.request({ method: "net_version" })).toBe(
      String(anvil.id)
    )
    expect(provider.pendingCeremony).toBeNull()

    provider.cancelPendingCeremony()
    provider.destroy()
    expect(provider.pendingCeremony).toBeNull()
  })
})
