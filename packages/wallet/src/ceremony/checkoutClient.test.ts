import { describe, expect, it, mock } from "bun:test"
import type { Hex } from "viem"
import { createSliceWalletCheckoutCeremonyClient } from "./checkoutClient"

const account = "0x1000000000000000000000000000000000000001" as const

const userOperation = (callData: Hex, maxFeePerGas = 2n) => ({
  callData,
  callGasLimit: 1n,
  maxFeePerGas,
  maxPriorityFeePerGas: 1n,
  nonce: 3n,
  preVerificationGas: 4n,
  sender: account,
  verificationGasLimit: 5n
})

describe("Slice checkout ceremony client", () => {
  it("reuses approval only for the same exact checkout and reopens after failure", async () => {
    let onWindowMessage:
      | ((event: MessageEvent<{ type: string; version: number }>) => void)
      | null = null
    const popups: Array<WindowProxy & { readonly closed: boolean }> = []
    const terminalTimers: Array<() => void> = []
    const requests: Array<{
      contextProof?: { delegationId: string }
      nonce: Hex
      simulationSignature?: Hex
      userOperationHash: Hex
    }> = []
    const open = mock(() => {
      let closed = false
      const popup = Object.assign(Object.create(null) as WindowProxy, {
        close: () => {
          closed = true
        },
        postMessage: (
          _message: object,
          _targetOrigin: string,
          transfer: Transferable[]
        ) => {
          const port = transfer[0]
          if (!(port instanceof MessagePort)) {
            throw new Error("The checkout ceremony port is missing.")
          }
          port.addEventListener(
            "message",
            (event: MessageEvent<{ nonce: Hex; userOperationHash: Hex }>) => {
              requests.push(event.data)
              port.postMessage({
                nonce: event.data.nonce,
                type: "slice-wallet:checkout-approved",
                userOperationHash: event.data.userOperationHash,
                version: 1
              })
            },
            { once: true }
          )
          port.start()
        }
      }) as WindowProxy & { readonly closed: boolean }
      Object.defineProperty(popup, "closed", { get: () => closed })
      popups.push(popup)
      queueMicrotask(() =>
        onWindowMessage?.(
          Object.assign(Object.create(null) as MessageEvent, {
            data: { type: "slice-wallet:ceremony-ready", version: 1 },
            origin: "https://id.slice.so",
            source: popup
          })
        )
      )
      return popup
    })
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: ((type: string, listener: EventListener) => {
        if (type === "message") {
          onWindowMessage = listener as typeof onWindowMessage
        }
      }) as Window["addEventListener"],
      crypto: globalThis.crypto,
      matchMedia: () => ({ matches: false }),
      navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" },
      open,
      removeEventListener: ((type: string, listener: EventListener) => {
        if (type === "message" && onWindowMessage === listener) {
          onWindowMessage = null
        }
      }) as Window["removeEventListener"],
      setTimeout: ((callback: () => void) => {
        terminalTimers.push(callback)
        return terminalTimers.length
      }) as Window["setTimeout"]
    })
    const client = createSliceWalletCheckoutCeremonyClient({
      account,
      authorization: {
        allowanceUsdMicros: "10000000",
        expiresAt: 2_000_000_000,
        remainingUsdMicros: "7500000"
      },
      chainId: 8453,
      createContextProof: async () => ({
        challenge: `0x${"33".repeat(32)}`,
        delegationId: "delegation-1",
        expiresAt: 2_000_000_000,
        proofSignature: "0x1234"
      }),
      idOrigin: "https://id.slice.so",
      mode: "popup",
      window
    })

    await client.authorize(userOperation("0x1234"), "0xabcd")
    expect(requests[0]?.contextProof?.delegationId).toBe("delegation-1")
    expect(requests[0]).toMatchObject({ simulationSignature: "0xabcd" })
    await client.authorize(userOperation("0x1234", 3n))
    expect(open).toHaveBeenCalledTimes(1)

    await client.authorize(userOperation("0x5678"))
    expect(open).toHaveBeenCalledTimes(2)
    expect(popups[0]?.closed).toBe(true)

    client.update("failed", { message: "Bundler unavailable" })
    await client.authorize(userOperation("0x5678"))
    expect(open).toHaveBeenCalledTimes(3)

    terminalTimers[0]?.()
    expect(popups[2]?.closed).toBe(false)
    client.close()
  })
})
