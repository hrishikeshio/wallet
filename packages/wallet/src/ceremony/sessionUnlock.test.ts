import { describe, expect, it } from "bun:test"
import { unlockSliceWalletSignerFrames } from "./sessionUnlock"

const account = "0x1000000000000000000000000000000000000001" as const
const appOrigin = "http://localhost:3001"
const extensionOrigin = "chrome-extension://jdcifdpmfidcblbghgolnhdilgkccfeo"

describe("Slice Wallet signer frame unlock", () => {
  it("targets an authenticated extension signer-frame origin", async () => {
    const observed: {
      postCount: number
      receivedRequest: object | null
      targetOrigin: string | null
    } = { postCount: 0, receivedRequest: null, targetOrigin: null }
    const postMessage = (
      challenge: {
        account: typeof account
        nonce: `0x${string}`
      },
      candidateOrigin: string,
      transfer: Transferable[]
    ) => {
      observed.postCount += 1
      observed.targetOrigin = candidateOrigin
      const port = transfer[0] as MessagePort
      port.addEventListener(
        "message",
        (event) => {
          observed.receivedRequest = event.data as object
          port.postMessage({
            account,
            nonce: challenge.nonce,
            type: "slice-wallet:bridge-unlocked",
            version: 1
          })
        },
        { once: true }
      )
      port.start()
      port.postMessage({
        account,
        nonce: challenge.nonce,
        origin: appOrigin,
        type: "slice-wallet:bridge-unlock-record",
        version: 1
      })
    }
    const signerFrame = { postMessage } as unknown as WindowProxy
    const opener = Object.assign(Object.create(null) as WindowProxy, {
      0: signerFrame,
      frames: { 0: signerFrame, length: 1 }
    })
    const currentWindow = Object.assign(Object.create(null) as Window, {
      crypto,
      opener,
      parent: null
    })

    await expect(
      unlockSliceWalletSignerFrames({
        account,
        appOrigin,
        currentWindow,
        signerFrameOrigin: extensionOrigin,
        timeoutMs: 100
      })
    ).resolves.toBe(1)
    expect(observed.postCount).toBe(1)
    expect(observed.targetOrigin).toBe(extensionOrigin)
    expect(observed.receivedRequest).toEqual({
      account,
      nonce: expect.stringMatching(/^0x[0-9a-f]{64}$/),
      type: "slice-wallet:bridge-unlock",
      version: 1
    })
  })
})
