import { describe, expect, it, mock } from "bun:test"
import type { Address, Hex } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import type { SliceWalletRootSignatureRequest } from "../types"
import { createSliceWalletCeremonyBroker } from "./broker"
import { parseSliceWalletCeremonyRootSignRequest } from "./protocol"
import { createSliceWalletCeremonyRootSigner } from "./rootSignerClient"

const account = "0x7100000000000000000000000000000000000001" as Address
const expectedHash = `0x${"11".repeat(32)}` as Hex
const signature = `0x${"22".repeat(64)}` as Hex

describe("root signer ceremony continuation", () => {
  it("rejects a root user operation for a different account before opening a ceremony", async () => {
    const open = mock(() => null)
    const rootSigner = createSliceWalletCeremonyRootSigner({
      account,
      chainId: 8453,
      idOrigin: "https://id.slice.so",
      window: Object.assign(Object.create(null) as Window, {
        crypto: globalThis.crypto,
        open
      })
    })

    await expect(
      rootSigner(expectedHash, "user_operation", {
        purpose: "user_operation",
        userOperation: {
          callData: "0x",
          callGasLimit: 1n,
          maxFeePerGas: 2n,
          maxPriorityFeePerGas: 1n,
          nonce: 3n,
          preVerificationGas: 4n,
          sender: "0x7200000000000000000000000000000000000002",
          verificationGasLimit: 5n
        }
      })
    ).rejects.toThrow(
      "Root user operation sender does not match the wallet account."
    )
    expect(open).not.toHaveBeenCalled()
  })

  it("resumes with the exact prepared signing request after activation expires", async () => {
    const broker = createSliceWalletCeremonyBroker()
    const request = {
      purpose: "user_operation",
      userOperation: {
        callData: "0x1234",
        callGasLimit: 1n,
        maxFeePerGas: 2n,
        maxPriorityFeePerGas: 1n,
        nonce: 3n,
        preVerificationGas: 4n,
        sender: account,
        verificationGasLimit: 5n
      }
    } as const satisfies SliceWalletRootSignatureRequest
    let receivedRequest: SliceWalletRootSignatureRequest | undefined
    let receivedRoute:
      | ReturnType<
          typeof parseSliceWalletCeremonyRootSignRequest
        >["extensionRoute"]
      | undefined
    let onMessage:
      | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
      | null = null
    const popup = Object.assign(Object.create(null) as WindowProxy, {
      close: mock(() => undefined),
      closed: false,
      location: { href: "about:blank" },
      postMessage: (
        message: SliceWalletProtocolValue,
        _targetOrigin: string,
        transfer: Transferable[]
      ) => {
        if (
          typeof message !== "object" ||
          message === null ||
          !("nonce" in message)
        ) {
          throw new Error("The root ceremony connect request is invalid.")
        }
        const port = transfer[0]
        if (!(port instanceof MessagePort)) {
          throw new Error("The root ceremony message port is missing.")
        }
        port.addEventListener(
          "message",
          (event: MessageEvent<SliceWalletProtocolValue>) => {
            const rootRequest = parseSliceWalletCeremonyRootSignRequest(
              event.data
            )
            receivedRequest = rootRequest.request
            receivedRoute = rootRequest.extensionRoute
            port.postMessage({
              hash: expectedHash,
              nonce: rootRequest.nonce,
              signature,
              type: "slice-wallet:root-signature",
              version: 1
            })
          },
          { once: true }
        )
        port.start()
      }
    })
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: (packetType: string, listener: typeof onMessage) => {
        if (packetType === "message") onMessage = listener
      },
      crypto: globalThis.crypto,
      matchMedia: () => ({ matches: false }),
      navigator: {
        userActivation: { isActive: false },
        userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36"
      },
      open: mock(() => {
        queueMicrotask(() =>
          onMessage?.(
            Object.assign(
              Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
              {
                data: {
                  type: "slice-wallet:ceremony-ready",
                  version: 1
                },
                origin: "https://id.slice.so",
                source: popup
              }
            )
          )
        )
        return popup
      }),
      removeEventListener: (packetType: string, listener: typeof onMessage) => {
        if (packetType === "message" && onMessage === listener) onMessage = null
      }
    })
    const rootSigner = createSliceWalletCeremonyRootSigner({
      account,
      ceremonyBroker: broker,
      chainId: 8453,
      idOrigin: "https://id.slice.so",
      prepareRequest: async ({ chainId, expectedHash: preparedHash }) => {
        expect(chainId).toBe(8453)
        expect(preparedHash).toBe(expectedHash)
        return {
          channel: "chromium-extension",
          id: "operation-1",
          origin: "https://shop.example",
          version: 1
        }
      },
      window
    })

    const original = rootSigner(expectedHash, "user_operation", request)
    await Promise.resolve()
    await Promise.resolve()
    expect(broker.getPending()).toMatchObject({
      kind: "root_sign",
      reason: "user_activation_expired"
    })
    await expect(broker.continueInPopup()).resolves.toBe(signature)
    await expect(original).resolves.toBe(signature)
    expect(receivedRequest).toEqual(request)
    expect(receivedRoute).toEqual({
      channel: "chromium-extension",
      id: "operation-1",
      origin: "https://shop.example",
      version: 1
    })
  })

  it.each([
    ["returns null", async (): Promise<null> => null],
    [
      "rejects",
      async (): Promise<null> => {
        throw new Error("Extension messaging failed.")
      }
    ]
  ] as const)(
    "reveals the iframe only when Slice ID requests it after preparation %s",
    async (_scenario, prepareRequest) => {
      let onMessage:
        | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
        | null = null
      let receivedRoute: ReturnType<
        typeof parseSliceWalletCeremonyRootSignRequest
      >["extensionRoute"]
      const source = Object.assign(Object.create(null) as WindowProxy, {
        postMessage: (
          _message: SliceWalletProtocolValue,
          _targetOrigin: string,
          transfer: Transferable[] = []
        ) => {
          if (transfer.length === 0) {
            expect(_message).toMatchObject({
              type: "slice-wallet:surface-motion",
              version: 1
            })
            return
          }
          const port = transfer[0]
          if (!(port instanceof MessagePort)) {
            throw new Error("The root ceremony message port is missing.")
          }
          port.addEventListener(
            "message",
            (event: MessageEvent<SliceWalletProtocolValue>) => {
              const rootRequest = parseSliceWalletCeremonyRootSignRequest(
                event.data
              )
              receivedRoute = rootRequest.extensionRoute
              port.postMessage({
                nonce: rootRequest.nonce,
                type: "slice-wallet:ceremony-reveal",
                version: 1
              })
              port.postMessage({
                hash: expectedHash,
                nonce: rootRequest.nonce,
                signature,
                type: "slice-wallet:root-signature",
                version: 1
              })
            },
            { once: true }
          )
          port.start()
        }
      })
      const iframe = Object.assign(Object.create(null) as HTMLIFrameElement, {
        allow: "",
        contentWindow: source,
        referrerPolicy: "",
        sandbox: { add: () => undefined },
        src: "",
        style: {},
        title: ""
      })
      const dialog = Object.assign(Object.create(null) as HTMLDialogElement, {
        showModal: mock(() => undefined),
        close: mock(() => undefined),
        addEventListener: mock(() => undefined),
        appendChild: mock(() => iframe),
        dataset: {},
        remove: mock(() => undefined),
        setAttribute: mock(() => undefined),
        style: {}
      })
      const document = Object.assign(Object.create(null) as Document, {
        body: { appendChild: mock(() => dialog) },
        querySelector: () => null,
        createElement: ((tagName: string) =>
          tagName === "iframe"
            ? iframe
            : tagName === "style"
              ? { textContent: "" }
              : dialog) as Document["createElement"]
      })
      const window = Object.assign(Object.create(null) as Window, {
        addEventListener: ((type: string, listener: EventListener) => {
          if (type === "message") {
            onMessage = listener as (
              event: MessageEvent<SliceWalletProtocolValue>
            ) => void
          }
        }) as Window["addEventListener"],
        crypto: globalThis.crypto,
        isSecureContext: true,
        location: {
          hostname: "shop.slice.so",
          origin: "https://shop.slice.so",
          protocol: "https:"
        },
        navigator: {
          userActivation: { isActive: true },
          userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36"
        },
        open: mock(() => null),
        removeEventListener: mock(() => undefined)
      })
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        ceremonyBroker: createSliceWalletCeremonyBroker(),
        ceremonyMode: "iframe",
        chainId: 8453,
        document,
        idOrigin: "https://id.slice.so",
        prepareRequest,
        window
      })
      const request = {
        purpose: "user_operation",
        userOperation: {
          callData: "0x1234",
          callGasLimit: 1n,
          maxFeePerGas: 2n,
          maxPriorityFeePerGas: 1n,
          nonce: 3n,
          preVerificationGas: 4n,
          sender: account,
          verificationGasLimit: 5n
        }
      } as const satisfies SliceWalletRootSignatureRequest

      const result = rootSigner(expectedHash, "user_operation", request)
      queueMicrotask(() =>
        onMessage?.(
          Object.assign(
            Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
            {
              data: { type: "slice-wallet:ceremony-ready", version: 1 },
              origin: "https://id.slice.so",
              source
            }
          )
        )
      )

      await expect(result).resolves.toBe(signature)
      expect(receivedRoute).toBeUndefined()
      expect(dialog.style.visibility).toBe("visible")
      expect(iframe.style.visibility).toBe("visible")
    }
  )

  it("binds an inline checkout frame to the root request and constrained appearance", async () => {
    let onMessage:
      | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
      | null = null
    let receivedSurface: string | undefined
    const source = Object.assign(Object.create(null) as WindowProxy, {
      postMessage: (
        _message: SliceWalletProtocolValue,
        _targetOrigin: string,
        transfer: Transferable[]
      ) => {
        const port = transfer[0]
        if (!(port instanceof MessagePort)) {
          throw new Error("The checkout frame message port is missing.")
        }
        port.addEventListener(
          "message",
          (event: MessageEvent<SliceWalletProtocolValue>) => {
            const rootRequest = parseSliceWalletCeremonyRootSignRequest(
              event.data
            )
            receivedSurface = rootRequest.surface
            port.postMessage({
              hash: expectedHash,
              nonce: rootRequest.nonce,
              signature,
              type: "slice-wallet:root-signature",
              version: 1
            })
          },
          { once: true }
        )
        port.start()
      }
    })
    const iframe = Object.assign(Object.create(null) as HTMLIFrameElement, {
      allow: "",
      contentWindow: source,
      referrerPolicy: "",
      sandbox: { add: () => undefined },
      src: "",
      style: {},
      title: ""
    })
    const frameRoot = Object.assign(Object.create(null) as HTMLDivElement, {
      appendChild: mock(() => iframe),
      className: "",
      dataset: {},
      isConnected: true,
      remove: mock(() => undefined),
      style: {}
    })
    const container = Object.assign(Object.create(null) as HTMLElement, {
      appendChild: mock(() => frameRoot),
      querySelector: mock(() => null)
    })
    const document = Object.assign(Object.create(null) as Document, {
      createElement: ((tagName: string) =>
        tagName === "iframe" ? iframe : frameRoot) as Document["createElement"]
    })
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: ((type: string, listener: EventListener) => {
        if (type === "message") {
          onMessage = listener as (
            event: MessageEvent<SliceWalletProtocolValue>
          ) => void
        }
      }) as Window["addEventListener"],
      crypto: globalThis.crypto,
      navigator: { userActivation: { isActive: true } },
      removeEventListener: mock(() => undefined)
    })
    const request = {
      purpose: "user_operation",
      userOperation: {
        callData: "0x1234",
        callGasLimit: 1n,
        maxFeePerGas: 2n,
        maxPriorityFeePerGas: 1n,
        nonce: 3n,
        preVerificationGas: 4n,
        sender: account,
        verificationGasLimit: 5n
      }
    } as const satisfies SliceWalletRootSignatureRequest
    const rootSigner = createSliceWalletCeremonyRootSigner({
      account,
      ceremonyBroker: createSliceWalletCeremonyBroker(),
      chainId: 8453,
      document,
      idOrigin: "https://id.slice.so",
      inlineMount: {
        className: "merchant-checkout",
        container,
        fragmentParameters: {
          "appearance.accentColor": "#112233",
          ignored: "value"
        },
        height: 640
      },
      window
    })

    const result = rootSigner(expectedHash, "user_operation", request)
    queueMicrotask(() =>
      onMessage?.(
        Object.assign(
          Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
          {
            data: { type: "slice-wallet:ceremony-ready", version: 1 },
            origin: "https://id.slice.so",
            source
          }
        )
      )
    )

    await expect(result).resolves.toBe(signature)
    expect(receivedSurface).toBe("checkout_frame")
    expect(container.appendChild).toHaveBeenCalledWith(frameRoot)
    expect(frameRoot.className).toBe("merchant-checkout")
    expect(frameRoot.style.height).toBe("640px")
    expect(iframe.allow).toBe("publickey-credentials-get https://id.slice.so")
    expect(iframe.referrerPolicy).toBe("no-referrer")
    expect(iframe.style.visibility).toBe("visible")
    const url = new URL(iframe.src)
    expect(url.pathname).toBe("/dialog/root")
    expect(url.searchParams.get("checkoutFrame")).toBe("1")
    const fragment = new URLSearchParams(url.hash.slice(1))
    expect(fragment.get("appearance.accentColor")).toBe("#112233")
    expect(fragment.has("ignored")).toBe(false)
  })
})
