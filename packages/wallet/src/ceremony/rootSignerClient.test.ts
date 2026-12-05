import { describe, expect, it, mock } from "bun:test"
import type { Address, Hex } from "viem"
import { encodeKernelCalls } from "../kernel/execution"
import { createSliceStoreManagementPolicyDescriptor } from "../protocol/execution/commerce/policies"
import {
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  type SliceWalletFrameSession,
  type SliceWalletPermissionAuthorization,
  type SliceWalletProtocolValue,
  sliceWalletKernelAddresses,
  withSliceWalletManagementEnd
} from "../protocol/index"
import { encodeKernelPermissionUninstallCalls } from "../protocol/kernel"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import type { SliceKernelPermissionData } from "../protocol/types/kernel"
import type { SliceWalletRootSignatureRequest } from "../types"
import { createSliceWalletCeremonyBroker } from "./broker"
import type { openSliceWalletCeremonyChannel } from "./popup"
import { parseSliceWalletCeremonyRootSignRequest } from "./protocol"
import {
  createSliceWalletCeremonyRootSigner,
  readSliceWalletManagementOfferAuthorization,
  SliceWalletManagementOfferAcceptedError
} from "./rootSignerClient"
import { createRootSurfaceCache } from "./rootSurface"

/** The root owner's key: a passkey's, then its leanSPHINCS key. */
const rootOwnerKey = testOwnerKey(`0x04${"99".repeat(64)}`)

const account = "0x7100000000000000000000000000000000000001" as Address
const expectedHash = `0x${"11".repeat(32)}` as Hex
const signature = `0x${"22".repeat(64)}` as Hex

describe("root signer ceremony continuation", () => {
  it("rejects a root user operation for a different account before opening a ceremony", async () => {
    const open = mock(() => null)
    const rootSigner = createSliceWalletCeremonyRootSigner({
      account,
      chainId: 8453,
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

describe("root signer with a warm dialog", () => {
  const nonce = (value: SliceWalletProtocolValue) =>
    (value as { nonce?: string }).nonce
  const userOperationRequest = {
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

  /** A page that can host iframe dialogs and popups, and their Slice ID side. */
  const createHost = (
    respond: (
      port: MessagePort,
      request: ReturnType<typeof parseSliceWalletCeremonyRootSignRequest>
    ) => void = (port, request) => {
      port.postMessage({
        nonce: request.nonce,
        type: "slice-wallet:ceremony-reveal",
        version: 1
      })
      port.postMessage({
        hash: expectedHash,
        nonce: request.nonce,
        signature,
        type: "slice-wallet:root-signature",
        version: 1
      })
    }
  ) => {
    let onMessage:
      | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
      | null = null
    const connects: SliceWalletProtocolValue[] = []
    const requests: SliceWalletProtocolValue[] = []
    const bindSliceId = (
      message: SliceWalletProtocolValue,
      transfer: Transferable[] = []
    ) => {
      const port = transfer[0]
      if (!(port instanceof MessagePort)) return
      connects.push(message)
      port.addEventListener(
        "message",
        (event: MessageEvent<SliceWalletProtocolValue>) => {
          requests.push(event.data)
          respond(port, parseSliceWalletCeremonyRootSignRequest(event.data))
        },
        { once: true }
      )
      port.start()
    }
    const source = Object.assign(Object.create(null) as WindowProxy, {
      postMessage: (
        message: SliceWalletProtocolValue,
        _targetOrigin: string,
        transfer?: Transferable[]
      ) => bindSliceId(message, transfer)
    })
    const popup = Object.assign(Object.create(null) as WindowProxy, {
      close: mock(() => undefined),
      closed: false,
      location: { href: "about:blank" },
      postMessage: (
        message: SliceWalletProtocolValue,
        _targetOrigin: string,
        transfer?: Transferable[]
      ) => bindSliceId(message, transfer)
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
    const root = Object.assign(Object.create(null) as HTMLDivElement, {
      appendChild: mock(() => iframe),
      dataset: {},
      remove: mock(() => undefined),
      setAttribute: mock(() => undefined),
      style: {}
    })
    const createElement = mock((tagName: string) =>
      tagName === "iframe" ? iframe : root
    )
    const document = Object.assign(Object.create(null) as Document, {
      body: { appendChild: mock(() => root) },
      createElement: createElement as unknown as Document["createElement"],
      querySelector: () => null
    })
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: ((type: string, listener: EventListener) => {
        if (type === "message")
          onMessage = listener as (
            event: MessageEvent<SliceWalletProtocolValue>
          ) => void
      }) as Window["addEventListener"],
      crypto: globalThis.crypto,
      isSecureContext: true,
      location: {
        hostname: "shop.slice.so",
        origin: "https://shop.slice.so",
        protocol: "https:"
      },
      matchMedia: () => ({ matches: false }),
      navigator: {
        userActivation: { isActive: true },
        userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36"
      },
      open: mock(() => popup),
      removeEventListener: mock(() => undefined)
    })
    /** Slice ID announces its document once the host listens for it. */
    const ready = async (from: WindowProxy) => {
      while (onMessage === null)
        await new Promise((resolve) => setTimeout(resolve, 0))
      onMessage(
        Object.assign(
          Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
          {
            data: { type: "slice-wallet:ceremony-ready", version: 1 },
            origin: "https://id.slice.so",
            source: from
          }
        )
      )
      onMessage = null
    }
    return {
      connects,
      createElement,
      document,
      popup,
      ready,
      requests,
      source,
      window
    }
  }

  /** A warm dialog as `createRootSurfaceCache` opens it, and its Slice ID side. */
  const createWarmDialog = (
    host: ReturnType<typeof createHost>,
    respond: (port: MessagePort, value: SliceWalletProtocolValue) => void
  ) => {
    const ports = new MessageChannel()
    const received: SliceWalletProtocolValue[] = []
    ports.port2.addEventListener(
      "message",
      (event: MessageEvent<SliceWalletProtocolValue>) => {
        received.push(event.data)
        // A live Slice ID document answers its activation at once.
        const message = event.data as { nonce?: string; type?: string }
        if (message.type === "slice-wallet:ceremony-activate")
          ports.port2.postMessage({
            nonce: message.nonce,
            type: "slice-wallet:ceremony-activated",
            version: 1
          })
        respond(ports.port2, event.data)
      }
    )
    ports.port2.start()
    let closed = false
    const surface = {
      close: mock(() => {
        closed = true
      }),
      get closed() {
        return closed
      },
      postMessage: () => {},
      reveal: mock(() => undefined),
      source: {} as WindowProxy
    }
    const open = mock(
      async (_input: Parameters<typeof openSliceWalletCeremonyChannel>[0]) => ({
        port: ports.port1,
        surface
      })
    )
    const cache = createRootSurfaceCache(open as never)
    const input = {
      account,
      brokerAvailable: true,
      chainId: 8453,
      document: host.document,
      mode: "iframe" as const,
      window: host.window
    }
    return {
      cache,
      input,
      /** The nonce the warm dialog was opened with. */
      nonce: () => open.mock.calls[0]?.[0].nonce,
      ports,
      received,
      surface
    }
  }

  const answerRequest = (
    port: MessagePort,
    value: SliceWalletProtocolValue
  ) => {
    if ((value as { type?: string }).type !== "slice-wallet:root-sign-request")
      return
    const request = parseSliceWalletCeremonyRootSignRequest(value)
    port.postMessage({
      nonce: request.nonce,
      type: "slice-wallet:ceremony-reveal",
      version: 1
    })
    port.postMessage({
      hash: expectedHash,
      nonce: request.nonce,
      signature,
      type: "slice-wallet:root-signature",
      version: 1
    })
  }

  it("activates the warm dialog, then sends it the request under its nonce", async () => {
    const host = createHost()
    const warm = createWarmDialog(host, answerRequest)
    try {
      warm.cache.warm(warm.input)
      const warmNonce = warm.nonce()
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        afterBlock: 123,
        ceremonyBroker: createSliceWalletCeremonyBroker(),
        ceremonyMode: "iframe",
        chainId: 8453,
        document: host.document,
        surfaceCache: warm.cache,
        window: host.window
      })
      await expect(
        rootSigner(expectedHash, "user_operation", userOperationRequest)
      ).resolves.toBe(signature)
      const confirmed = parseSliceWalletCeremonyRootSignRequest(
        warm.received[1] ?? null
      )
      expect(confirmed.afterBlock).toBe(123)
      for (const afterBlock of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
        expect(() =>
          parseSliceWalletCeremonyRootSignRequest({ ...confirmed, afterBlock })
        ).toThrow()
      }
      expect(warm.received.map((value) => nonce(value))).toEqual([
        warmNonce,
        warmNonce
      ])
      expect(warm.received[0]).toEqual({
        nonce: warmNonce,
        type: "slice-wallet:ceremony-activate",
        version: 1
      })
      expect(confirmed.request).toEqual(userOperationRequest)
      // Only Slice ID's reveal showed it; no second dialog was created.
      expect(warm.surface.reveal).toHaveBeenCalledTimes(1)
      expect(host.createElement).not.toHaveBeenCalled()
    } finally {
      warm.cache.destroy()
      warm.ports.port1.close()
      warm.ports.port2.close()
    }
  })

  /** A root operation that uninstalls one app grant, whole. */
  const revokingRequest = (() => {
    const permission: SliceKernelPermissionData = {
      id: "0xa1000001",
      policies: [
        {
          address: sliceWalletKernelAddresses.scopedCallPolicy,
          data: "0x01",
          kind: "call"
        }
      ],
      signer: {
        address: sliceWalletKernelAddresses.webAuthnSigner,
        data: "0x1234"
      }
    }
    return {
      permissionId: permission.id,
      request: {
        ...userOperationRequest,
        userOperation: {
          ...userOperationRequest.userOperation,
          callData: encodeKernelCalls(
            encodeKernelPermissionUninstallCalls(account, permission)
          )
        }
      } satisfies SliceWalletRootSignatureRequest
    }
  })()

  it("carries a revoking operation's proofs, signed before its dialog opens", async () => {
    const host = createHost()
    const warm = createWarmDialog(host, answerRequest)
    try {
      warm.cache.warm(warm.input)
      const proof = {
        permissionId: revokingRequest.permissionId,
        signature: `0x${"33".repeat(64)}`
      } as const
      const signGrantRevocationProofs = mock(async () => [proof])
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        ceremonyBroker: createSliceWalletCeremonyBroker(),
        ceremonyMode: "iframe",
        chainId: 8453,
        document: host.document,
        signGrantRevocationProofs,
        surfaceCache: warm.cache,
        window: host.window
      })
      await expect(
        rootSigner(expectedHash, "user_operation", revokingRequest.request)
      ).resolves.toBe(signature)
      expect(signGrantRevocationProofs).toHaveBeenCalledWith({
        callData: revokingRequest.request.userOperation.callData,
        permissionIds: [revokingRequest.permissionId]
      })
      expect(
        parseSliceWalletCeremonyRootSignRequest(
          warm.received[1] as SliceWalletProtocolValue
        ).grantRevocationProofs
      ).toEqual([proof])
    } finally {
      warm.cache.destroy()
      warm.ports.port1.close()
      warm.ports.port2.close()
    }
  })

  it("asks no proof of an operation that revokes nothing", async () => {
    const host = createHost()
    const warm = createWarmDialog(host, answerRequest)
    try {
      warm.cache.warm(warm.input)
      const signGrantRevocationProofs = mock(async () => [])
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        ceremonyBroker: createSliceWalletCeremonyBroker(),
        ceremonyMode: "iframe",
        chainId: 8453,
        document: host.document,
        signGrantRevocationProofs,
        surfaceCache: warm.cache,
        window: host.window
      })
      await expect(
        rootSigner(expectedHash, "user_operation", userOperationRequest)
      ).resolves.toBe(signature)
      expect(signGrantRevocationProofs).not.toHaveBeenCalled()
      expect(
        parseSliceWalletCeremonyRootSignRequest(
          warm.received[1] as SliceWalletProtocolValue
        ).grantRevocationProofs
      ).toBeUndefined()
    } finally {
      warm.cache.destroy()
      warm.ports.port1.close()
      warm.ports.port2.close()
    }
  })

  it("refuses a revoking operation it can't prove before any dialog opens", async () => {
    const host = createHost()
    const rootSigner = createSliceWalletCeremonyRootSigner({
      account,
      ceremonyMode: "iframe",
      chainId: 8453,
      document: host.document,
      window: host.window
    })
    await expect(
      rootSigner(expectedHash, "user_operation", revokingRequest.request)
    ).rejects.toThrow("Revoking a wallet permission needs its key")
    expect(host.createElement).not.toHaveBeenCalled()
    expect(host.window.open).not.toHaveBeenCalled()
  })

  it("opens a fresh dialog, under a fresh nonce, when the warm one does not match", async () => {
    const host = createHost()
    const warm = createWarmDialog(host, answerRequest)
    try {
      warm.cache.warm({
        ...warm.input,
        account: "0x7200000000000000000000000000000000000002"
      })
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        ceremonyBroker: createSliceWalletCeremonyBroker(),
        ceremonyMode: "iframe",
        chainId: 8453,
        document: host.document,
        surfaceCache: warm.cache,
        window: host.window
      })
      const result = rootSigner(
        expectedHash,
        "user_operation",
        userOperationRequest
      )
      await host.ready(host.source)
      await expect(result).resolves.toBe(signature)
      expect(warm.surface.close).toHaveBeenCalledTimes(1)
      expect(warm.received).toEqual([])
      expect(host.createElement).toHaveBeenCalledWith("iframe")
      const warmNonce = warm.nonce()
      expect(nonce(host.connects[0] as SliceWalletProtocolValue)).not.toBe(
        warmNonce
      )
      expect(nonce(host.requests[0] as SliceWalletProtocolValue)).toBe(
        nonce(host.connects[0] as SliceWalletProtocolValue)
      )
    } finally {
      warm.cache.destroy()
      warm.ports.port1.close()
      warm.ports.port2.close()
    }
  })

  it("continues a warm dialog's request in a popup under the same nonce", async () => {
    const broker = createSliceWalletCeremonyBroker()
    const host = createHost()
    const warm = createWarmDialog(host, (port, value) => {
      if (
        (value as { type?: string }).type !== "slice-wallet:root-sign-request"
      )
        return
      port.postMessage({
        nonce: nonce(value),
        reason: "capability_unsupported",
        type: "slice-wallet:popup-required",
        version: 1
      })
    })
    try {
      warm.cache.warm(warm.input)
      const warmNonce = warm.nonce()
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        ceremonyBroker: broker,
        ceremonyMode: "iframe",
        chainId: 8453,
        document: host.document,
        surfaceCache: warm.cache,
        window: host.window
      })
      const original = rootSigner(
        expectedHash,
        "user_operation",
        userOperationRequest
      )
      while (broker.getPending() === null)
        await new Promise((resolve) => setTimeout(resolve, 0))
      expect(broker.getPending()).toMatchObject({
        kind: "root_sign",
        reason: "capability_unsupported"
      })
      const continued = broker.continueInPopup()
      await host.ready(host.popup)
      await expect(continued).resolves.toBe(signature)
      await expect(original).resolves.toBe(signature)
      expect(host.window.open).toHaveBeenCalledTimes(1)
      expect(nonce(host.connects[0] as SliceWalletProtocolValue)).toBe(
        warmNonce
      )
      // The popup receives only the request: activation belongs to the dialog.
      expect(
        parseSliceWalletCeremonyRootSignRequest(
          host.requests[0] as SliceWalletProtocolValue
        ).nonce
      ).toBe(warmNonce)
    } finally {
      warm.cache.destroy()
      warm.ports.port1.close()
      warm.ports.port2.close()
    }
  })

  it("never takes a warm dialog for popups or the inline checkout frame", async () => {
    const take = mock(async () => undefined)
    const surfaceCache = { destroy: () => {}, take, warm: () => {} }
    const host = createHost()
    const popupSigner = createSliceWalletCeremonyRootSigner({
      account,
      ceremonyBroker: createSliceWalletCeremonyBroker(),
      ceremonyMode: "popup",
      chainId: 8453,
      document: host.document,
      surfaceCache,
      window: host.window
    })
    const popupResult = popupSigner(
      expectedHash,
      "user_operation",
      userOperationRequest
    )
    await host.ready(host.popup)
    await expect(popupResult).resolves.toBe(signature)
    expect(take).not.toHaveBeenCalled()
  })

  /** A store-management key the app's signer frame holds pending, on Base. */
  const managementSession = (publicKey: Hex): SliceWalletFrameSession => {
    const policy = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: 1_800_003_600,
      startsAt: 1_800_000_000
    })
    const signerId = getSliceWalletP256SignerId(publicKey)
    return {
      account,
      chainId: 8453,
      coSignerAddress: `0x${"88".repeat(20)}`,
      expiresAt: 1_800_003_600,
      grantKind: "management",
      permissionId: getWalletPermissionId(policy, signerId),
      policy,
      publicKey,
      signerId
    }
  }
  const offered = managementSession(`0x04${"44".repeat(64)}`)
  /** Slice ID's authorization of `session` for the host page. */
  const managementAuthorization = (
    session: SliceWalletFrameSession
  ): SliceWalletPermissionAuthorization => ({
    accountIndex: 0,
    appOrigin: "https://shop.slice.so",
    enableNonce: "0",
    enableSignature: `0x${"55".repeat(65)}`,
    executionGrant: {
      expiresAt: session.expiresAt,
      nonce: `0x${"66".repeat(32)}`,
      scopes: ["store_management"],
      signerProof: `0x${"77".repeat(64)}`
    },
    rootCredential: {
      credentialIdHash: `0x${"88".repeat(32)}`,
      publicKey: rootOwnerKey
    },
    session
  })
  /** Slice ID enables the offered key: it answers with `authorization`. */
  const enableOffered =
    (authorization: SliceWalletPermissionAuthorization) =>
    (port: MessagePort, value: SliceWalletProtocolValue) => {
      if (
        (value as { type?: string }).type !== "slice-wallet:root-sign-request"
      )
        return
      port.postMessage({
        authorization,
        nonce: parseSliceWalletCeremonyRootSignRequest(value).nonce,
        type: "slice-wallet:ceremony-authorization",
        version: 1
      } as SliceWalletProtocolValue)
    }

  it("offers the frame's pending key and, once Slice ID enables it, throws its authorization in place of a signature", async () => {
    const host = createHost()
    const authorization = managementAuthorization(offered)
    const warm = createWarmDialog(host, enableOffered(authorization))
    try {
      warm.cache.warm(warm.input)
      const readManagementOffer = mock(() => offered)
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        ceremonyBroker: createSliceWalletCeremonyBroker(),
        ceremonyMode: "iframe",
        chainId: 8453,
        document: host.document,
        readManagementOffer,
        surfaceCache: warm.cache,
        window: host.window
      })
      const error = await rootSigner(
        expectedHash,
        "user_operation",
        userOperationRequest
      ).then(
        () => null,
        (caught: Error) => caught
      )
      expect(error).toBeInstanceOf(SliceWalletManagementOfferAcceptedError)
      expect(readSliceWalletManagementOfferAuthorization(error)).toEqual(
        authorization
      )
      expect(readManagementOffer).toHaveBeenCalledTimes(1)
      expect(readManagementOffer).toHaveBeenCalledWith(userOperationRequest)
      expect(
        parseSliceWalletCeremonyRootSignRequest(
          warm.received[1] as SliceWalletProtocolValue
        ).managementOffer
      ).toEqual({ signerId: offered.signerId })
    } finally {
      warm.cache.destroy()
      warm.ports.port1.close()
      warm.ports.port2.close()
    }
  })

  it("takes the offered key enabled for the length the person chose, which Slice ID moved its end to", async () => {
    const host = createHost()
    // 90 days from the key's start instead of the hour the app made it for.
    const moved = withSliceWalletManagementEnd(
      offered,
      offered.policy.validAfter + 90 * 86_400
    )
    const authorization = managementAuthorization(moved)
    const warm = createWarmDialog(host, enableOffered(authorization))
    try {
      warm.cache.warm(warm.input)
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        ceremonyBroker: createSliceWalletCeremonyBroker(),
        ceremonyMode: "iframe",
        chainId: 8453,
        document: host.document,
        readManagementOffer: () => offered,
        surfaceCache: warm.cache,
        window: host.window
      })
      const error = await rootSigner(
        expectedHash,
        "user_operation",
        userOperationRequest
      ).then(
        () => null,
        (caught: Error) => caught
      )
      expect(readSliceWalletManagementOfferAuthorization(error)).toEqual(
        authorization
      )
      expect(
        readSliceWalletManagementOfferAuthorization(error)?.session.expiresAt
      ).toBe(offered.policy.validAfter + 90 * 86_400)
      // The move gave the key another permission id; the offer names it by
      // its signer id, which a request retried after the move still names.
      expect(moved.permissionId).not.toBe(offered.permissionId)
      expect(moved.signerId).toBe(offered.signerId)
      expect(
        parseSliceWalletCeremonyRootSignRequest(
          warm.received[1] as SliceWalletProtocolValue
        ).managementOffer
      ).toEqual({ signerId: moved.signerId })
    } finally {
      warm.cache.destroy()
      warm.ports.port1.close()
      warm.ports.port2.close()
    }
  })

  it("takes the signature when Slice ID signs without enabling the offered key", async () => {
    const host = createHost()
    const warm = createWarmDialog(host, answerRequest)
    try {
      warm.cache.warm(warm.input)
      const rootSigner = createSliceWalletCeremonyRootSigner({
        account,
        ceremonyBroker: createSliceWalletCeremonyBroker(),
        ceremonyMode: "iframe",
        chainId: 8453,
        document: host.document,
        readManagementOffer: () => offered,
        surfaceCache: warm.cache,
        window: host.window
      })
      await expect(
        rootSigner(expectedHash, "user_operation", userOperationRequest)
      ).resolves.toBe(signature)
    } finally {
      warm.cache.destroy()
      warm.ports.port1.close()
      warm.ports.port2.close()
    }
  })

  it.each([
    [
      "another key's authorization",
      (): SliceWalletFrameSession | null => offered,
      managementAuthorization(managementSession(`0x04${"45".repeat(64)}`)),
      "Slice Wallet root ceremony returned an invalid authorization."
    ],
    [
      "the offered key under a policy that starts earlier",
      (): SliceWalletFrameSession | null => offered,
      (() => {
        const policy = createSliceStoreManagementPolicyDescriptor({
          account,
          chainId: 8453,
          expiresAt: offered.expiresAt + 86_400,
          startsAt: offered.policy.validAfter - 86_400
        })
        return managementAuthorization({
          ...offered,
          expiresAt: policy.validUntil,
          permissionId: getWalletPermissionId(policy, offered.signerId),
          policy
        })
      })(),
      "Slice Wallet root ceremony returned an invalid authorization."
    ],
    [
      "the offered key's authorization for another site",
      (): SliceWalletFrameSession | null => offered,
      {
        ...managementAuthorization(offered),
        appOrigin: "https://other.example"
      },
      "Slice Wallet root ceremony returned an invalid authorization."
    ],
    [
      "an authorization where no key was offered",
      (): SliceWalletFrameSession | null => null,
      managementAuthorization(offered),
      "Root signature response is invalid."
    ]
  ] as const)(
    "refuses %s",
    async (_case, readManagementOffer, authorization, message) => {
      const host = createHost()
      const warm = createWarmDialog(host, enableOffered(authorization))
      try {
        warm.cache.warm(warm.input)
        const rootSigner = createSliceWalletCeremonyRootSigner({
          account,
          ceremonyBroker: createSliceWalletCeremonyBroker(),
          ceremonyMode: "iframe",
          chainId: 8453,
          document: host.document,
          readManagementOffer,
          surfaceCache: warm.cache,
          window: host.window
        })
        const error = await rootSigner(
          expectedHash,
          "user_operation",
          userOperationRequest
        ).then(
          () => null,
          (caught: Error) => caught
        )
        expect(error?.message).toBe(message)
        expect(readSliceWalletManagementOfferAuthorization(error)).toBeNull()
      } finally {
        warm.cache.destroy()
        warm.ports.port1.close()
        warm.ports.port2.close()
      }
    }
  )
})

describe("accepted store-management offers", () => {
  it("reads the authorization through any depth of causes, and nothing else", () => {
    const authorization = {
      accountIndex: 0,
      appOrigin: "https://shop.slice.so",
      enableNonce: "0",
      enableSignature: `0x${"12".repeat(65)}`,
      rootCredential: {
        credentialIdHash: `0x${"88".repeat(32)}`,
        publicKey: rootOwnerKey
      },
      session: {} as SliceWalletFrameSession
    } satisfies SliceWalletPermissionAuthorization
    const accepted = new SliceWalletManagementOfferAcceptedError({
      authorization
    })
    expect(readSliceWalletManagementOfferAuthorization(accepted)).toBe(
      authorization
    )
    expect(
      readSliceWalletManagementOfferAuthorization(
        new Error("User operation failed.", {
          cause: new Error("Signing failed.", { cause: accepted })
        })
      )
    ).toBe(authorization)
    expect(
      readSliceWalletManagementOfferAuthorization(new Error("Rejected."))
    ).toBeNull()
    expect(readSliceWalletManagementOfferAuthorization("Rejected.")).toBeNull()
  })
})
