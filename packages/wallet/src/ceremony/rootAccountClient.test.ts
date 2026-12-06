import { describe, expect, it, mock } from "bun:test"
import {
  type Chain,
  concat,
  createPublicClient,
  custom,
  type Hex,
  hashMessage,
  hashTypedData,
  hexToBytes,
  parseErc6492Signature,
  type SignableMessage,
  stringToHex,
  toPrefixedMessage
} from "viem"
import { anvil, base } from "viem/chains"
import {
  type SliceWalletProtocolValue,
  sliceWalletKernelAddresses
} from "../protocol/index"
import { compressKernelErc6492BootstrapCalldata } from "../protocol/kernel/calldataCompression"
import { testOwnerKey } from "../protocol/test/testOwnerKey"
import type { SliceWalletCeremonyRootSignRequest } from "../types"
import { createSliceWalletCeremonyBroker } from "./broker"
import { parseSliceWalletCeremonyRootSignRequest } from "./protocol"
import { createSliceWalletCeremonyKernelAccount } from "./rootAccountClient"

const accountAddress = "0x1000000000000000000000000000000000000001" as const
const credential = {
  credentialIdHash: `0x${"11".repeat(32)}` as Hex,
  // The root owner's key: a passkey's, then its leanSPHINCS key.
  publicKey: testOwnerKey(`0x04${"22".repeat(64)}`)
}
const ceremonySignature = `0x01${"33".repeat(20)}${"44".repeat(32)}` as Hex

const waitForPendingCeremony = async (
  broker: ReturnType<typeof createSliceWalletCeremonyBroker>
) => {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (broker.getPending() !== null) return
    await Bun.sleep(1)
  }
  throw new Error("The root ceremony was not deferred.")
}

/**
 * A window whose popup is Slice ID's root ceremony: it keeps each request and
 * answers with `ceremonySignature` for the hash Slice ID signs, the typed-data
 * hash of a Kernel envelope.
 */
const createRootCeremonyWindow = () => {
  const requests: SliceWalletCeremonyRootSignRequest["request"][] = []
  let onWindowMessage:
    | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
    | null = null
  let closed = false
  const popup = Object.assign(Object.create(null) as WindowProxy, {
    close: mock(() => {
      closed = true
    }),
    get closed() {
      return closed
    },
    location: { href: "about:blank" },
    postMessage: (
      _message: SliceWalletProtocolValue,
      _targetOrigin: string,
      transfer: Transferable[]
    ) => {
      const port = transfer[0]
      if (!(port instanceof MessagePort)) {
        throw new Error("The ceremony channel is missing its message port.")
      }
      port.addEventListener(
        "message",
        (event: MessageEvent<SliceWalletProtocolValue>) => {
          const { nonce, request } = parseSliceWalletCeremonyRootSignRequest(
            event.data
          )
          requests.push(request)
          if (request.purpose === "user_operation") {
            throw new Error("The root ceremony was asked for an operation.")
          }
          port.postMessage({
            hash: hashTypedData(
              request.typedData as Parameters<typeof hashTypedData>[0]
            ),
            nonce,
            signature: ceremonySignature,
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
    addEventListener: ((_type: "message", listener: typeof onWindowMessage) => {
      onWindowMessage = listener
    }) as Window["addEventListener"],
    crypto: globalThis.crypto,
    matchMedia: () => ({ matches: false }),
    navigator: { userAgent: "Mozilla/5.0 Chrome/140.0 Safari/537.36" },
    open: mock(() => {
      queueMicrotask(() =>
        onWindowMessage?.(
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
    removeEventListener: ((
      _type: "message",
      listener: typeof onWindowMessage
    ) => {
      if (onWindowMessage === listener) onWindowMessage = null
    }) as Window["removeEventListener"]
  })
  return { requests, window }
}

const createAccountClient = (code: Hex, chain: Chain = base) =>
  createPublicClient({
    chain,
    transport: custom({
      request: async ({ method }) => {
        if (method === "eth_getCode") return code
        throw new Error(`Unexpected RPC request: ${method}`)
      }
    })
  })

/** Kernel's ERC-7739 `PersonalSign` of a message, under the account's domain. */
const kernelPersonalSign = (message: SignableMessage) =>
  ({
    domain: {
      chainId: base.id,
      name: "Kernel",
      verifyingContract: accountAddress,
      version: "0.4.0"
    },
    message: { prefixed: toPrefixedMessage(message) },
    primaryType: "PersonalSign",
    types: { PersonalSign: [{ name: "prefixed", type: "bytes" }] }
  }) as const

describe("Slice wallet ceremony account", () => {
  it.each([
    ["text", "Slice Wallet Delegation", "Slice Wallet Delegation"],
    // `personal_sign` hands the provider the message's bytes.
    [
      "hex",
      { raw: stringToHex("Sign in to app") },
      stringToHex("Sign in to app")
    ]
  ] as const)(
    "signs a %s message as the envelope the Kernel account validates, with one ceremony",
    async (messageFormat, message, sourceMessage) => {
      const ceremony = createRootCeremonyWindow()
      const account = await createSliceWalletCeremonyKernelAccount({
        address: accountAddress,
        chainId: base.id,
        client: createAccountClient("0x01"),
        credential,
        window: ceremony.window
      })

      const signature = await account.signMessage({ message })

      // The passkey signs Kernel's PersonalSign of the message, never the
      // message hash itself, and the ceremony is shown the message.
      const typedData = kernelPersonalSign(message)
      expect(ceremony.requests).toEqual([
        {
          purpose: "typed_data",
          source: { message: sourceMessage, messageFormat, purpose: "message" },
          typedData
        }
      ])
      expect(hashTypedData(typedData)).not.toBe(hashMessage(message))
      // Kernel reads the validation type from the first byte: 0x00, the root.
      expect(signature).toBe(concat(["0x00", ceremonySignature]))
    }
  )

  it("shows the ceremony and wraps in the envelope the same decoded bytes", async () => {
    const ceremony = createRootCeremonyWindow()
    const account = await createSliceWalletCeremonyKernelAccount({
      address: accountAddress,
      chainId: base.id,
      client: createAccountClient("0x01"),
      credential,
      window: ceremony.window
    })

    // "Sign", its hex digits in capitals.
    await account.signMessage({ message: { raw: "0x5369676E" } })

    const typedData = kernelPersonalSign({ raw: hexToBytes("0x5369676e") })
    expect(ceremony.requests).toEqual([
      {
        purpose: "typed_data",
        source: {
          message: "0x5369676e",
          messageFormat: "hex",
          purpose: "message"
        },
        typedData
      }
    ])
    // What is signed is what the application's own hex always signed.
    expect(hashTypedData(typedData)).toBe(
      hashTypedData(kernelPersonalSign({ raw: "0x5369676E" }))
    )
  })

  it("refuses hex of an odd number of digits before any ceremony", async () => {
    const ceremony = createRootCeremonyWindow()
    const account = await createSliceWalletCeremonyKernelAccount({
      address: accountAddress,
      chainId: base.id,
      client: createAccountClient("0x01"),
      credential,
      window: ceremony.window
    })

    // Decoded, "\nhello"; joined to the envelope's prefix, other bytes.
    await expect(
      account.signMessage({ message: { raw: "0xa68656c6c6f" } })
    ).rejects.toThrow(
      "The message to sign must be hex with an even number of digits."
    )
    // `bytes` would be hashed as 0x0abc, `bytes4` as 0x12345670.
    for (const [data, id] of [
      ["0xabc", "0x12345678"],
      ["0x0abc", "0x1234567"]
    ] as const)
      await expect(
        account.signTypedData({
          domain: { chainId: base.id, name: "Notes" },
          message: { data, id },
          primaryType: "Note",
          types: {
            Note: [
              { name: "data", type: "bytes" },
              { name: "id", type: "bytes4" }
            ]
          }
        })
      ).rejects.toThrow(
        "Typed data bytes must have an even number of hex digits."
      )
    expect(ceremony.window.open).toHaveBeenCalledTimes(0)
    expect(ceremony.requests).toEqual([])

    // Nothing is left pending: the next request opens its ceremony.
    await account.signMessage({ message: { raw: "0x68656c6c6f" } })
    expect(ceremony.requests).toHaveLength(1)
  })

  it("wraps a message signature in the account's ERC-6492 deployment until it is deployed", async () => {
    const ceremony = createRootCeremonyWindow()
    // The local chain counts the contracts its manifest records as deployed:
    // seeding deploys them.
    const account = await createSliceWalletCeremonyKernelAccount({
      address: accountAddress,
      chainId: anvil.id,
      client: createAccountClient("0x", anvil),
      credential,
      window: ceremony.window
    })

    const signature = await account.signMessage({
      message: "Slice Wallet Delegation"
    })

    // The KernelFactory call that deploys the account, compressed through
    // the bootstrap factory, at its address on every chain, then the
    // envelope.
    const { factory, factoryData } =
      await account.getCounterfactualFactoryArgs()
    if (factoryData === undefined) {
      throw new Error("Expected the account's deployment.")
    }
    expect(factory).toBe(sliceWalletKernelAddresses.factory)
    expect(parseErc6492Signature(signature)).toEqual({
      address: "0x44c4910510C26E84670478d3538eCc1a810C3B7b",
      data: compressKernelErc6492BootstrapCalldata(factoryData),
      signature: concat(["0x00", ceremonySignature])
    })
    expect(ceremony.requests).toHaveLength(1)
  })

  it("forwards the broker, iframe mode, and document to the root signer", async () => {
    let onWindowMessage:
      | ((event: MessageEvent<SliceWalletProtocolValue>) => void)
      | null = null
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
          throw new Error("The ceremony channel is missing its message port.")
        }
        port.addEventListener(
          "message",
          (event: MessageEvent<SliceWalletProtocolValue>) => {
            const request = event.data as { nonce: Hex }
            port.postMessage({
              nonce: request.nonce,
              reason: "capability_unsupported",
              type: "slice-wallet:popup-required",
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
    const open = mock(() => null)
    const window = Object.assign(Object.create(null) as Window, {
      addEventListener: ((type: string, listener: EventListener) => {
        if (type === "message") {
          onWindowMessage = listener as (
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
      open,
      removeEventListener: mock(() => undefined)
    })
    const broker = createSliceWalletCeremonyBroker()
    const client = createPublicClient({
      chain: base,
      transport: custom({
        request: async ({ method }) => {
          throw new Error(`Unexpected RPC request: ${method}`)
        }
      })
    })
    const account = await createSliceWalletCeremonyKernelAccount({
      address: accountAddress,
      ceremonyBroker: broker,
      ceremonyMode: "iframe",
      chainId: base.id,
      client,
      credential,
      document,
      window
    })

    const signature = account.signMessage({ message: "Forward parameters" })
    queueMicrotask(() =>
      onWindowMessage?.(
        Object.assign(
          Object.create(null) as MessageEvent<SliceWalletProtocolValue>,
          {
            data: {
              type: "slice-wallet:ceremony-ready",
              version: 1
            },
            origin: "https://id.slice.so",
            source
          }
        )
      )
    )
    await waitForPendingCeremony(broker)

    expect(iframe.src).toContain("/dialog/root")
    expect(open).toHaveBeenCalledTimes(0)
    expect(broker.getPending()).toMatchObject({
      kind: "root_sign",
      reason: "capability_unsupported"
    })

    broker.cancel()
    await expect(signature).rejects.toThrow("cancelled")
  })
})
