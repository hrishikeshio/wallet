import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { sliceWalletSupportedChainIds } from "../protocol/chains"
import type { SliceWalletParameters } from "../types"
import { resolveCanonicalSliceWalletConfig } from "./canonicalConfig"

/**
 * Whether the manifests admit the production chains: not until the root
 * validator the SDK installs is deployed there. The tests of production
 * chains' transports run once they are.
 */
const productionAdmitted = sliceWalletSupportedChainIds.includes(8453)

const serviceOriginsHook = Symbol.for("slice.serviceOrigins")

describe("canonical Slice Wallet config", () => {
  // Anvil runs only against Slice's local services: a source build that the
  // harness points at a loopback Slice ID.
  beforeEach(() => {
    Reflect.set(globalThis, serviceOriginsHook, {
      id: "https://localhost:3003"
    })
  })
  afterEach(() => {
    Reflect.deleteProperty(globalThis, serviceOriginsHook)
  })

  const localParameters = {
    chainIds: [31_337],
    defaultChainId: 31_337,
    transports: {
      31337: {
        bundlerUrl: "http://localhost:3001/api/bundler",
        rpcUrl: "http://127.0.0.1:8545"
      }
    }
  } as const satisfies SliceWalletParameters

  test.skipIf(productionAdmitted)(
    "refuses every production chain while none is admitted, its default Base included",
    () => {
      expect(() => resolveCanonicalSliceWalletConfig()).toThrow(
        "Slice Wallet chain 8453 is not provisioned."
      )
      for (const chainId of [1, 10, 42161])
        expect(() =>
          resolveCanonicalSliceWalletConfig({
            chainIds: [chainId],
            defaultChainId: chainId
          })
        ).toThrow(`Slice Wallet chain ${chainId} is not provisioned.`)
    }
  )

  test.skipIf(!productionAdmitted)(
    "defaults to Base, with the other admitted chains after it",
    () => {
      const config = resolveCanonicalSliceWalletConfig()

      expect(
        config.chains.map(({ bundlerUrl, chain, paymasterUrl, rpcUrl }) => ({
          bundlerUrl,
          chainId: chain.id,
          ...(paymasterUrl === undefined ? {} : { paymasterUrl }),
          rpcUrl
        }))
      ).toEqual([
        {
          bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/8453/bundler",
          chainId: 8453,
          paymasterUrl:
            "https://id-registry.slice.so/v1/wallet-rpc/8453/paymaster",
          rpcUrl: "https://mainnet.base.org"
        },
        {
          bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/1/bundler",
          chainId: 1,
          paymasterUrl:
            "https://id-registry.slice.so/v1/wallet-rpc/1/paymaster",
          rpcUrl: "https://eth.merkle.io"
        },
        {
          bundlerUrl: "https://id-registry.slice.so/v1/wallet-rpc/10/bundler",
          chainId: 10,
          paymasterUrl:
            "https://id-registry.slice.so/v1/wallet-rpc/10/paymaster",
          rpcUrl: "https://mainnet.optimism.io"
        },
        {
          bundlerUrl:
            "https://id-registry.slice.so/v1/wallet-rpc/42161/bundler",
          chainId: 42161,
          paymasterUrl:
            "https://id-registry.slice.so/v1/wallet-rpc/42161/paymaster",
          rpcUrl: "https://arb1.arbitrum.io/rpc"
        }
      ])
      expect(config.defaultChainId).toBe(8453)
      expect(config.requireAdmittedChain).toBe(true)
    }
  )

  test.skipIf(!productionAdmitted)(
    "names Slice ID's paymaster on every chain it sponsors, Ethereum included",
    () => {
      expect(
        resolveCanonicalSliceWalletConfig({
          chainIds: [1, 10, 8453, 42161]
        }).chains.map(({ chain, paymasterUrl }) => [chain.id, paymasterUrl])
      ).toEqual([
        [1, "https://id-registry.slice.so/v1/wallet-rpc/1/paymaster"],
        [10, "https://id-registry.slice.so/v1/wallet-rpc/10/paymaster"],
        [8453, "https://id-registry.slice.so/v1/wallet-rpc/8453/paymaster"],
        [42161, "https://id-registry.slice.so/v1/wallet-rpc/42161/paymaster"]
      ])
    }
  )

  test("rejects unsupported chains and security-metadata overrides", () => {
    expect(() =>
      resolveCanonicalSliceWalletConfig({ chainIds: [137] })
    ).toThrow("not provisioned")
    expect(() =>
      resolveCanonicalSliceWalletConfig({
        chainIds: [8453],
        defaultChainId: 10
      })
    ).toThrow("default Slice Wallet chain must be configured")
    expect(() =>
      resolveCanonicalSliceWalletConfig({
        idOrigin: "https://evil.example"
      } as SliceWalletParameters)
    ).toThrow("unknown field")
  })

  test.skipIf(!productionAdmitted)(
    "keeps the listed order and refuses a chain that is not admitted, wherever it is listed",
    () => {
      expect(
        resolveCanonicalSliceWalletConfig({ chainIds: [10, 1] }).chains.map(
          ({ chain }) => chain.id
        )
      ).toEqual([10, 1])
      expect(() =>
        resolveCanonicalSliceWalletConfig({ chainIds: [10, 137] })
      ).toThrow("Slice Wallet chain 137 is not provisioned.")
    }
  )

  test("reports an empty chain policy separately from duplicate chains", () => {
    expect(() => resolveCanonicalSliceWalletConfig({ chainIds: [] })).toThrow(
      "requires at least one supported chain"
    )
    expect(() =>
      resolveCanonicalSliceWalletConfig({ chainIds: [31_337, 31_337] })
    ).toThrow("requires unique supported chains")
  })

  test("accepts only supported ceremony modes", () => {
    expect(
      resolveCanonicalSliceWalletConfig({
        ...localParameters,
        ceremonyMode: "iframe"
      }).ceremonyMode
    ).toBe("iframe")
    const invalidConfig: SliceWalletParameters = {}
    Reflect.set(invalidConfig, "ceremonyMode", "embedded")
    expect(() => resolveCanonicalSliceWalletConfig(invalidConfig)).toThrow(
      "ceremonyMode is invalid"
    )
  })

  test("preserves app branding independently of wallet security configuration", () => {
    expect(
      resolveCanonicalSliceWalletConfig({
        ...localParameters,
        appLogo: "/brand.svg"
      }).appLogo
    ).toBe("/brand.svg")
    const invalid = { ...localParameters }
    Reflect.set(invalid, "appLogo", 42)
    expect(() => resolveCanonicalSliceWalletConfig(invalid)).toThrow(
      "appLogo must be a URL string"
    )
  })

  test("applies only valid transport URL overrides", () => {
    const config = resolveCanonicalSliceWalletConfig({
      ...localParameters,
      transports: {
        31337: {
          bundlerUrl: "http://localhost:4337/rpc",
          rpcUrl: "http://127.0.0.1:8546"
        }
      }
    })

    expect(config.chains[0]).toMatchObject({
      bundlerUrl: "http://localhost:4337/rpc",
      rpcUrl: "http://127.0.0.1:8546/"
    })
    expect(() =>
      resolveCanonicalSliceWalletConfig({
        ...localParameters,
        transports: {
          31337: {
            paymasterUrl: "https://paymaster.example"
          }
        }
      } as SliceWalletParameters)
    ).toThrow("only rpcUrl and bundlerUrl")
    expect(() =>
      resolveCanonicalSliceWalletConfig({
        ...localParameters,
        transports: {
          31337: {
            bundlerUrl: "http://localhost:4337",
            rpcUrl: "javascript:alert(1)"
          }
        }
      })
    ).toThrow("RPC URL is not permitted")
  })

  test("allows Anvil only against Slice's local services, with loopback transports", () => {
    const config = resolveCanonicalSliceWalletConfig(localParameters)

    expect(config.requireAdmittedChain).toBe(false)
    expect(config.chains[0]?.chain.id).toBe(31_337)
    expect(() =>
      resolveCanonicalSliceWalletConfig({
        chainIds: [31_337, 8453],
        transports: {
          31337: {
            bundlerUrl: "http://localhost:3001/api/bundler",
            rpcUrl: "http://localhost:8545"
          }
        }
      })
    ).toThrow("cannot be mixed")
  })

  test("rejects Anvil against Slice's hosted services", () => {
    Reflect.deleteProperty(globalThis, serviceOriginsHook)
    expect(() => resolveCanonicalSliceWalletConfig(localParameters)).toThrow(
      "The Anvil Slice Wallet chain runs only against Slice's local services."
    )
    for (const id of [
      "https://localhost.evil.example:3003",
      "https://192.168.1.10:3003"
    ]) {
      Reflect.set(globalThis, serviceOriginsHook, { id })
      expect(() => resolveCanonicalSliceWalletConfig(localParameters)).toThrow(
        "runs only against Slice's local services"
      )
    }
  })

  test("keeps the Anvil transport boundary against Slice's local services", () => {
    for (const id of ["http://localhost:3003", "https://127.0.0.1:3443"]) {
      Reflect.set(globalThis, serviceOriginsHook, { id })
      expect(
        resolveCanonicalSliceWalletConfig(localParameters).chains[0]?.chain.id
      ).toBe(31_337)
    }
    const config = resolveCanonicalSliceWalletConfig(localParameters)
    expect(config.chains[0]?.bundlerUrl).toBe(
      localParameters.transports[31337].bundlerUrl
    )
    expect(() =>
      resolveCanonicalSliceWalletConfig({
        ...localParameters,
        transports: {
          31337: {
            ...localParameters.transports[31337],
            rpcUrl: "https://rpc.example"
          }
        }
      })
    ).toThrow("requires loopback transports")
  })

  test("sends Anvil's operations to Slice ID's bundler on the local registry unless the app names one", () => {
    Reflect.set(globalThis, serviceOriginsHook, {
      id: "https://localhost:3003",
      registry: "http://localhost:3004"
    })
    const { bundlerUrl: _bundlerUrl, ...rpcOnly } =
      localParameters.transports[31337]
    expect(
      resolveCanonicalSliceWalletConfig({
        ...localParameters,
        transports: { 31337: rpcOnly }
      }).chains[0]?.bundlerUrl
    ).toBe("http://localhost:3004/v1/wallet-rpc/31337/bundler")
    expect(() =>
      resolveCanonicalSliceWalletConfig({
        ...localParameters,
        transports: { 31337: { bundlerUrl: "http://localhost:4337" } }
      })
    ).toThrow("requires an explicit loopback RPC")
  })
})
