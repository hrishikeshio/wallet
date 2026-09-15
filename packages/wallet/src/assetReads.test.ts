import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  erc20Abi,
  type Hex,
  multicall3Abi
} from "viem"
import { base } from "viem/chains"
import {
  getSliceWalletAssetKey,
  loadSliceWalletAssetBalances,
  loadSliceWalletErc20Metadata
} from "./assetReads"
import type { SliceWalletErc20Asset } from "./types"

const account = "0x1000000000000000000000000000000000000001"
const tokenA = "0x2000000000000000000000000000000000000002"
const tokenB = "0x3000000000000000000000000000000000000003"
const tokenC = "0x4000000000000000000000000000000000000004"

type TokenFixture = {
  balance: bigint
  code?: Hex
  decimals: number
  failedReads?: readonly ("balanceOf" | "decimals" | "name" | "symbol")[]
  name: string
  symbol: string
}

const createFixtureClient = ({
  nativeBalance = 0n,
  tokens
}: {
  nativeBalance?: bigint
  tokens: ReadonlyMap<string, TokenFixture>
}) => {
  const aggregateSizes: number[] = []
  const client = createPublicClient({
    chain: base,
    transport: custom({
      async request({ method, params }) {
        if (method === "eth_getCode") {
          const [address] = params as readonly [Address, string]
          return tokens.get(address.toLowerCase())?.code ?? "0x01"
        }
        if (method !== "eth_call") {
          throw new Error(`Unexpected RPC request: ${method}`)
        }
        const [call] = params as readonly [{ data: Hex; to: Address }, string]
        const aggregate = decodeFunctionData({
          abi: multicall3Abi,
          data: call.data
        })
        if (aggregate.functionName !== "aggregate3") {
          throw new Error("Expected a Multicall3 aggregate3 read.")
        }
        aggregateSizes.push(aggregate.args[0].length)
        const result = aggregate.args[0].map((innerCall) => {
          if (
            innerCall.target.toLowerCase() ===
            base.contracts.multicall3.address.toLowerCase()
          ) {
            const nativeRead = decodeFunctionData({
              abi: multicall3Abi,
              data: innerCall.callData
            })
            if (nativeRead.functionName !== "getEthBalance") {
              throw new Error("Expected a native balance read.")
            }
            return {
              returnData: encodeFunctionResult({
                abi: multicall3Abi,
                functionName: "getEthBalance",
                result: nativeBalance
              }),
              success: true
            }
          }
          const tokenRead = decodeFunctionData({
            abi: erc20Abi,
            data: innerCall.callData
          })
          if (
            tokenRead.functionName !== "balanceOf" &&
            tokenRead.functionName !== "decimals" &&
            tokenRead.functionName !== "name" &&
            tokenRead.functionName !== "symbol"
          ) {
            throw new Error(`Unexpected token read: ${tokenRead.functionName}`)
          }
          const fixture = tokens.get(innerCall.target.toLowerCase())
          if (
            fixture === undefined ||
            fixture.failedReads?.includes(tokenRead.functionName)
          ) {
            return { returnData: "0x" as const, success: false }
          }
          if (tokenRead.functionName === "balanceOf") {
            return {
              returnData: encodeFunctionResult({
                abi: erc20Abi,
                functionName: "balanceOf",
                result: fixture.balance
              }),
              success: true
            }
          }
          if (tokenRead.functionName === "decimals") {
            return {
              returnData: encodeFunctionResult({
                abi: erc20Abi,
                functionName: "decimals",
                result: fixture.decimals
              }),
              success: true
            }
          }
          if (tokenRead.functionName === "name") {
            return {
              returnData: encodeFunctionResult({
                abi: erc20Abi,
                functionName: "name",
                result: fixture.name
              }),
              success: true
            }
          }
          if (tokenRead.functionName === "symbol") {
            return {
              returnData: encodeFunctionResult({
                abi: erc20Abi,
                functionName: "symbol",
                result: fixture.symbol
              }),
              success: true
            }
          }
          throw new Error("Token read was not handled.")
        })
        return encodeFunctionResult({
          abi: multicall3Abi,
          functionName: "aggregate3",
          result
        })
      }
    })
  })
  return { aggregateSizes, client }
}

const fixture = (
  value: Partial<TokenFixture> & Pick<TokenFixture, "balance" | "decimals">
): TokenFixture => ({
  code: "0x01",
  name: "Example Token",
  symbol: "TOKEN",
  ...value
})

const erc20 = (address: Address): SliceWalletErc20Asset => ({
  address,
  chainId: base.id,
  type: "erc20"
})

describe("wallet asset identity", () => {
  test("distinguishes native assets, token contracts, and chains", () => {
    expect(getSliceWalletAssetKey({ chainId: base.id, type: "native" })).toBe(
      "eip155:8453/native"
    )
    expect(getSliceWalletAssetKey(erc20(tokenA))).toBe(
      `eip155:8453/erc20:${tokenA}`
    )
    expect(
      getSliceWalletAssetKey({ address: tokenA, chainId: 1, type: "erc20" })
    ).toBe(`eip155:1/erc20:${tokenA}`)
  })
})

describe("wallet asset balances", () => {
  test("keeps same-symbol token contracts separate with raw balances", async () => {
    const { client } = createFixtureClient({
      nativeBalance: 1_000_000_000_000_000_001n,
      tokens: new Map([
        [
          tokenA.toLowerCase(),
          fixture({ balance: 12_345_678n, decimals: 6, symbol: "USD" })
        ],
        [
          tokenB.toLowerCase(),
          fixture({
            balance: 9_999_999_999_999_999_999n,
            decimals: 18,
            symbol: "USD"
          })
        ]
      ])
    })

    const balances = await loadSliceWalletAssetBalances({
      account,
      assets: [
        { chainId: base.id, type: "native" },
        erc20(tokenA),
        erc20(tokenB)
      ],
      chainId: base.id,
      client
    })

    expect(balances.map(({ asset }) => getSliceWalletAssetKey(asset))).toEqual([
      "eip155:8453/native",
      `eip155:8453/erc20:${tokenA}`,
      `eip155:8453/erc20:${tokenB}`
    ])
    expect(balances.map(({ balance }) => balance)).toEqual([
      { status: "available", value: "1000000000000000001" },
      { status: "available", value: "12345678" },
      { status: "available", value: "9999999999999999999" }
    ])
  })

  test("keeps successful balances when an independent token read fails", async () => {
    const { client } = createFixtureClient({
      nativeBalance: 42n,
      tokens: new Map([
        [tokenA.toLowerCase(), fixture({ balance: 0n, decimals: 0 })],
        [
          tokenB.toLowerCase(),
          fixture({ balance: 7n, decimals: 6, failedReads: ["balanceOf"] })
        ]
      ])
    })

    const balances = await loadSliceWalletAssetBalances({
      account,
      assets: [
        { chainId: base.id, type: "native" },
        erc20(tokenA),
        erc20(tokenB)
      ],
      chainId: base.id,
      client
    })

    expect(balances[0]?.balance).toEqual({
      status: "available",
      value: "42"
    })
    expect(balances[1]?.balance).toEqual({
      status: "available",
      value: "0"
    })
    expect(balances[2]?.balance).toMatchObject({
      error: { code: "read_failed" },
      status: "unavailable"
    })
  })

  test("bounds repeated balance reads to 64 contracts per multicall", async () => {
    const tokens = new Map<string, TokenFixture>()
    const assets = Array.from({ length: 65 }, (_, index) => {
      const address =
        `0x${(index + 1).toString(16).padStart(40, "0")}` as Address
      tokens.set(
        address.toLowerCase(),
        fixture({ balance: BigInt(index), decimals: 18 })
      )
      return erc20(address)
    })
    const { aggregateSizes, client } = createFixtureClient({ tokens })

    const balances = await loadSliceWalletAssetBalances({
      account,
      assets,
      chainId: base.id,
      client
    })

    expect(balances).toHaveLength(65)
    expect(aggregateSizes).toEqual([64, 1])
  })
})

describe("ERC-20 metadata", () => {
  test("validates 0, 6, and 18 decimals without symbol collisions", async () => {
    const { client } = createFixtureClient({
      tokens: new Map([
        [
          tokenA.toLowerCase(),
          fixture({
            balance: 1n,
            decimals: 0,
            name: "Whole Token",
            symbol: "USD"
          })
        ],
        [
          tokenB.toLowerCase(),
          fixture({
            balance: 2n,
            decimals: 6,
            name: "Six Token",
            symbol: "USD"
          })
        ],
        [
          tokenC.toLowerCase(),
          fixture({
            balance: 3n,
            decimals: 18,
            name: "Eighteen Token",
            symbol: "ETH"
          })
        ]
      ])
    })

    const metadata = await loadSliceWalletErc20Metadata({
      assets: [erc20(tokenA), erc20(tokenB), erc20(tokenC)],
      chainId: base.id,
      client
    })

    expect(metadata.map(({ decimals }) => decimals)).toEqual([
      { status: "available", value: 0 },
      { status: "available", value: 6 },
      { status: "available", value: 18 }
    ])
    expect(
      metadata.slice(0, 2).map(({ asset, symbol }) => ({
        key: getSliceWalletAssetKey(asset),
        symbol
      }))
    ).toEqual([
      {
        key: `eip155:8453/erc20:${tokenA}`,
        symbol: { status: "available", value: "USD" }
      },
      {
        key: `eip155:8453/erc20:${tokenB}`,
        symbol: { status: "available", value: "USD" }
      }
    ])
  })

  test("rejects empty code and invalid fields without hiding valid metadata", async () => {
    const { client } = createFixtureClient({
      tokens: new Map([
        [
          tokenA.toLowerCase(),
          fixture({ balance: 1n, code: "0x", decimals: 6 })
        ],
        [
          tokenB.toLowerCase(),
          fixture({
            balance: 2n,
            decimals: 6,
            name: "Unsafe\u202eName",
            symbol: "USD C"
          })
        ],
        [
          tokenC.toLowerCase(),
          fixture({
            balance: 3n,
            decimals: 18,
            failedReads: ["decimals"],
            name: "Valid Token",
            symbol: "VALID"
          })
        ]
      ])
    })

    const metadata = await loadSliceWalletErc20Metadata({
      assets: [erc20(tokenA), erc20(tokenB), erc20(tokenC)],
      chainId: base.id,
      client
    })

    expect(metadata[0]).toMatchObject({
      code: {
        error: { code: "contract_not_found" },
        status: "unavailable"
      },
      decimals: { status: "unavailable" },
      name: { status: "unavailable" },
      symbol: { status: "unavailable" }
    })
    expect(metadata[1]).toMatchObject({
      code: { status: "available", value: "0x01" },
      decimals: { status: "available", value: 6 },
      name: {
        error: { code: "invalid_metadata" },
        status: "unavailable"
      },
      symbol: {
        error: { code: "invalid_metadata" },
        status: "unavailable"
      }
    })
    expect(metadata[2]).toMatchObject({
      decimals: { error: { code: "read_failed" }, status: "unavailable" },
      name: { status: "available", value: "Valid Token" },
      symbol: { status: "available", value: "VALID" }
    })
  })

  test("rejects invisible and layout-changing Unicode in token names", async () => {
    const unsafeNames = [
      "Control\u0001Name",
      "Arabic\u061cMark",
      "Right-to-left\u200fMark",
      "Zero\u200bWidth",
      "Line\u2028Separator",
      "Paragraph\u2029Separator"
    ]
    const tokens = new Map<string, TokenFixture>()
    const assets = unsafeNames.map((name, index) => {
      const address =
        `0x${(index + 201).toString(16).padStart(40, "0")}` as Address
      tokens.set(
        address.toLowerCase(),
        fixture({ balance: 0n, decimals: 6, name, symbol: "SAFE" })
      )
      return erc20(address)
    })
    const visibleUnicodeAddress = "0x0000000000000000000000000000000000000207"
    tokens.set(
      visibleUnicodeAddress.toLowerCase(),
      fixture({
        balance: 0n,
        decimals: 6,
        name: "ユーロ・コイン",
        symbol: "EUR"
      })
    )
    assets.push(erc20(visibleUnicodeAddress))
    const { client } = createFixtureClient({ tokens })

    const metadata = await loadSliceWalletErc20Metadata({
      assets,
      chainId: base.id,
      client
    })

    for (const result of metadata.slice(0, unsafeNames.length)) {
      expect(result).toMatchObject({
        code: { status: "available", value: "0x01" },
        decimals: { status: "available", value: 6 },
        name: {
          error: { code: "invalid_metadata" },
          status: "unavailable"
        },
        symbol: { status: "available", value: "SAFE" }
      })
    }
    expect(metadata.at(-1)).toMatchObject({
      name: { status: "available", value: "ユーロ・コイン" },
      symbol: { status: "available", value: "EUR" }
    })
  })

  test("bounds mapped metadata reads while preserving every token", async () => {
    const tokens = new Map<string, TokenFixture>()
    const assets = Array.from({ length: 22 }, (_, index) => {
      const address =
        `0x${(index + 101).toString(16).padStart(40, "0")}` as Address
      tokens.set(
        address.toLowerCase(),
        fixture({ balance: 0n, decimals: index % 19 })
      )
      return erc20(address)
    })
    const { aggregateSizes, client } = createFixtureClient({ tokens })

    const metadata = await loadSliceWalletErc20Metadata({
      assets,
      chainId: base.id,
      client
    })

    expect(metadata).toHaveLength(22)
    expect(metadata.every(({ code }) => code.status === "available")).toBe(true)
    expect(aggregateSizes).toEqual([64, 2])
  })
})
