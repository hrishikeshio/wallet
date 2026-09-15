import {
  type Address,
  erc20Abi,
  getAddress,
  type Hex,
  isAddress,
  isHex,
  multicall3Abi,
  type PublicClient
} from "viem"
import { getSliceWalletChainPolicy } from "./protocol/chains"
import {
  parseSliceWalletTokenName,
  parseSliceWalletTokenSymbol
} from "./tokenMetadata"
import type {
  SliceWalletAsset,
  SliceWalletAssetBalance,
  SliceWalletAssetKey,
  SliceWalletAssetReadField,
  SliceWalletErc20Asset,
  SliceWalletErc20Metadata
} from "./types"

const maximumContractReadsPerBatch = 64

const chunks = <Value>(values: readonly Value[], size: number) => {
  const result: Value[][] = []
  for (let index = 0; index < values.length; index += size) {
    result.push(values.slice(index, index + size))
  }
  return result
}

const assertChainId = (chainId: number) => {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new Error("Wallet asset chain IDs must be positive integers.")
  }
}

const normalizeAsset = (asset: SliceWalletAsset): SliceWalletAsset => {
  assertChainId(asset.chainId)
  if (asset.type === "native") return asset
  if (!isAddress(asset.address, { strict: false })) {
    throw new Error(`Wallet asset address ${asset.address} is invalid.`)
  }
  return {
    ...asset,
    address: getAddress(asset.address.toLowerCase())
  }
}

export const getSliceWalletAssetKey = (
  asset: SliceWalletAsset
): SliceWalletAssetKey => {
  const normalized = normalizeAsset(asset)
  return normalized.type === "native"
    ? `eip155:${normalized.chainId}/native`
    : `eip155:${normalized.chainId}/erc20:${normalized.address.toLowerCase() as Address}`
}

const normalizeAssets = <Asset extends SliceWalletAsset>(
  assets: readonly Asset[],
  chainId: number
) => {
  assertChainId(chainId)
  const unique = new Map<SliceWalletAssetKey, Asset>()
  for (const input of assets) {
    const asset = normalizeAsset(input) as Asset
    if (asset.chainId !== chainId) {
      throw new Error(
        `Wallet asset ${getSliceWalletAssetKey(asset)} does not belong to chain ${chainId}.`
      )
    }
    unique.set(getSliceWalletAssetKey(asset), asset)
  }
  return [...unique.values()]
}

const unavailable = <Value>(
  code: "contract_not_found" | "invalid_metadata" | "read_failed",
  message: string
): SliceWalletAssetReadField<Value> => ({
  error: { code, message },
  status: "unavailable"
})

const failureMessage = (error: Error | undefined, fallback: string) =>
  error?.message || fallback

type AssetReadClient = Pick<PublicClient, "chain" | "getCode" | "multicall">

const assertClientChain = (client: AssetReadClient, chainId: number) => {
  if (client.chain?.id !== chainId) {
    throw new Error(
      `Wallet asset reader is not configured for chain ${chainId}.`
    )
  }
}

type BalanceDescriptor = {
  asset: SliceWalletAsset
  contract:
    | {
        abi: typeof erc20Abi
        address: Address
        args: readonly [Address]
        functionName: "balanceOf"
      }
    | {
        abi: typeof multicall3Abi
        address: Address
        args: readonly [Address]
        functionName: "getEthBalance"
      }
  key: SliceWalletAssetKey
}

export const loadSliceWalletAssetBalances = async ({
  account,
  assets: inputAssets,
  chainId,
  client
}: {
  account: Address
  assets: readonly SliceWalletAsset[]
  chainId: number
  client: AssetReadClient
}): Promise<readonly SliceWalletAssetBalance[]> => {
  if (!isAddress(account, { strict: false })) {
    throw new Error(`Wallet account address ${account} is invalid.`)
  }
  assertClientChain(client, chainId)
  const normalizedAccount = getAddress(account.toLowerCase())
  const assets = normalizeAssets(inputAssets, chainId)
  const multicallAddress =
    getSliceWalletChainPolicy(chainId).chain.contracts?.multicall3?.address
  if (multicallAddress === undefined) {
    throw new Error(`Wallet asset reads are unavailable on chain ${chainId}.`)
  }
  const descriptors: BalanceDescriptor[] = assets.map((asset) => ({
    asset,
    contract:
      asset.type === "native"
        ? {
            abi: multicall3Abi,
            address: multicallAddress,
            args: [normalizedAccount],
            functionName: "getEthBalance"
          }
        : {
            abi: erc20Abi,
            address: asset.address,
            args: [normalizedAccount],
            functionName: "balanceOf"
          },
    key: getSliceWalletAssetKey(asset)
  }))
  const balances = new Map<
    SliceWalletAssetKey,
    SliceWalletAssetReadField<string>
  >()

  for (const batch of chunks(descriptors, maximumContractReadsPerBatch)) {
    try {
      const results = await client.multicall({
        allowFailure: true,
        batchSize: 0,
        contracts: batch.map(({ contract }) => contract)
      })
      batch.forEach(({ key }, index) => {
        const result = results[index]
        balances.set(
          key,
          result?.status === "success" && typeof result.result === "bigint"
            ? { status: "available", value: result.result.toString() }
            : unavailable(
                "read_failed",
                failureMessage(
                  result?.status === "failure" ? result.error : undefined,
                  "Wallet asset balance returned an invalid response."
                )
              )
        )
      })
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : "Wallet asset balance batch failed."
      for (const { key } of batch) {
        balances.set(key, unavailable("read_failed", message))
      }
    }
  }

  return descriptors.map(({ asset, key }) => ({
    asset,
    balance:
      balances.get(key) ??
      unavailable("read_failed", "Wallet asset balance result is missing.")
  }))
}

type MetadataKind = "decimals" | "name" | "symbol"

type MetadataDescriptor = {
  asset: SliceWalletErc20Asset
  contract: {
    abi: typeof erc20Abi
    address: Address
    functionName: MetadataKind
  }
  key: SliceWalletAssetKey
  kind: MetadataKind
}

type MetadataFields = Pick<
  SliceWalletErc20Metadata,
  "code" | "decimals" | "name" | "symbol"
>

const unavailableMetadata = (
  code: "contract_not_found" | "read_failed",
  message: string
): MetadataFields => ({
  code: unavailable(code, message),
  decimals: unavailable(code, message),
  name: unavailable(code, message),
  symbol: unavailable(code, message)
})

export const loadSliceWalletErc20Metadata = async ({
  assets: inputAssets,
  chainId,
  client
}: {
  assets: readonly SliceWalletErc20Asset[]
  chainId: number
  client: AssetReadClient
}): Promise<readonly SliceWalletErc20Metadata[]> => {
  assertClientChain(client, chainId)
  const assets = normalizeAssets(inputAssets, chainId)
  // Resolve code in bounded groups before calling token methods. This keeps an
  // EOA or undeployed address distinct from a token with one failing field.
  const metadata = new Map<SliceWalletAssetKey, MetadataFields>()
  for (const batch of chunks(assets, maximumContractReadsPerBatch)) {
    await Promise.all(
      batch.map(async (asset) => {
        const key = getSliceWalletAssetKey(asset)
        try {
          const code = await client.getCode({ address: asset.address })
          if (code === undefined || code === "0x") {
            metadata.set(
              key,
              unavailableMetadata(
                "contract_not_found",
                "The token address has no deployed contract code."
              )
            )
          } else if (!isHex(code, { strict: true })) {
            metadata.set(
              key,
              unavailableMetadata(
                "read_failed",
                "The token contract code response is invalid."
              )
            )
          } else {
            metadata.set(key, {
              code: { status: "available", value: code as Hex },
              decimals: unavailable(
                "read_failed",
                "Token decimals have not been read."
              ),
              name: unavailable("read_failed", "Token name has not been read."),
              symbol: unavailable(
                "read_failed",
                "Token symbol has not been read."
              )
            })
          }
        } catch (error) {
          metadata.set(
            key,
            unavailableMetadata(
              "read_failed",
              error instanceof Error
                ? error.message
                : "Token contract code read failed."
            )
          )
        }
      })
    )
  }

  const descriptors: MetadataDescriptor[] = assets.flatMap((asset) => {
    const key = getSliceWalletAssetKey(asset)
    if (metadata.get(key)?.code.status !== "available") return []
    return (["decimals", "name", "symbol"] as const).map((kind) => ({
      asset,
      contract: {
        abi: erc20Abi,
        address: asset.address,
        functionName: kind
      },
      key,
      kind
    }))
  })

  for (const batch of chunks(descriptors, maximumContractReadsPerBatch)) {
    try {
      const results = await client.multicall({
        allowFailure: true,
        batchSize: 0,
        contracts: batch.map(({ contract }) => contract)
      })
      batch.forEach(({ key, kind }, index) => {
        const fields = metadata.get(key)
        if (fields === undefined) return
        const result = results[index]
        if (result?.status === "failure") {
          fields[kind] = unavailable(
            "read_failed",
            failureMessage(
              result.error,
              `Token ${kind} is temporarily unavailable.`
            )
          )
          return
        }
        if (result?.status !== "success") {
          fields[kind] = unavailable(
            "read_failed",
            `Token ${kind} returned an invalid response.`
          )
          return
        }
        if (kind === "decimals") {
          fields.decimals =
            typeof result.result === "number" &&
            Number.isInteger(result.result) &&
            result.result >= 0 &&
            result.result <= 255
              ? { status: "available", value: result.result }
              : unavailable(
                  "invalid_metadata",
                  "Token decimals must be an integer from 0 to 255."
                )
          return
        }
        if (typeof result.result !== "string") {
          fields[kind] = unavailable(
            "invalid_metadata",
            `Token ${kind} is not valid text.`
          )
          return
        }
        const value =
          kind === "name"
            ? parseSliceWalletTokenName(result.result)
            : parseSliceWalletTokenSymbol(result.result)
        fields[kind] =
          value === null
            ? unavailable(
                "invalid_metadata",
                `Token ${kind} is empty or unsafe to display.`
              )
            : { status: "available", value }
      })
    } catch (error) {
      const message =
        error instanceof Error ? error.message : "Token metadata batch failed."
      for (const { key, kind } of batch) {
        const fields = metadata.get(key)
        if (fields !== undefined) {
          fields[kind] = unavailable("read_failed", message)
        }
      }
    }
  }

  return assets.map((asset) => {
    const key = getSliceWalletAssetKey(asset)
    const fields =
      metadata.get(key) ??
      unavailableMetadata("read_failed", "Token metadata result is missing.")
    return { asset, ...fields }
  })
}
