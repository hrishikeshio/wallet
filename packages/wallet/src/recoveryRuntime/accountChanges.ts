import { getSliceServiceOrigin } from "@slicekit/wallet/service-origins"
import { type Address, type Hex, isAddressEqual } from "viem"
import type { SliceWalletProtocolValue } from "../protocol/index"
import { parseSliceWalletStoredAccountChanges } from "../rotation/candidates"

const isRecord = (
  value: SliceWalletProtocolValue
): value is { readonly [key: string]: SliceWalletProtocolValue } =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/**
 * Reads an account's signed changes with an existing guardian ERC-8128 session.
 * The registry checks current onchain membership; no extra wallet message is used.
 */
export const readSliceWalletGuardianAccountChanges = async ({
  account,
  chainId,
  permissionId,
  signedFetch
}: {
  account: Address
  chainId: number
  permissionId: Hex
  signedFetch: (request: Request) => Promise<Response>
}) => {
  const items: ReturnType<typeof parseSliceWalletStoredAccountChanges> = []
  const seen = new Set<string>()
  let cursor: string | undefined
  // The registry bounds an account to 512 operations, in pages of at most 50.
  for (let page = 0; page < 11; page++) {
    const response = await signedFetch(
      new Request(
        new URL(
          "/v1/registry/account-changes/recovery-list",
          getSliceServiceOrigin("registry")
        ),
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            accountAddress: account,
            chainId,
            permissionId,
            limit: 50,
            ...(cursor === undefined ? {} : { cursor })
          })
        }
      )
    )
    if (!response.ok)
      throw new Error(
        `Guardian account changes could not be read (${response.status}).`
      )
    const result = (await response.json()) as SliceWalletProtocolValue
    if (
      !isRecord(result) ||
      !Array.isArray(result.items) ||
      !(result.cursor === null || typeof result.cursor === "string")
    )
      throw new Error("Guardian account changes returned an invalid page.")
    const rows = parseSliceWalletStoredAccountChanges(result.items)
    if (
      rows.length > 50 ||
      rows.some(
        ({ userOperation }) => !isAddressEqual(userOperation.sender, account)
      )
    )
      throw new Error(
        "Guardian account changes returned another account or an oversized page."
      )
    items.push(...rows)
    if (items.length > 512)
      throw new Error("Guardian account changes exceed the registry limit.")
    if (result.cursor === null) return items
    if (result.cursor.length > 128 || seen.has(result.cursor))
      throw new Error("Guardian account changes returned an invalid cursor.")
    seen.add(result.cursor)
    cursor = result.cursor
  }
  throw new Error("Guardian account changes exceed the registry page limit.")
}
