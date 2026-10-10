import { expect, test } from "bun:test"
import { readSliceWalletGuardianAccountChanges } from "./accountChanges"

const account = "0x1000000000000000000000000000000000000001"
const permissionId = "0x12345678"

test("guardian journal reads use only the supplied authenticated transport and bound pagination", async () => {
  const requests: Request[] = []
  expect(
    await readSliceWalletGuardianAccountChanges({
      account,
      chainId: 8453,
      permissionId,
      signedFetch: async (request) => {
        requests.push(request)
        return Response.json({ items: [], cursor: null })
      }
    })
  ).toEqual([])
  expect(requests).toHaveLength(1)
  expect(requests[0]?.url).toBe(
    "https://id-registry.slice.so/v1/registry/account-changes/recovery-list"
  )
  expect(await requests[0]?.json()).toEqual({
    accountAddress: account,
    chainId: 8453,
    permissionId,
    limit: 50
  })
  await expect(
    readSliceWalletGuardianAccountChanges({
      account,
      chainId: 8453,
      permissionId,
      signedFetch: async () => Response.json({ items: [], cursor: "repeated" })
    })
  ).rejects.toThrow("invalid cursor")
  await expect(
    readSliceWalletGuardianAccountChanges({
      account,
      chainId: 8453,
      permissionId,
      signedFetch: async () => new Response(null, { status: 403 })
    })
  ).rejects.toThrow("403")
})
