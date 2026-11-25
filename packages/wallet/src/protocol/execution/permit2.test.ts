import { expect, test } from "bun:test"
import { permit2Address } from "@slicekit/abi/deployments"
import { sliceWalletPermit2Address } from "../constants"

// The wallet's protocol root can't import the deployments, so it keeps its own
// copy of Permit2's address, the one SpendingLimitHook names.
test("the wallet names the Permit2 every Slice package names", () => {
  expect<string>(sliceWalletPermit2Address).toBe(permit2Address)
})
