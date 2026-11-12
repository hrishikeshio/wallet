import { spyOn } from "bun:test"
import * as chains from "../chains"

/**
 * Runs `run` while `chainId`'s manifest records its deployment without
 * admitting it, so no authority is admitted either: where a chain starts until
 * its admission evidence is complete (every production chain until
 * 2026-11-12). The generated manifest is frozen and admits every chain it
 * names, so its lookups are spied on for the run and restored after it.
 */
export const withDeAdmittedChain = async <Result>(
  chainId: number,
  run: () => Promise<Result> | Result
): Promise<Result> => {
  const policyLookup = chains.getSliceWalletChainPolicy
  const manifestLookup = chains.getSliceWalletChainManifest
  const deAdmitted = {
    ...policyLookup(chainId),
    admitted: false,
    authorityAdmission: { checkout: false, generic: false, management: false }
  }
  const policy = spyOn(chains, "getSliceWalletChainPolicy").mockImplementation(
    (id: number) => (id === chainId ? deAdmitted : policyLookup(id))
  )
  const manifest = spyOn(
    chains,
    "getSliceWalletChainManifest"
  ).mockImplementation((id: number) => {
    if (id !== chainId) return manifestLookup(id)
    // As the generated lookup refuses a recorded chain that isn't admitted.
    throw new Error(`Slice Wallet chain ${id} is not provisioned.`)
  })
  try {
    return await run()
  } finally {
    policy.mockRestore()
    manifest.mockRestore()
  }
}
