import { spyOn } from "bun:test"
import * as chains from "../chains"

/**
 * Runs `run` while each of `chainIds` reads as admitted: generic authority
 * everywhere and checkout on Base, where the checkout signer is deployed.
 * Production chains wait for the go-live deployment to record the runtimes of
 * the modules the SDK installs, so the generated manifest admits none of them
 * yet; its lookups are spied on for the run and restored after it.
 */
export const withAdmittedChains = async <Result>(
  chainIds: readonly number[],
  run: () => Promise<Result> | Result
): Promise<Result> => {
  const policyLookup = chains.getSliceWalletChainPolicy
  const manifestLookup = chains.getSliceWalletChainManifest
  const admitted = new Map(
    chainIds.map((chainId) => [
      chainId,
      {
        ...policyLookup(chainId),
        admitted: true,
        authorityAdmission: {
          checkout: chainId === 8453,
          generic: true,
          management: false
        }
      }
    ])
  )
  const policy = spyOn(chains, "getSliceWalletChainPolicy").mockImplementation(
    (id: number) => admitted.get(id) ?? policyLookup(id)
  )
  const manifest = spyOn(
    chains,
    "getSliceWalletChainManifest"
  ).mockImplementation((id: number) => admitted.get(id) ?? manifestLookup(id))
  try {
    return await run()
  } finally {
    policy.mockRestore()
    manifest.mockRestore()
  }
}
