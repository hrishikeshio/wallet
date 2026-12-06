import { spyOn } from "bun:test"
import * as chains from "../chains"

/**
 * Runs `run` while `chainId`'s manifest records Slice's Staker and ERC-6492
 * bootstrap factory at their addresses but without runtime code: where every
 * chain starts until Slice deploys them there. The generated manifest is
 * frozen and records both on every chain it names, so its policy lookup is
 * spied on for the run and restored after it.
 */
export const withUndeployedSliceFactories = async <Result>(
  chainId: number,
  run: () => Promise<Result> | Result
): Promise<Result> => {
  const lookup = chains.getSliceWalletChainPolicy
  const recorded = lookup(chainId)
  const undeployed = {
    ...recorded,
    contracts: {
      ...recorded.contracts,
      erc6492BootstrapFactory: {
        ...recorded.contracts.erc6492BootstrapFactory,
        runtimeCodeHash: null
      },
      sliceStaker: { ...recorded.contracts.sliceStaker, runtimeCodeHash: null }
    }
  }
  const policy = spyOn(chains, "getSliceWalletChainPolicy").mockImplementation(
    (id: number) => (id === chainId ? undeployed : lookup(id))
  )
  try {
    return await run()
  } finally {
    policy.mockRestore()
  }
}

/**
 * Runs `run` while the admitted-manifest lookup returns `chainIds`' recorded
 * manifests, as it does for each chain once its record holds every runtime
 * Slice deploys there: for behaviour on a production chain, its policy and
 * transports, whichever contracts are deployed there yet. Only that lookup is
 * spied on, for the run; the manifests themselves are the record's.
 */
export const withSliceWalletChainsAdmitted = async <Result>(
  chainIds: readonly number[],
  run: () => Promise<Result> | Result
): Promise<Result> => {
  const lookup = chains.getSliceWalletChainManifest
  const manifest = spyOn(
    chains,
    "getSliceWalletChainManifest"
  ).mockImplementation((id: number) =>
    chainIds.includes(id) ? chains.getSliceWalletChainPolicy(id) : lookup(id)
  )
  try {
    return await run()
  } finally {
    manifest.mockRestore()
  }
}
