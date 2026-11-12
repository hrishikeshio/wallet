import { spyOn } from "bun:test"
import * as chains from "../chains"

/**
 * Runs `run` while `chainId`'s manifest records Slice's Staker and ERC-6492
 * bootstrap factory at their addresses but without runtime code: where every
 * chain starts until Slice deploys there (Base until 2026-11-12). The
 * generated manifest is frozen and records both on every chain it names, so
 * its policy lookup is spied on for the run and restored after it.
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
