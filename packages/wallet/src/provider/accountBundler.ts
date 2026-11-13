import {
  type Chain,
  type Client,
  http,
  type JsonRpcAccount,
  type LocalAccount,
  type Transport
} from "viem"
import {
  createBundlerClient,
  createPaymasterClient,
  type SmartAccount,
  type UserOperation
} from "viem/account-abstraction"
import { normalizeSliceWalletUserOperation } from "../protocol/execution/utils/normalizeUserOperation"
import { isSliceWalletPaymasterFailure } from "../protocol/execution/utils/slicePaymasterFailure"
import type { SliceWalletRequestPaymasterService } from "../types/bundler"

export const createSliceWalletAccountBundler = ({
  account,
  bundlerUrl,
  chain,
  client,
  defaultPaymasterUrl,
  paymasterService,
  transportForUrl = http
}: {
  account: SmartAccount
  bundlerUrl: string
  chain: Chain
  client: Client<
    Transport,
    Chain | undefined,
    JsonRpcAccount | LocalAccount | undefined
  >
  defaultPaymasterUrl?: string
  paymasterService?: SliceWalletRequestPaymasterService
  transportForUrl?: (url: string) => Transport
}) => {
  if (account.entryPoint.version !== "0.9")
    throw new Error("Slice wallet preparation requires EntryPoint 0.9.")
  const paymasterUrl = paymasterService?.url ?? defaultPaymasterUrl
  // Slice ID's own paymaster, when the request names none of its own.
  const sliceIdPaymasterUrl =
    paymasterService?.url === undefined ? defaultPaymasterUrl : undefined
  const paymasterClient =
    paymasterUrl === undefined
      ? undefined
      : createPaymasterClient({ transport: transportForUrl(paymasterUrl) })
  const bundler = createBundlerClient({
    account,
    chain,
    client,
    ...(paymasterClient === undefined ? {} : { paymaster: paymasterClient }),
    ...(paymasterService?.context === undefined
      ? {}
      : { paymasterContext: paymasterService.context.value }),
    transport: transportForUrl(bundlerUrl)
  })
  const unsponsored =
    sliceIdPaymasterUrl === undefined
      ? undefined
      : createBundlerClient({
          account,
          chain,
          client,
          transport: transportForUrl(bundlerUrl)
        })
  // Slice ID sponsors what it can. Where its paymaster doesn't (an operation
  // its policy refuses, or no provider serving it yet), the account pays its
  // own gas. The paymaster answers before anything is signed, so the
  // operation is prepared again without it. An app's own paymaster is never
  // dropped this way.
  const sponsoredWherePossible = async <Result>(
    run: (client: typeof bundler) => Promise<Result>
  ) => {
    try {
      return await run(bundler)
    } catch (error) {
      if (
        unsponsored === undefined ||
        sliceIdPaymasterUrl === undefined ||
        !isSliceWalletPaymasterFailure(error, sliceIdPaymasterUrl)
      )
        throw error
      return run(unsponsored)
    }
  }
  return bundler.extend(() => ({
    prepareUserOperation: async (
      parameters: Parameters<typeof bundler.prepareUserOperation>[0]
    ) =>
      normalizeSliceWalletUserOperation(
        (await sponsoredWherePossible((target) =>
          target.prepareUserOperation(parameters)
        )) as UserOperation<"0.9">
      ),
    sendUserOperation: (
      parameters: Parameters<typeof bundler.sendUserOperation>[0]
    ) =>
      sponsoredWherePossible((target) => target.sendUserOperation(parameters))
  }))
}
