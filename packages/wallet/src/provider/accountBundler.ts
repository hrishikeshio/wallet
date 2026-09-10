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
  return bundler.extend(() => ({
    prepareUserOperation: async (
      parameters: Parameters<typeof bundler.prepareUserOperation>[0]
    ) =>
      normalizeSliceWalletUserOperation(
        (await bundler.prepareUserOperation(parameters)) as UserOperation<"0.9">
      )
  }))
}
