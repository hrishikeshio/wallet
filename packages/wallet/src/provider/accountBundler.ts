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
  type SmartAccount,
  type UserOperation
} from "viem/account-abstraction"
import { createDefaultSliceKernelPasskeyPaymasterClient } from "../execution/kernelPasskey/clients"
import { getSliceBundlerAdmissionRejectionReason } from "../execution/utils/bundlerRejection"
import { normalizeSliceWalletUserOperation } from "../protocol/execution/utils/normalizeUserOperation"
import { withSliceIdSponsorship } from "../protocol/execution/utils/sliceIdSponsorship"
import { createSliceWalletUserOperationFees } from "../protocol/execution/utils/userOperationFees"
import { SliceWalletPrefundError } from "../protocol/prefundError"
import type { SliceWalletRequestPaymasterService } from "../types/bundler"

export const createSliceWalletAccountBundler = ({
  account,
  accountPaysFees = false,
  bundlerUrl,
  chain,
  client,
  defaultPaymasterUrl,
  fetchSponsorshipRequest,
  paymasterService,
  transportForUrl = http
}: {
  account: SmartAccount
  /**
   * Whether the account pays the network fees an app's own paymaster doesn't:
   * a grant whose fees allow it. The app's paymaster is then dropped where it
   * fails, as Slice ID's is.
   */
  accountPaysFees?: boolean
  bundlerUrl: string
  chain: Chain
  client: Client<
    Transport,
    Chain | undefined,
    JsonRpcAccount | LocalAccount | undefined
  >
  defaultPaymasterUrl?: string
  fetchSponsorshipRequest?: (request: Request) => Promise<Response>
  paymasterService?: SliceWalletRequestPaymasterService
  transportForUrl?: (url: string) => Transport
}) => {
  if (account.entryPoint.version !== "0.9")
    throw new Error("Slice wallet preparation requires EntryPoint 0.9.")
  // Slice ID's own paymaster, when the request names none of its own.
  const sliceIdPaymasterUrl =
    paymasterService?.url === undefined ? defaultPaymasterUrl : undefined
  // The bundler's own suggested fees (`createSliceWalletUserOperationFees`).
  const userOperation = createSliceWalletUserOperationFees(client)
  const unsponsored = createBundlerClient({
    account,
    chain,
    client,
    transport: transportForUrl(bundlerUrl),
    userOperation
  })
  const paymasterUrl = paymasterService?.url ?? sliceIdPaymasterUrl
  const bundler =
    paymasterUrl === undefined
      ? unsponsored
      : createBundlerClient({
          account,
          chain,
          client,
          paymaster: createDefaultSliceKernelPasskeyPaymasterClient({
            paymasterUrl,
            ...(paymasterUrl === sliceIdPaymasterUrl &&
            fetchSponsorshipRequest !== undefined
              ? { fetchSponsorshipRequest }
              : { transport: transportForUrl(paymasterUrl) })
          }),
          ...(paymasterService?.context === undefined
            ? {}
            : { paymasterContext: paymasterService.context.value }),
          transport: transportForUrl(bundlerUrl),
          userOperation
        })
  // Slice ID sponsors what it can and the account pays the rest
  // (`withSliceIdSponsorship`); an app's own paymaster is used as named,
  // unless the account pays what it doesn't.
  const sponsoredWherePossible = <Result>(
    run: (client: typeof bundler) => Promise<Result>
  ) =>
    paymasterService?.url !== undefined && !accountPaysFees
      ? run(bundler)
      : withSliceIdSponsorship(paymasterUrl, async (url) => {
          if (url !== undefined) return run(bundler)
          try {
            return await run(unsponsored)
          } catch (error) {
            if (getSliceBundlerAdmissionRejectionReason(error) !== "unfunded")
              throw error
            throw new SliceWalletPrefundError(chain, { cause: error })
          }
        })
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
