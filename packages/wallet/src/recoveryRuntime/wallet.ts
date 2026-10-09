import {
  type Address,
  type Chain,
  createWalletClient,
  custom,
  type EIP1193Provider,
  getAddress,
  type WalletClient
} from "viem"
import { toAccount } from "viem/accounts"
import type {
  SliceWalletRecoveryInjectedWallet,
  SliceWalletRecoveryWalletSigner
} from "../types/recoveryRuntime"

/** A wallet answers 4902 for a network it does not know yet. */
const isUnknownChain = (error: unknown) => {
  const seen = new Set<unknown>()
  for (
    let current = error;
    typeof current === "object" && current !== null && !seen.has(current);
    current = (current as { cause?: unknown }).cause
  ) {
    seen.add(current)
    if ((current as { code?: unknown }).code === 4902) return true
    if (current instanceof Error && /unrecognized chain/i.test(current.message))
      return true
  }
  return false
}

/**
 * A recovery wallet as the signing guardian: it signs typed data with its
 * own key (`eth_signTypedData_v4`), as WeightedECDSASigner checks guardians,
 * signs the registry lookup as a personal message, and sends the recovery
 * transactions itself, on the recovery's network.
 */
export const createSliceWalletRecoveryWalletSigner = ({
  address,
  chain,
  provider
}: {
  address: Address
  chain: Chain
  provider: EIP1193Provider
}): SliceWalletRecoveryWalletSigner => {
  const signerAddress = getAddress(address)
  const walletClient = createWalletClient({
    account: signerAddress,
    chain,
    transport: custom(provider)
  })
  const account = toAccount({
    address: signerAddress,
    signMessage: ({ message }) =>
      walletClient.signMessage({ account: signerAddress, message }),
    signTransaction: async () => {
      throw new Error("The recovery wallet sends its own transactions.")
    },
    signTypedData: (typedData) =>
      walletClient.signTypedData({
        ...(typedData as unknown as Parameters<
          WalletClient["signTypedData"]
        >[0]),
        account: signerAddress
      })
  })
  const prepareTransaction = async () => {
    if ((await walletClient.getChainId()) === chain.id) return
    try {
      await walletClient.switchChain({ id: chain.id })
    } catch (error) {
      if (!isUnknownChain(error)) throw error
      await walletClient.addChain({ chain })
      await walletClient.switchChain({ id: chain.id })
    }
  }
  return { account, prepareTransaction, walletClient }
}

/**
 * The wallets this browser offers (EIP-6963), or the single injected one
 * when none announces itself. Resolves after `timeoutMs`.
 */
export const discoverSliceWalletRecoveryInjectedWallets = (
  target: Window = window,
  timeoutMs = 400
) =>
  new Promise<SliceWalletRecoveryInjectedWallet[]>((resolve) => {
    const found = new Map<string, SliceWalletRecoveryInjectedWallet>()
    const announce = (event: Event) => {
      const detail = (event as CustomEvent).detail as
        | {
            info?: { name?: unknown; rdns?: unknown; uuid?: unknown }
            provider?: EIP1193Provider
          }
        | undefined
      const info = detail?.info
      if (
        detail?.provider === undefined ||
        typeof info?.uuid !== "string" ||
        typeof info.name !== "string"
      )
        return
      found.set(info.uuid, {
        id: info.uuid,
        name: info.name,
        provider: detail.provider,
        ...(typeof info.rdns === "string" ? { rdns: info.rdns } : {})
      })
    }
    target.addEventListener("eip6963:announceProvider", announce)
    target.dispatchEvent(new Event("eip6963:requestProvider"))
    setTimeout(() => {
      target.removeEventListener("eip6963:announceProvider", announce)
      const injected = (target as Window & { ethereum?: EIP1193Provider })
        .ethereum
      if (found.size === 0 && injected !== undefined)
        found.set("injected", {
          id: "injected",
          name: "Browser wallet",
          provider: injected
        })
      resolve([...found.values()])
    }, timeoutMs)
  })

/** Asks the wallet for its account; the first one is the one it has selected. */
export const connectSliceWalletRecoveryWallet = async (
  provider: EIP1193Provider
) => {
  const accounts = (await provider.request({
    method: "eth_requestAccounts"
  })) as readonly string[]
  const [first] = accounts
  if (first === undefined) throw new Error("The wallet shared no account.")
  return getAddress(first)
}
