import {
  type Address,
  decodeFunctionData,
  type Hex,
  isAddressEqual,
  parseAbi,
  size,
  slice
} from "viem"
import { decodeKernelCalls } from "../kernel/execution"
import { isSliceWalletChangeRecordCall } from "../protocol/accountChangeLog"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import {
  getKernelValidatorNonceKey,
  kernelFactoryAbi,
  kernelModuleType
} from "../protocol/kernel"
import type { SliceWalletAccountCreation } from "../types/rotation"
import { getSliceWalletRotationNonceKey } from "./operation"

/**
 * Every Kernel v4 (c960b42) function an account runs on itself that
 * installs, removes or replaces what may sign for it, and the ones that
 * can't. A call to the account outside this list, or one that doesn't
 * decode whole, is refused: a key it may have created would go unseen.
 */
const kernelSelfAbi = parseAbi([
  "function execute(bytes32 mode, bytes executionData)",
  "function installModule((uint256 moduleType, address module, bytes moduleData, bytes internalData)[] packages)",
  "function installModule(bool replace, uint256 nonce, (uint256 moduleType, address module, bytes moduleData, bytes internalData)[] packages, bytes data)",
  "function installModule(uint256 moduleType, address module, bytes initData)",
  "function uninstallModule(uint256 moduleType, address module, bytes deInitData)",
  "function setRoot((uint256 moduleType, address module, bytes moduleData, bytes internalData)[] packages, bool replace, bytes data)",
  "function setRoot(bytes21 root)",
  "function grantAccess(bytes21 validationId, bytes data)",
  "function setNonce(uint192 key, uint64 sequence)",
  "function setValidNonceFrom(uint64 nonce)",
  "function initialize((uint256 moduleType, address module, bytes moduleData, bytes internalData)[] packages)"
])

/** How deep a change may nest the account's own `execute`. */
const maxExecuteDepth = 2

/** Raised for an install the reader can't account for: the read fails closed. */
export class SliceWalletUnreadableInstallError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SliceWalletUnreadableInstallError"
  }
}

const unreadable = (message: string): never => {
  throw new SliceWalletUnreadableInstallError(message)
}

/**
 * The EntryPoint keys a list of installs can sign with: each permission's
 * (by the id its signer is installed under) and each validator's, in
 * Kernel's replayable mode.
 */
const getPackageKeys = (
  packages: readonly {
    internalData: Hex
    module: Address
    moduleType: bigint
  }[]
) =>
  packages.flatMap(({ internalData, module, moduleType }) => {
    if (moduleType === kernelModuleType.signer)
      return size(internalData) >= 4
        ? [
            getSliceWalletRotationNonceKey({
              kind: "permission",
              permissionId: slice(internalData, 0, 4)
            })
          ]
        : unreadable("A permission signer is installed without its id.")
    if (moduleType === kernelModuleType.validator)
      return [
        getKernelValidatorNonceKey({ replayable: true, validator: module })
      ]
    return []
  })

/**
 * A call to Slice's AccountChangeLog is the change's own record or nothing
 * the reader can account for: the operation's last call, once, with its own
 * nonce to the byte and no value. Anywhere else (in a nested execution,
 * before another call, twice), or with another nonce, more calldata or a
 * value, the log would hold an entry no change bears out.
 */
const assertChangeRecord = ({
  calls,
  depth,
  nonce
}: {
  calls: ReturnType<typeof decodeKernelCalls>
  depth: number
  nonce: bigint
}) => {
  calls.forEach((call, position) => {
    if (!isAddressEqual(call.to, sliceWalletKernelAddresses.accountChangeLog))
      return
    if (
      depth !== 0 ||
      position !== calls.length - 1 ||
      !isSliceWalletChangeRecordCall(call, nonce)
    )
      unreadable(
        "A call to the account change log isn't the change's own record."
      )
  })
}

/** The keys one call the account makes on itself can create. */
const getSelfCallKeys = (
  account: Address,
  data: Hex,
  depth: number,
  nonce: bigint
): bigint[] => {
  // Too short for a function: nothing it runs installs anything.
  if (size(data) < 4) return []
  let decoded: ReturnType<typeof decodeFunctionData<typeof kernelSelfAbi>>
  try {
    decoded = decodeFunctionData({ abi: kernelSelfAbi, data })
  } catch {
    return unreadable(
      `A call the account makes on itself (${slice(data, 0, 4)}) isn't one this reader can account for.`
    )
  }
  switch (decoded.functionName) {
    case "execute": {
      if (depth >= maxExecuteDepth)
        return unreadable("The account's executions nest too deep to read.")
      let calls: ReturnType<typeof decodeKernelCalls>
      try {
        calls = decodeKernelCalls(data)
      } catch {
        // A delegatecall, or any mode but a single call or a batch.
        return unreadable("An execution mode this reader can't account for.")
      }
      assertChangeRecord({ calls, depth, nonce })
      return calls.flatMap((call) =>
        isAddressEqual(call.to, account)
          ? getSelfCallKeys(account, call.data ?? "0x", depth + 1, nonce)
          : []
      )
    }
    case "installModule": {
      const { args } = decoded
      if (args.length === 1) return getPackageKeys(args[0])
      if (args.length === 4) return getPackageKeys(args[2])
      const [moduleType] = args
      // A single module: an executor, fallback or hook signs nothing; a
      // validator, policy or signer installed alone can't be read whole.
      return moduleType === 2n || moduleType === 3n || moduleType === 4n
        ? []
        : unreadable(
            `A module of type ${moduleType} installed alone isn't one this reader can account for.`
          )
    }
    case "setRoot":
      return decoded.args.length === 3 ? getPackageKeys(decoded.args[0]) : []
    case "initialize":
      return getPackageKeys(decoded.args[0])
    // These create no key: removals, selector grants and nonces (which the
    // EntryPoint cross-check accounts for).
    case "grantAccess":
    case "setNonce":
    case "setValidNonceFrom":
    case "uninstallModule":
      return []
  }
}

/**
 * The keys a change that ran installs, from its own calldata (what the
 * EntryPoint had the account run), read strictly: an install, removal or
 * execution it can't account for in full, or a call to the account change
 * log that isn't the change's own record, throws
 * `SliceWalletUnreadableInstallError`.
 */
export const getSliceWalletChangeInstallKeys = ({
  callData,
  nonce,
  sender
}: {
  callData: Hex
  /** The operation's own nonce: what its record must carry. */
  nonce: bigint
  sender: Address
}) => getSelfCallKeys(sender, callData, 0, nonce)

/**
 * The keys the account's creation installs, from KernelFactory's deploy
 * call, read strictly.
 */
export const getSliceWalletCreationInstallKeys = (
  creation: SliceWalletAccountCreation
) => {
  let decoded: ReturnType<typeof decodeFunctionData<typeof kernelFactoryAbi>>
  try {
    decoded = decodeFunctionData({
      abi: kernelFactoryAbi,
      data: creation.factoryData
    })
  } catch {
    return unreadable("The account's creation isn't a KernelFactory deploy.")
  }
  return decoded.functionName === "deploy"
    ? getPackageKeys(decoded.args[0])
    : unreadable("The account's creation isn't a KernelFactory deploy.")
}
