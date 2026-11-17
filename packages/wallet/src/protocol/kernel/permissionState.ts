import {
  type Address,
  type ContractFunctionParameters,
  concat,
  encodeAbiParameters,
  type Hex,
  keccak256,
  numberToHex,
  pad
} from "viem"
import { getCode, multicall } from "viem/actions"
import { getAction } from "viem/utils"
import type {
  SliceKernelClient,
  SliceKernelPermissionData
} from "../types/kernel"
import type { SliceWalletExecutionKeyState } from "../types/permission"
import { kernelAccountAbi } from "./abi"
import { kernelValidationType } from "./constants"
import { getKernelPermissionInstalls } from "./permission"

/** `bytes32(uint256(keccak256("kernel.v4.validation")) - 1)` */
const kernelValidationStorageSlot =
  0xded5d420c407eac3c615e6abe13ab4a0bd7173e5045ea543765b46f0df6e260cn
/** `ValidationStorage.allowed` follows `root` and `vInfo`. */
const kernelSelectorAllowanceMappingSlot = kernelValidationStorageSlot + 2n

/**
 * The 21-byte Kernel `ValidationId` of a validator, as `root()` answers it:
 * type `0x01`, then its address, in lowercase.
 */
export const getKernelValidatorValidationId = (validator: Address) =>
  concat([
    numberToHex(kernelValidationType.validator, { size: 1 }),
    validator
  ]).toLowerCase() as Hex

/** The 21-byte Kernel `ValidationId` of a permission: type `0x02`, then its id. */
export const getKernelPermissionValidationId = (permissionId: Hex) =>
  pad(
    concat([
      numberToHex(kernelValidationType.permission, { size: 1 }),
      permissionId
    ]),
    { dir: "right", size: 21 }
  )

/**
 * Storage slot of `ValidationStorage.allowed[validationId][selector]`. Kernel
 * exposes no view of selector grants; a selector is allowed while this slot
 * holds the validation's current `ValidationInfo.nonce`.
 */
export const getKernelSelectorAllowanceSlot = ({
  selector,
  validationId
}: {
  selector: Hex
  validationId: Hex
}) =>
  keccak256(
    encodeAbiParameters(
      [{ type: "bytes4" }, { type: "bytes32" }],
      [
        selector,
        keccak256(
          encodeAbiParameters(
            [{ type: "bytes21" }, { type: "uint256" }],
            [validationId, kernelSelectorAllowanceMappingSlot]
          )
        )
      ]
    )
  )

export const getKernelPermissionInstallState = async ({
  account,
  blockNumber,
  client,
  permission
}: {
  account: Address
  blockNumber?: bigint
  client: SliceKernelClient
  permission: SliceKernelPermissionData
}) => {
  const code = await getAction(
    client,
    getCode,
    "getCode"
  )({
    address: account,
    ...(blockNumber === undefined ? {} : { blockNumber })
  })
  if (code === undefined || code === "0x") {
    return { installNonce: 0n, installed: false }
  }

  const packages = getKernelPermissionInstalls(permission)
  const contracts: readonly ContractFunctionParameters[] = [
    {
      abi: kernelAccountAbi,
      address: account,
      args: [0n],
      functionName: "nonce"
    },
    ...packages.map((install) => ({
      abi: kernelAccountAbi,
      address: account,
      args: [install.moduleType, install.module, permission.id] as const,
      functionName: "isModuleInstalled" as const
    }))
  ]
  const [installNonce, ...moduleStates] = await getAction(
    client,
    multicall,
    "multicall"
  )({
    allowFailure: false,
    ...(blockNumber === undefined ? {} : { blockNumber }),
    contracts
  })
  if (typeof installNonce !== "bigint") {
    throw new Error("Kernel permission install nonce response is invalid.")
  }
  return {
    installNonce,
    installed:
      moduleStates.length === packages.length &&
      moduleStates.every((installed) => installed === true)
  }
}

const toKernelPermissionKeyState = ({
  enableNonce,
  installNonce,
  installed
}: {
  enableNonce: bigint | undefined
  installNonce: bigint
  installed: boolean
}): SliceWalletExecutionKeyState => ({
  installNonce,
  status: installed
    ? "installed"
    : installNonce === enableNonce
      ? "enableable"
      : "removed"
})

/**
 * Several permission keys of one account (at `blockNumber` when given), each
 * as `getKernelPermissionKeyState` reads one: one code read, then one
 * multicall of the install nonce and every key's modules.
 */
export const getKernelPermissionKeyStates = async ({
  account,
  blockNumber,
  client,
  keys
}: {
  account: Address
  blockNumber?: bigint
  client: SliceKernelClient
  keys: readonly {
    enableNonce?: bigint
    permission: SliceKernelPermissionData
  }[]
}): Promise<SliceWalletExecutionKeyState[]> => {
  if (keys.length === 0) return []
  const code = await getAction(
    client,
    getCode,
    "getCode"
  )({
    address: account,
    ...(blockNumber === undefined ? {} : { blockNumber })
  })
  if (code === undefined || code === "0x") {
    return keys.map(({ enableNonce }) =>
      toKernelPermissionKeyState({
        enableNonce,
        installNonce: 0n,
        installed: false
      })
    )
  }

  const packages = keys.map(({ permission }) =>
    getKernelPermissionInstalls(permission)
  )
  const contracts: readonly ContractFunctionParameters[] = [
    {
      abi: kernelAccountAbi,
      address: account,
      args: [0n],
      functionName: "nonce"
    },
    ...keys.flatMap(({ permission }, index) =>
      (packages[index] ?? []).map((install) => ({
        abi: kernelAccountAbi,
        address: account,
        args: [install.moduleType, install.module, permission.id] as const,
        functionName: "isModuleInstalled" as const
      }))
    )
  ]
  const [installNonce, ...moduleStates] = await getAction(
    client,
    multicall,
    "multicall"
  )({
    allowFailure: false,
    ...(blockNumber === undefined ? {} : { blockNumber }),
    contracts
  })
  if (typeof installNonce !== "bigint") {
    throw new Error("Kernel permission install nonce response is invalid.")
  }
  if (moduleStates.length !== contracts.length - 1) {
    throw new Error("Kernel permission module responses are incomplete.")
  }
  let offset = 0
  return keys.map(({ enableNonce }, index) => {
    const count = packages[index]?.length ?? 0
    const states = moduleStates.slice(offset, offset + count)
    offset += count
    return toKernelPermissionKeyState({
      enableNonce,
      installNonce,
      installed: count > 0 && states.every((installed) => installed === true)
    })
  })
}

/**
 * A permission's key as the account holds it (at `blockNumber` when given):
 * `installed`; `enableable` when it is not, but the account's install nonce
 * is still `enableNonce`, the one its enable approval signed; otherwise
 * `removed`: uninstalled, its approval spent or burned, or a key installed
 * without one.
 */
export const getKernelPermissionKeyState = async ({
  account,
  blockNumber,
  client,
  enableNonce,
  permission
}: {
  account: Address
  blockNumber?: bigint
  client: SliceKernelClient
  enableNonce?: bigint
  permission: SliceKernelPermissionData
}): Promise<SliceWalletExecutionKeyState> => {
  const [state] = await getKernelPermissionKeyStates({
    account,
    ...(blockNumber === undefined ? {} : { blockNumber }),
    client,
    keys: [
      {
        ...(enableNonce === undefined ? {} : { enableNonce }),
        permission
      }
    ]
  })
  if (state === undefined)
    throw new Error("Kernel permission key state is unavailable.")
  return state
}
