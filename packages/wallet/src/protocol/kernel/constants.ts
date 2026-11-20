import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"

export const kernelVersion = "0.4.0" as const

export const kernelDummyEcdsaSignature =
  "0xfffffffffffffffffffffffffffffff0000000000000000000000000000000007aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1c" as const

export const kernelEntryPoint = {
  abi: entryPoint09Abi,
  address: entryPoint09Address,
  version: "0.9"
} as const

export const kernelModuleType = {
  executor: 2n,
  fallback: 3n,
  /** A scoped execution hook (Kernel v4's `MODULE_TYPE_HOOK`). */
  hook: 11n,
  policy: 5n,
  signer: 6n,
  validator: 1n
} as const

/**
 * The first byte of a UserOperation nonce (Kernel v4 c960b42, `Types.sol`),
 * as bits:
 * - `enable` (0x08): the signature carries modules Kernel installs while it
 *   validates the operation, with the root's approval of them.
 * - `enableReplayable` (0x0c): `enable`, with that approval checked without
 *   the chain id (bit 0x04), so one approval serves every chain.
 * - `replayable` (0x40): the operation itself is checked over the
 *   chain-agnostic hash. It combines with either enable mode (0x48, 0x4c).
 */
export const kernelValidationMode = {
  enable: 0x08,
  enableReplayable: 0x0c,
  normal: 0x00,
  replayable: 0x40
} as const

export const kernelValidationType = {
  permission: 0x02,
  root: 0x00,
  validator: 0x01
} as const

export const kernelSingleExecutionMode =
  "0x0000000000000000000000000000000000000000000000000000000000000000" as const
export const kernelBatchExecutionMode =
  "0x0100000000000000000000000000000000000000000000000000000000000000" as const
