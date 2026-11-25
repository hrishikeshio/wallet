import { describe, expect, test } from "bun:test"
import { toHex } from "viem"
import { kernelValidationMode } from "./constants"
import {
  decodeKernelNonce,
  getKernelPermissionNonceKey,
  getKernelValidatorNonceKey,
  isKernelEnableReplayableValidationMode,
  isKernelEnableValidationMode,
  isKernelReplayableValidationMode
} from "./nonce"

const permissionId = "0xf2fd7058" as const
const validator = "0xfAaC6eB30Dc3f6A12AE24486F99EA4fEa82A886e" as const

const modeOf = (key: bigint) => decodeKernelNonce(key << 64n).validationMode

describe("Kernel validation modes in a nonce", () => {
  test("an enabling operation under a chain-agnostic approval is mode 0x0c", () => {
    const key = getKernelPermissionNonceKey({
      enable: true,
      enableReplayable: true,
      permissionId
    })
    expect(toHex(key << 64n, { size: 32 })).toBe(
      "0x0c02f2fd70580000000000000000000000000000000000000000000000000000"
    )
    expect(decodeKernelNonce((key << 64n) | 7n)).toMatchObject({
      customKey: 0n,
      permissionId,
      sequence: 7n,
      validationMode: kernelValidationMode.enableReplayable,
      validationType: 2
    })
  })

  test("a fee period sits in the six bytes after the permission id, which Kernel doesn't read", () => {
    const key = getKernelPermissionNonceKey({
      feeWindow: 0xceaa_bbccddeen,
      permissionId
    })
    expect(toHex(key << 64n, { size: 32 })).toBe(
      "0x0002f2fd7058ceaabbccddee0000000000000000000000000000000000000000"
    )
    // The permission and the sequence read as before.
    expect(decodeKernelNonce((key << 64n) | 3n)).toMatchObject({
      customKey: 0n,
      permissionId,
      sequence: 3n,
      validationMode: 0
    })
    expect(() =>
      getKernelPermissionNonceKey({ feeWindow: 1n << 48n, permissionId })
    ).toThrow("six bytes")
  })

  test("with a replayable operation as well it is 0x4c", () => {
    expect(
      toHex(
        getKernelPermissionNonceKey({
          enable: true,
          enableReplayable: true,
          permissionId,
          replayable: true
        }) << 64n,
        { size: 32 }
      )
    ).toBe("0x4c02f2fd70580000000000000000000000000000000000000000000000000000")
  })

  test("every combination Kernel reads has one byte", () => {
    const modes = (
      [
        [{}, 0x00],
        [{ enable: true }, 0x08],
        [{ enable: true, enableReplayable: true }, 0x0c],
        [{ replayable: true }, 0x40],
        [{ enable: true, replayable: true }, 0x48],
        [{ enable: true, enableReplayable: true, replayable: true }, 0x4c]
      ] as const
    ).map(([flags, mode]) => ({ flags, mode }))
    for (const { flags, mode } of modes) {
      expect(
        modeOf(getKernelPermissionNonceKey({ ...flags, permissionId }))
      ).toBe(mode)
      expect(modeOf(getKernelValidatorNonceKey({ ...flags, validator }))).toBe(
        mode
      )
    }
  })

  test("a chain-agnostic approval needs enable mode", () => {
    expect(() =>
      getKernelPermissionNonceKey({ enableReplayable: true, permissionId })
    ).toThrow("needs enable mode")
    expect(() =>
      getKernelValidatorNonceKey({ enableReplayable: true, validator })
    ).toThrow("needs enable mode")
  })

  test("each bit is read as Kernel reads it", () => {
    const read = (mode: number) => ({
      enable: isKernelEnableValidationMode(mode),
      enableReplayable: isKernelEnableReplayableValidationMode(mode),
      replayable: isKernelReplayableValidationMode(mode)
    })
    expect(read(0x00)).toEqual({
      enable: false,
      enableReplayable: false,
      replayable: false
    })
    expect(read(0x08)).toEqual({
      enable: true,
      enableReplayable: false,
      replayable: false
    })
    expect(read(0x0c)).toEqual({
      enable: true,
      enableReplayable: true,
      replayable: false
    })
    expect(read(0x4c)).toEqual({
      enable: true,
      enableReplayable: true,
      replayable: true
    })
    expect(read(0x40)).toEqual({
      enable: false,
      enableReplayable: false,
      replayable: true
    })
    // Kernel ignores bit 0x04 without the enable bit.
    expect(read(0x04).enableReplayable).toBe(false)
  })
})
