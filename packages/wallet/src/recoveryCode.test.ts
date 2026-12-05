import { describe, expect, it } from "bun:test"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryGuardians,
  createSliceWalletRecoveryKeyGuardians
} from "./protocol/index"
import {
  encodeSliceWalletRecoveryCode,
  isSliceWalletRecoveryCodeShaped,
  parseSliceWalletRecoveryCode,
  sliceWalletRecoveryCodeUsername
} from "./recoveryCode"
import { createSliceWalletRecoverySeed } from "./recoveryCodeKeys"

const fixedPayload = {
  account: "0x1111111111111111111111111111111111111111",
  accountIndex: 1,
  chainId: 8453,
  credentialIdHash: `0x${"22".repeat(32)}`,
  // An owner's key: a passkey's, then a leanSPHINCS key.
  credentialPublicKey: `0x04${"33".repeat(64)}${"44".repeat(32)}`,
  recoveryGuardians: {
    guardians: [
      { address: "0x5555555555555555555555555555555555555555", weight: 1 }
    ],
    threshold: 1
  },
  recoverySeed:
    "0x0000000000000000000000000000000000000000000000000000000000000001"
} as const

// The body as the format lays it out (chain, account, seed, index,
// credential id hash, passkey, the genesis flag 0, the version 3, the
// leanSPHINCS key, the guardians: threshold 1, one guardian, its id and
// weight 1, then one zero byte), its SHA-256 checksum under "SLW", in
// Crockford base32.
const fixedCode =
  "SLW-000221-8H248H-248H24-8H248H-248H24-8H248H-248000-000000-000000-000000-000000-000000-000000-000000-000004-0J48H2-48H248-H248H2-48H248-H248H2-48H248-H248H2-48H248-H248G4-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-R00D24-8H248H-248H24-8H248H-248H24-8H248H-248H24-8H248H-248H24-800004-0NANAN-ANANAN-ANANAN-ANANAN-ANANAN-ANAG00-0103XW-DK13"
// Version 2's body, which carried no guardians: the code was the account's
// only one.
const versionTwoCode =
  "SLW-000221-8H248H-248H24-8H248H-248H24-8H248H-248000-000000-000000-000000-000000-000000-000000-000000-000004-0J48H2-48H248-H248H2-48H248-H248H2-48H248-H248H2-48H248-H248G4-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-R00924-8H248H-248H24-8H248H-248H24-8H248H-248H24-8H248H-248H24-800002-47VDFP"
// Version 1's body, which held a secp256k1 key where the seed is.
const versionOneCode =
  "SLW-000221-8H248H-248H24-8H248H-248H24-8H248H-248000-000000-000000-000000-000000-000000-000000-000000-000004-0J48H2-48H248-H248H2-48H248-H248H2-48H248-H248H2-48H248-H248G4-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-SK6CSK-6CSK6C-R00524-8H248H-248H24-8H248H-248H24-8H248H-248H24-8H248H-248H24-800002-W5RVVY"

describe("Slice wallet recovery codes", () => {
  it("matches the permanent recovery-code vector", () => {
    expect(encodeSliceWalletRecoveryCode(fixedPayload)).toBe(fixedCode)
    expect(parseSliceWalletRecoveryCode(fixedCode)).toEqual(fixedPayload)
    expect(sliceWalletRecoveryCodeUsername(fixedPayload.account)).toBe(
      `slice-recovery-${fixedPayload.account}`
    )
  })

  it("round-trips random seeds", () => {
    for (let index = 0; index < 32; index += 1) {
      const payload = {
        account: "0x2222222222222222222222222222222222222222" as const,
        accountIndex: index,
        chainId: 31337,
        credentialIdHash: fixedPayload.credentialIdHash,
        credentialPublicKey: fixedPayload.credentialPublicKey,
        recoveryGuardians: fixedPayload.recoveryGuardians,
        recoverySeed: createSliceWalletRecoverySeed()
      }
      expect(
        parseSliceWalletRecoveryCode(encodeSliceWalletRecoveryCode(payload))
      ).toEqual(payload)
    }
  })

  it("keeps compact, self-contained genesis installs for replacement recovery keys", async () => {
    const recovery = await buildRecoveryPermissionInitConfig({
      chainId: fixedPayload.chainId,
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians({
        address: "0x3333333333333333333333333333333333333333",
        leanSphincs: `0x${"55".repeat(32)}`
      })
    })
    for (const initConfig of [[], recovery.initConfig]) {
      const payload = { ...fixedPayload, initConfig }
      const code = encodeSliceWalletRecoveryCode(payload)
      expect(parseSliceWalletRecoveryCode(code)).toEqual(payload)
      expect(code.length).toBeLessThan(1_100)
      expect(code).not.toBe(fixedCode)
      expect(() => parseSliceWalletRecoveryCode(`${code}00000000`)).toThrow(
        "checksum"
      )
      // Another last character, whichever the code ends in.
      const last = code.endsWith("Z") ? "Y" : "Z"
      expect(() =>
        parseSliceWalletRecoveryCode(`${code.slice(0, -1)}${last}`)
      ).toThrow("checksum")
    }
  })

  it("bounds encoded genesis data before ABI work and supports the guardian limit", async () => {
    // Sixteen guardians: the most a recovery names, in the code and in its
    // installs.
    const recoveryGuardians = createSliceWalletRecoveryGuardians({
      keys: Array.from({ length: 16 }, (_, index) => ({
        address: `0x${(index + 1).toString(16).padStart(40, "0")}` as const,
        kind: "recovery-code" as const,
        leanSphincs: `0x${(index + 1).toString(16).padStart(64, "0")}` as const
      })),
      threshold: 8
    })
    const recovery = await buildRecoveryPermissionInitConfig({
      chainId: fixedPayload.chainId,
      recoveryGuardians
    })
    const payload = {
      ...fixedPayload,
      initConfig: recovery.initConfig,
      recoveryGuardians
    }
    expect(
      parseSliceWalletRecoveryCode(encodeSliceWalletRecoveryCode(payload))
    ).toEqual(payload)
    const install = {
      internalData: "0x",
      module: fixedPayload.account,
      moduleData: "0x",
      moduleType: 1n
    } as const
    expect(() =>
      encodeSliceWalletRecoveryCode({
        ...fixedPayload,
        initConfig: Array.from({ length: 17 }, () => install)
      })
    ).toThrow("genesis installs are invalid")
    expect(() =>
      encodeSliceWalletRecoveryCode({
        ...fixedPayload,
        initConfig: [{ ...install, moduleType: -1n }]
      })
    ).toThrow("genesis installs are invalid")
    expect(() =>
      encodeSliceWalletRecoveryCode({
        ...fixedPayload,
        initConfig: [{ ...install, moduleData: `0x${"11".repeat(4_097)}` }]
      })
    ).toThrow("genesis installs are invalid")
    expect(() =>
      encodeSliceWalletRecoveryCode({
        ...fixedPayload,
        initConfig: [{ ...install, moduleData: `0x${"11".repeat(4_096)}` }]
      })
    ).toThrow("genesis installs are too large")
  })

  it("uses a single unversioned recovery-code format", () => {
    const code = encodeSliceWalletRecoveryCode(fixedPayload)

    expect(code.startsWith("SLW-")).toBe(true)
    expect(parseSliceWalletRecoveryCode(code)).toEqual(fixedPayload)
  })

  it("normalizes ambiguous body characters after validating the prefix", () => {
    expect(
      parseSliceWalletRecoveryCode(fixedCode.replace("000221", "OOO22L"))
    ).toEqual(fixedPayload)
    expect(() =>
      parseSliceWalletRecoveryCode(fixedCode.replace("SLW", "SIW"))
    ).toThrow("prefix")
  })

  it("accepts lowercase, dash-free, and whitespace-mangled input", () => {
    expect(parseSliceWalletRecoveryCode(fixedCode.toLowerCase())).toEqual(
      fixedPayload
    )
    expect(parseSliceWalletRecoveryCode(fixedCode.replaceAll("-", ""))).toEqual(
      fixedPayload
    )
    expect(
      parseSliceWalletRecoveryCode(fixedCode.replaceAll("-", " \n\t"))
    ).toEqual(fixedPayload)
  })

  it("rejects versioned, malformed, and checksum-invalid codes", () => {
    expect(() =>
      parseSliceWalletRecoveryCode(fixedCode.replace("SLW-", "SLW2-"))
    ).toThrow("length")
    expect(() => parseSliceWalletRecoveryCode(`${fixedCode}0`)).toThrow(
      "length"
    )
    expect(() =>
      parseSliceWalletRecoveryCode(`${fixedCode.replaceAll("-", "")}0`)
    ).toThrow("length")
    expect(() =>
      parseSliceWalletRecoveryCode(`${fixedCode.slice(0, -1)}Z`)
    ).toThrow("checksum")
    expect(isSliceWalletRecoveryCodeShaped(fixedCode)).toBe(true)
    expect(isSliceWalletRecoveryCodeShaped("not-a-code")).toBe(false)
  })

  it("refuses a code of an earlier version", () => {
    for (const code of [versionOneCode, versionTwoCode])
      expect(() => parseSliceWalletRecoveryCode(code)).toThrow(
        "earlier version"
      )
  })

  it("carries the account's whole guardian set, the code at its weight", () => {
    const codeKey = {
      address: "0x6666666666666666666666666666666666666666",
      kind: "recovery-code",
      leanSphincs: `0x${"77".repeat(32)}`
    } as const
    const others = [
      {
        kind: "passkey",
        publicKey: `0x04${"88".repeat(64)}${"99".repeat(32)}`
      },
      { address: "0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa", kind: "wallet" },
      { address: "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB", kind: "wallet" }
    ] as const
    // The code at k, or required (n − k + 1, threshold n + 1), k = 2.
    for (const [weight, threshold] of [
      [2, 2],
      [2, 4]
    ] as const) {
      const recoveryGuardians = createSliceWalletRecoveryGuardians({
        keys: [{ ...codeKey, weight }, ...others],
        threshold
      })
      const payload = { ...fixedPayload, recoveryGuardians }
      const code = encodeSliceWalletRecoveryCode(payload)
      expect(parseSliceWalletRecoveryCode(code)).toEqual(payload)
      // 23 bytes, under 45 characters with their dashes, for each guardian
      // past the first.
      expect(code.length).toBeLessThan(fixedCode.length + 3 * 45)
    }
    expect(() =>
      encodeSliceWalletRecoveryCode({
        ...fixedPayload,
        recoveryGuardians: {
          guardians: fixedPayload.recoveryGuardians.guardians,
          threshold: 2
        }
      })
    ).toThrow("reachable")
  })

  it("rejects an invalid seed and chain bounds before encoding", () => {
    for (const recoverySeed of [`0x${"00".repeat(31)}`, "0x1234", "seed"])
      expect(() =>
        encodeSliceWalletRecoveryCode({
          ...fixedPayload,
          recoverySeed: recoverySeed as `0x${string}`
        })
      ).toThrow("seed")
    expect(() =>
      encodeSliceWalletRecoveryCode({ ...fixedPayload, chainId: 0 })
    ).toThrow("chain id")
    expect(() =>
      encodeSliceWalletRecoveryCode({ ...fixedPayload, chainId: 0x1_0000_0000 })
    ).toThrow("chain id")
  })
})
