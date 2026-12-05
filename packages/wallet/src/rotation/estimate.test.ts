import { describe, expect, test } from "bun:test"
import { encodeFunctionData } from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { isSliceWalletRip7212Available } from "../p256"
import { buildSliceWalletAccountTargetMarkerCalls } from "../protocol/accountTargetMarkers"
import { maxAcceptedSliceCallsPerBatch } from "../protocol/execution/utils/sliceUserOperationLimits"
import {
  encodeKernelInstallPackagesCall,
  getKernelPermissionInstalls
} from "../protocol/kernel"
import { createRecoveryPermission } from "../protocol/recovery"
import { sliceWalletChainRotationNonceKey } from "../protocol/rotationNonce"
import type { SliceWalletRecoveryGuardians } from "../protocol/types/recovery"
import { sliceWalletRelayLimits } from "../relay/limits"
import {
  getSliceWalletAccountChangeGas,
  getSliceWalletRootVerificationGas,
  sliceWalletAccountChangeGas
} from "./estimate"
import {
  account,
  addOwnerCall,
  passkey,
  removeOwnerCall
} from "./test/accountChangeFixtures"

const budget = sliceWalletAccountChangeGas.callGasLimit
const markers = buildSliceWalletAccountTargetMarkerCalls({
  account,
  targetHash: `0x${"7e".repeat(32)}`,
  version: 2
})
const added = addOwnerCall(passkey(0x22))
const removed = removeOwnerCall(passkey(0x33))
const burn = {
  data: encodeFunctionData({
    abi: entryPoint09Abi,
    args: [sliceWalletChainRotationNonceKey],
    functionName: "incrementNonce"
  }),
  to: entryPoint09Address,
  value: 0n
}
const guardians = (count: number): SliceWalletRecoveryGuardians => ({
  guardians: Array.from({ length: count }, (_, index) => ({
    address: `0x${(index + 1).toString(16).padStart(40, "0")}` as const,
    weight: 1
  })),
  threshold: 1
})
const recoveryInstall = (count: number) => ({
  data: encodeKernelInstallPackagesCall(
    getKernelPermissionInstalls(
      createRecoveryPermission({
        chainId: 8453,
        recoveryGuardians: guardians(count)
      })
    )
  ),
  to: account,
  value: 0n
})

describe("an account change's gas", () => {
  test("is what each of its calls costs, by its kind", () => {
    // An owner's addition and the markers: what adding a passkey asks.
    expect(
      getSliceWalletAccountChangeGas({
        calls: [added, ...markers],
        chainId: 8453,
        owners: 1
      }).callGasLimit
    ).toBe(budget.batch + budget.ownerAddition + 2n * budget.marker)
    // A catch-up copy moves the rotation key on too.
    expect(
      getSliceWalletAccountChangeGas({
        calls: [burn, added, ...markers],
        chainId: 8453,
        owners: 1
      }).callGasLimit
    ).toBe(
      budget.batch + budget.burn + budget.ownerAddition + 2n * budget.marker
    )
    // A recovery method's install, by its guardians.
    for (const [count, extra] of [
      [1, 0n],
      [4, 3n],
      [16, 15n]
    ] as const)
      expect(
        getSliceWalletAccountChangeGas({
          calls: [recoveryInstall(count), ...markers],
          chainId: 8453,
          owners: 1
        }).callGasLimit
      ).toBe(
        budget.batch +
          budget.recoveryInstall +
          extra * budget.recoveryInstallPerGuardian +
          2n * budget.marker
      )
  })

  test("sizes a removal by the owners the root holds", () => {
    const at = (owners: number) =>
      getSliceWalletAccountChangeGas({
        calls: [removed, ...markers],
        chainId: 8453,
        owners
      }).callGasLimit
    expect(at(2)).toBe(
      budget.batch +
        budget.ownerRemoval +
        2n * budget.ownerRemovalPerOwner +
        2n * budget.marker
    )
    expect(at(16) - at(2)).toBe(14n * budget.ownerRemovalPerOwner)
    // An addition costs the same whatever the root holds.
    expect(
      getSliceWalletAccountChangeGas({
        calls: [added],
        chainId: 8453,
        owners: 16
      }).callGasLimit
    ).toBe(budget.batch + budget.ownerAddition)
  })

  test("takes the cap for a call of no known kind, and never more", () => {
    const cap = sliceWalletRelayLimits.operation.callGasLimit
    const unknown = { data: "0x12345678" as const, to: account, value: 0n }
    expect(
      getSliceWalletAccountChangeGas({
        calls: [unknown],
        chainId: 8453,
        owners: 1
      }).callGasLimit
    ).toBe(cap)
    expect(
      getSliceWalletAccountChangeGas({
        calls: Array.from({ length: maxAcceptedSliceCallsPerBatch }, () =>
          recoveryInstall(16)
        ),
        chainId: 8453,
        owners: 1
      }).callGasLimit
    ).toBe(cap)
  })

  test("checks a passkey natively where the chain can, in Solidity elsewhere, and its leanSPHINCS key, with each level of a proof", () => {
    expect(isSliceWalletRip7212Available(8453)).toBe(true)
    expect(isSliceWalletRip7212Available(31_337)).toBe(false)
    const { leanSphincs, perProofLevel, precompile, solidity } =
      sliceWalletAccountChangeGas.verificationGasLimit
    const verification = (chainId: number, proofLevels?: number) =>
      getSliceWalletAccountChangeGas({
        calls: [added],
        chainId,
        owners: 1,
        ...(proofLevels === undefined ? {} : { proofLevels })
      }).verificationGasLimit
    expect(verification(8453)).toBe(precompile + leanSphincs)
    expect(verification(31_337)).toBe(solidity + leanSphincs)
    expect(verification(8453, 3)).toBe(
      precompile + leanSphincs + 3n * perProofLevel
    )
    expect(verification(31_337, 3)).toBeLessThanOrEqual(
      sliceWalletRelayLimits.operation.verificationGasLimit
    )
  })

  test("sizes a catch-up copy by every call it makes, past what one chain's operation holds, within the cap", () => {
    // A copy from settings with nine owners to one recovered passkey: the
    // key's move, the passkey's addition, nine removals and the markers.
    const copy = [
      burn,
      added,
      ...Array.from({ length: 9 }, (_, index) =>
        removeOwnerCall(passkey(0x40 + index))
      ),
      ...markers
    ]
    expect(copy.length).toBeGreaterThan(maxAcceptedSliceCallsPerBatch)
    expect(
      getSliceWalletAccountChangeGas({
        calls: copy,
        chainId: null,
        owners: 9
      }).callGasLimit
    ).toBe(
      budget.batch +
        budget.burn +
        budget.ownerAddition +
        9n * (budget.ownerRemoval + 9n * budget.ownerRemovalPerOwner) +
        2n * budget.marker
    )
    // Twenty removals of twenty-one owners take more than the relay's cap:
    // the cap, as any other operation's.
    expect(
      getSliceWalletAccountChangeGas({
        calls: [
          burn,
          ...Array.from({ length: 20 }, (_, index) =>
            removeOwnerCall(passkey(0x60 + index))
          ),
          ...markers
        ],
        chainId: null,
        owners: 21
      }).callGasLimit
    ).toBe(sliceWalletRelayLimits.operation.callGasLimit)
    // One chain's own operation holds no more than a batch.
    expect(() =>
      getSliceWalletAccountChangeGas({
        calls: copy,
        chainId: 8453,
        owners: 9
      })
    ).toThrow("An account change makes")
  })

  test("refuses no call, too many, and a count of owners or levels that is none", () => {
    for (const parameters of [
      { calls: [], owners: 1 },
      {
        calls: Array.from(
          { length: maxAcceptedSliceCallsPerBatch + 1 },
          () => added
        ),
        owners: 1
      },
      { calls: [added], owners: -1 },
      { calls: [added], owners: 1.5 },
      { calls: [added], owners: 1, proofLevels: 256 }
    ])
      expect(() =>
        getSliceWalletAccountChangeGas({ chainId: 8453, ...parameters })
      ).toThrow("An account change makes")
  })
})

describe("an owner's approval's verification gas", () => {
  const installs = (count: number) =>
    getKernelPermissionInstalls(
      createRecoveryPermission({
        chainId: 8453,
        recoveryGuardians: guardians(count)
      })
    )

  test("is fixed: the leanSPHINCS signature's and the passkey's, by the chain's P-256 check", () => {
    expect(isSliceWalletRip7212Available(8453)).toBe(true)
    expect(isSliceWalletRip7212Available(31337)).toBe(false)
    expect(
      getSliceWalletRootVerificationGas({ chainId: 8453, creation: null })
    ).toBe(420_000n)
    expect(
      getSliceWalletRootVerificationGas({ chainId: 31337, creation: null })
    ).toBe(635_000n)
  })

  test("adds the account's creation where it deploys it, and its recovery's install by guardian count", () => {
    expect(
      getSliceWalletRootVerificationGas({ chainId: 8453, creation: [] })
    ).toBe(820_000n)
    expect(
      getSliceWalletRootVerificationGas({
        chainId: 8453,
        creation: installs(1)
      })
    ).toBe(1_520_000n)
    expect(
      getSliceWalletRootVerificationGas({
        chainId: 8453,
        creation: installs(3)
      })
    ).toBe(1_580_000n)
  })
})
