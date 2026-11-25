import { describe, expect, test } from "bun:test"
import {
  type Address,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  toFunctionSelector,
  zeroAddress
} from "viem"
import { decodeSliceWalletRootUserOperationCalls } from "../calls"
import {
  classifySliceSmartAccountCallsBatch,
  isAcceptedSliceCallsOutcome
} from "../execution/utils/sliceCallPolicy"
import { getSliceSmartAccountCalls } from "../execution/utils/sliceSmartAccountCalls"
import type { SliceKernelPermissionData } from "../types/kernel"
import { gasPolicyConfigurationParameters, kernelAccountAbi } from "./abi"
import { kernelModuleType } from "./constants"
import {
  encodeKernelPermissionUninstallCalls,
  getKernelPermissionFeeWindow,
  getKernelPermissionInstalls,
  kernelExecuteUserOpSelector,
  unwrapKernelExecuteUserOp
} from "./permission"

const account = "0x1111111111111111111111111111111111111111" as Address
const hook = "0x2222222222222222222222222222222222222222" as Address
const permission = {
  id: "0xa1b2c3d4",
  policies: [
    {
      address: "0x3333333333333333333333333333333333333333",
      data: "0x01",
      kind: "call"
    },
    {
      address: "0x4444444444444444444444444444444444444444",
      data: "0x",
      kind: "deny-signature"
    }
  ],
  signer: {
    address: "0x5555555555555555555555555555555555555555",
    data: "0x02"
  },
  hook: { address: hook, data: "0x" }
} as const satisfies SliceKernelPermissionData

/** Kernel's `[scope 0x01 | type 0x02 | permission id | 16 zero bytes]`. */
const hookTarget = `0x0102a1b2c3d4${"00".repeat(16)}`

describe("a permission's scoped execution hook", () => {
  test("installs after the signer, on the permission's validation, handed its Kernel id", () => {
    const installs = getKernelPermissionInstalls(permission)
    expect(installs.map(({ moduleType }) => moduleType)).toEqual([
      kernelModuleType.policy,
      kernelModuleType.policy,
      kernelModuleType.signer,
      kernelModuleType.hook
    ])
    expect(installs[3]).toEqual({
      internalData: hookTarget as `0x${string}`,
      module: hook,
      // The id Kernel hands the hook: the same bytes, padded to 32.
      moduleData: `${hookTarget}${"00".repeat(10)}` as `0x${string}`,
      moduleType: 11n
    })
    const { hook: _, ...withoutHook } = permission
    expect(getKernelPermissionInstalls(withoutHook)).toHaveLength(3)
  })

  test("is removed first, then the policies in reverse, then the signer, as Kernel requires", () => {
    const removed = encodeKernelPermissionUninstallCalls(
      account,
      permission
    ).map(({ data }) => {
      const { args } = decodeFunctionData({ abi: kernelAccountAbi, data })
      const [moduleType, module, uninstallData] = args as readonly [
        bigint,
        Address,
        `0x${string}`
      ]
      const [moduleData] = decodeAbiParameters(
        [{ type: "bytes" }, { type: "bytes" }],
        uninstallData
      )
      return { module, moduleData, moduleType }
    })
    expect(removed.map(({ module }) => module)).toEqual([
      hook,
      permission.policies[1].address,
      permission.policies[0].address,
      permission.signer.address
    ])
    // The hook is handed its id again.
    expect(removed[0]?.moduleData).toBe(
      `${hookTarget}${"00".repeat(10)}` as `0x${string}`
    )
  })
})

describe("a permission's fee period", () => {
  test("is the period a refilling fee allowance charges, and zero for any other", () => {
    const gas = (allowed: bigint, period: number) => ({
      address: "0x5555555555555555555555555555555555555555" as Address,
      data: encodeAbiParameters(gasPolicyConfigurationParameters, [
        allowed,
        false,
        zeroAddress,
        period
      ]),
      kind: "gas" as const
    })
    const weekly = {
      policies: [...permission.policies, gas(10n ** 15n, 604_800)]
    }
    // 2,000,000,000 seconds is week 3306, into its seventh day.
    expect(getKernelPermissionFeeWindow(weekly, 2_000_000_000)).toBe(3306n)
    // Each week's first second starts the next.
    expect(getKernelPermissionFeeWindow(weekly, 3307 * 604_800)).toBe(3307n)
    // A budget for the grant's whole life, a previous GasPolicy's three
    // words, or none: zero.
    expect(
      getKernelPermissionFeeWindow({ policies: [gas(10n ** 15n, 0)] })
    ).toBe(0n)
    expect(
      getKernelPermissionFeeWindow({
        policies: [
          {
            ...gas(0n, 0),
            data: encodeAbiParameters(
              [{ type: "uint128" }, { type: "bool" }, { type: "address" }],
              [10n ** 15n, false, zeroAddress]
            )
          }
        ]
      })
    ).toBe(0n)
    expect(getKernelPermissionFeeWindow(permission)).toBe(0n)
  })
})

describe("calldata behind executeUserOp", () => {
  test("is IAccountExecute's selector followed by the execution Kernel runs", () => {
    expect<string>(kernelExecuteUserOpSelector).toBe(
      toFunctionSelector(
        "executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)"
      )
    )
    expect(
      unwrapKernelExecuteUserOp(`${kernelExecuteUserOpSelector}e9ae5c53`)
    ).toBe("0xe9ae5c53")
    // The selector alone: nothing behind it. No decoder reads calls from
    // it; a root operation's reader sees one empty self-call, and the
    // policies refuse it.
    expect(unwrapKernelExecuteUserOp(kernelExecuteUserOpSelector)).toBe("0x")
    expect(getSliceSmartAccountCalls(kernelExecuteUserOpSelector)).toBeNull()
    const calls = decodeSliceWalletRootUserOperationCalls({
      account,
      callData: kernelExecuteUserOpSelector
    })
    expect(calls).toEqual([{ data: "0x", to: account, value: 0n }])
    const batch = classifySliceSmartAccountCallsBatch(
      calls.map(({ data, to, value }) => ({
        data: data ?? "0x",
        target: to,
        value: value ?? 0n
      })),
      // Even where the root's own administration of the account is admitted.
      { allowAccountAdministration: true, chainId: 8453, sender: account }
    )
    expect(batch).toMatchObject({ unknownTargets: [account] })
    if (batch.status !== "classified") throw new Error("Not classified.")
    expect(
      isAcceptedSliceCallsOutcome({ batch, unknownTargetsAreSlicers: [false] })
    ).toBe(false)
  })

  test("leaves any other calldata as it is", () => {
    expect(unwrapKernelExecuteUserOp("0xe9ae5c53")).toBe("0xe9ae5c53")
    expect(unwrapKernelExecuteUserOp("0x8dd7")).toBe("0x8dd7")
  })
})
