import { describe, expect, it } from "bun:test"
import {
  scopedCallPolicyAbi,
  timelockPolicyAbi,
  weightedSignerAbi
} from "@slicekit/abi/wallet"
import {
  type Address,
  decodeFunctionData,
  encodeFunctionResult,
  type Hex,
  isAddressEqual,
  multicall3Abi,
  pad,
  zeroAddress
} from "viem"
import { base } from "viem/chains"
import { kernelValidationInfoAbi } from "./kernel/abi"
import { resolveSliceWalletDeployment } from "./kernel/deploymentProfiles"
import { getKernelPermissionValidationId } from "./kernel/permission"
import {
  buildRecoveryPermissionInitConfig,
  createRecoveryPermission,
  createSliceWalletRecoveryGuardians,
  decodeSliceWalletRecoveryGuardians,
  getSliceWalletRecoveryPermissionGeneration,
  getSliceWalletRecoveryPermissionGenerations,
  normalizeSliceWalletRecoveryGuardians,
  sliceWalletRecoveryGenerationLimit
} from "./recovery"
import {
  readSliceWalletRecoveryGenerations,
  selectSliceWalletRecoveryGeneration
} from "./recoveryGeneration"
import type { SliceKernelClient } from "./types/kernel"

const account = "0x1111111111111111111111111111111111111111" as const
const recoveryGuardians = createSliceWalletRecoveryGuardians({
  keys: [
    { address: "0x2222222222222222222222222222222222222222", kind: "wallet" }
  ],
  threshold: 1
})
const { contracts } = resolveSliceWalletDeployment({
  chainId: base.id
}).manifest
const permissions = getSliceWalletRecoveryPermissionGenerations({
  chainId: base.id,
  recoveryGuardians
})
const moduleId = (generation: number) =>
  pad(permissions[generation]?.id ?? "0x", { dir: "right", size: 32 })

/** What a chain keeps for the account's recovery ids. */
type Chain = {
  deployed?: boolean
  /** Generations Kernel holds. */
  installed?: readonly number[]
  /** ScopedCallPolicy's status by generation: 1 live, 2 removed. */
  policy?: Readonly<Record<number, number>>
  /** Generations the guardians' signer still keeps guardians for. */
  signer?: readonly number[]
  /** Generations the timelock still keeps a configuration for. */
  timelock?: readonly number[]
}

const generationOf = (id: Hex) =>
  permissions.findIndex((_, generation) => moduleId(generation) === id)

const createClient = (chain: Chain, calls: { count: number }) =>
  ({
    chain: base,
    request: async ({
      method,
      params
    }: {
      method: string
      params: unknown
    }) => {
      if (method !== "eth_call") throw new Error(`Unexpected ${method}.`)
      calls.count += 1
      const [{ data }] = params as [{ data: Hex }]
      const { args } = decodeFunctionData({ abi: multicall3Abi, data })
      const requests = args?.[0] as readonly {
        callData: Hex
        target: Address
      }[]
      return encodeFunctionResult({
        abi: multicall3Abi,
        functionName: "aggregate3",
        result: requests.map(({ callData, target }) => {
          if (isAddressEqual(target, account)) {
            if (chain.deployed === false)
              return { returnData: "0x" as Hex, success: true }
            const [validationId] = decodeFunctionData({
              abi: kernelValidationInfoAbi,
              data: callData
            }).args
            const generation = permissions.findIndex(
              ({ id }) => getKernelPermissionValidationId(id) === validationId
            )
            return {
              returnData: encodeFunctionResult({
                abi: kernelValidationInfoAbi,
                functionName: "validationInfo",
                result: {
                  installed: chain.installed?.includes(generation) ?? false,
                  nonce: 0,
                  policies: [],
                  scopedExecutionHook: zeroAddress,
                  signer: zeroAddress
                }
              }),
              success: true
            }
          }
          if (isAddressEqual(target, contracts.scopedCallPolicy.address)) {
            const decoded = decodeFunctionData({
              abi: scopedCallPolicyAbi,
              data: callData
            })
            if (decoded.functionName !== "status")
              throw new Error(`Unexpected policy call: ${decoded.functionName}`)
            const [id] = decoded.args
            return {
              returnData: encodeFunctionResult({
                abi: scopedCallPolicyAbi,
                functionName: "status",
                result: chain.policy?.[generationOf(id)] ?? 0
              }),
              success: true
            }
          }
          if (isAddressEqual(target, contracts.timelockPolicy.address)) {
            const decoded = decodeFunctionData({
              abi: timelockPolicyAbi,
              data: callData
            })
            if (decoded.functionName !== "timelockConfig")
              throw new Error(
                `Unexpected timelock call: ${decoded.functionName}`
              )
            const [id] = decoded.args
            return {
              returnData: encodeFunctionResult({
                abi: timelockPolicyAbi,
                functionName: "timelockConfig",
                result: [
                  0,
                  0,
                  zeroAddress,
                  chain.timelock?.includes(generationOf(id)) ?? false
                ]
              }),
              success: true
            }
          }
          const [id] = decodeFunctionData({
            abi: weightedSignerAbi,
            data: callData
          }).args as readonly Hex[] as [Hex]
          return {
            returnData: encodeFunctionResult({
              abi: weightedSignerAbi,
              functionName: "weightedStorage",
              result: [
                chain.signer?.includes(generationOf(id)) ? 1 : 0,
                0,
                zeroAddress
              ]
            }),
            success: true
          }
        })
      })
    }
  }) as unknown as SliceKernelClient

const read = async (chain: Chain) => {
  const calls = { count: 0 }
  const generations = await readSliceWalletRecoveryGenerations({
    account,
    chainId: base.id,
    client: createClient(chain, calls),
    recoveryGuardians
  })
  return { calls: calls.count, states: generations.map(({ state }) => state) }
}

describe("a recovery permission's generations", () => {
  it("gives each setup of one configuration an id of its own, the creation's first", async () => {
    const ids = permissions.map(({ id }) => id.toLowerCase())
    expect(ids).toHaveLength(sliceWalletRecoveryGenerationLimit)
    expect(new Set(ids).size).toBe(ids.length)
    // An account is created with the first generation.
    const creation = await buildRecoveryPermissionInitConfig({
      chainId: base.id,
      recoveryGuardians
    })
    expect(creation.permissionId).toBe(permissions[0]?.id as Hex)
    expect(
      createRecoveryPermission({ chainId: base.id, recoveryGuardians }).id
    ).toBe(permissions[0]?.id as Hex)
    // The modules and policies are the configuration's; the guardians'
    // install data takes the generation as its salt, and so moves the id
    // and the configuration hash every approval binds.
    expect(permissions.map(({ policies }) => policies)).toEqual(
      permissions.map(() => permissions[0]?.policies) as never
    )
    expect(
      permissions.map(({ signer }) =>
        decodeSliceWalletRecoveryGuardians(signer.data)
      )
    ).toEqual(
      permissions.map((_, generation) => ({
        generation,
        recoveryGuardians:
          normalizeSliceWalletRecoveryGuardians(recoveryGuardians)
      }))
    )
  })

  it("tells which generation an id is, and that another configuration's is none", () => {
    expect(
      getSliceWalletRecoveryPermissionGeneration({
        chainId: base.id,
        permissionId: permissions[5]?.id as Hex,
        recoveryGuardians
      })
    ).toBe(5)
    expect(
      getSliceWalletRecoveryPermissionGeneration({
        chainId: base.id,
        permissionId: permissions[0]?.id as Hex,
        recoveryGuardians: createSliceWalletRecoveryGuardians({
          keys: [
            {
              address: "0x3333333333333333333333333333333333333333",
              kind: "wallet"
            }
          ],
          threshold: 1
        })
      })
    ).toBeNull()
  })

  it("refuses a generation outside the ones every read covers", () => {
    for (const generation of [-1, 1.5, sliceWalletRecoveryGenerationLimit])
      expect(() =>
        createRecoveryPermission({
          chainId: base.id,
          generation,
          recoveryGuardians
        })
      ).toThrow("A recovery generation is 0 to 7.")
  })
})

describe("where a recovery's generations stand on a chain", () => {
  it("reads every generation in one call: held, never used, or used up", async () => {
    const { calls, states } = await read({
      installed: [2],
      // 0 was removed; 1's removal never reached ScopedCallPolicy; 2 is held.
      policy: { 0: 2, 1: 1, 2: 1 },
      // 3's guardians and 4's timelock outlived a removal that failed.
      signer: [2, 3],
      timelock: [2, 4]
    })
    expect(calls).toBe(1)
    expect(states).toEqual([
      "retired",
      "retired",
      "installed",
      "retired",
      "retired",
      "fresh",
      "fresh",
      "fresh"
    ])
  })

  it("reads an account without code as having used nothing", async () => {
    expect((await read({ deployed: false })).states).toEqual(
      permissions.map(() => "fresh")
    )
  })

  it("picks the lowest generation every chain holds or never used", () => {
    const states = (...values: ("fresh" | "installed" | "retired")[]) =>
      values.map((state, generation) => ({ generation, state }))
    // Fresh everywhere: the first.
    expect(
      selectSliceWalletRecoveryGeneration([
        states("fresh", "fresh"),
        states("fresh", "fresh")
      ])
    ).toBe(0)
    // Held on one chain and unused on the other: the same one, installed
    // where it is missing.
    expect(
      selectSliceWalletRecoveryGeneration([
        states("installed", "fresh"),
        states("fresh", "fresh")
      ])
    ).toBe(0)
    // Removed on one chain: no chain gets that id again.
    expect(
      selectSliceWalletRecoveryGeneration([
        states("installed", "fresh", "fresh"),
        states("retired", "retired", "fresh")
      ])
    ).toBe(2)
    // Used up: nothing to install.
    expect(
      selectSliceWalletRecoveryGeneration([states("retired", "retired")])
    ).toBeNull()
  })
})
