import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  type Hex,
  isAddressEqual,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getSliceWalletExecutionSafetyEnvelope } from "../executionSafety"
import { sliceWalletSimulationMulticall } from "../protocol/constants"
import {
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId,
  sliceWalletDeviceApprovalLimit
} from "../protocol/devicePermission"
import {
  encodeKernelPermissionUninstallCalls,
  getKernelReplayableRootNonceKey,
  splitKernelNonce
} from "../protocol/kernel"
import type {
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRow
} from "../protocol/types/accountTarget"
import type { SliceWalletPublicClient } from "../types/account"
import type { SliceWalletRecoveryStop } from "../types/recoveryStop"
import type {
  SliceWalletRelayOperation,
  SliceWalletRelayOperationCandidate,
  SliceWalletRelayOperationRequest,
  SliceWalletRelayPasskey,
  SliceWalletRelayStep
} from "../types/relay"
import type { SliceWalletReplayableUserOperation } from "../types/rotation"
import { sliceWalletRelayLimits } from "./limits"
import { parseSliceWalletRelayOperation } from "./operation"
import {
  getSliceWalletRelayScope,
  listSliceWalletRelaySteps,
  planSliceWalletRelay
} from "./plan"
import { simulateSliceWalletRelay } from "./simulation"
import {
  account,
  approve,
  chainId,
  chainWith,
  creation,
  credentialOf,
  idOrigin,
  main,
  markersOf,
  type Passkey,
  phone,
  readState,
  requestKeyOf,
  rowOf,
  signerOf,
  signOperation,
  signStop,
  spare,
  stopOperation,
  storedRow,
  tablet,
  targetOf,
  targetOperation
} from "./test/relayFixtures"
import { buildSliceWalletRelayTransactions } from "./transactions"

type Chain = ReturnType<typeof chainWith>

const sender = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f" as Address
/** What a change the account pays for is signed with. */
const paid = {
  maxFeePerGas: 3_000_000n,
  maxPriorityFeePerGas: 1_000_000n,
  preVerificationGas: 90_000n
}
const burnOf = (device: Passkey): SliceWalletAccountTargetCall =>
  encodeSliceWalletDeviceApprovalBurnCall({
    account,
    permissionId: getSliceWalletDevicePermissionId(device.credentialIdHash)
  })
const uninstallOf = (device: Passkey): SliceWalletAccountTargetCall[] =>
  encodeKernelPermissionUninstallCalls(
    account,
    getSliceWalletDevicePermissionData(credentialOf(device))
  ).map((call) => ({ ...call, value: 0n }))

/** A change `by` signs once for every chain, with fees and no markers. */
const changeOf = async ({
  by = main,
  calls = [burnOf(spare)],
  chainIds = [chainId],
  fields = {},
  kind = "root",
  sequence = 0n
}: {
  by?: Passkey
  calls?: readonly SliceWalletAccountTargetCall[]
  chainIds?: readonly number[]
  fields?: Partial<SliceWalletReplayableUserOperation>
  kind?: "device" | "root"
  sequence?: bigint
} = {}): Promise<SliceWalletRelayOperationRequest> => ({
  chainIds,
  signer: signerOf(by, kind),
  userOperation: await signOperation({
    by,
    calls,
    fields: { ...paid, ...fields },
    kind,
    sequence
  })
})

const phoneByMain = await approve(main, phone)
const passkeys = [rowOf(main), rowOf(phone, { approvals: [phoneByMain] })]

const parse = (
  operation: SliceWalletRelayOperationRequest,
  given: Partial<Parameters<typeof parseSliceWalletRelayOperation>[0]> = {}
) =>
  parseSliceWalletRelayOperation({
    account,
    idOrigin,
    operation,
    passkeys,
    row: null,
    ...given
  })
const refusal = (
  operation: SliceWalletRelayOperationRequest,
  given?: Partial<Parameters<typeof parseSliceWalletRelayOperation>[0]>
) => {
  const parsed = parse(operation, given)
  return "refused" in parsed ? parsed.refused : parsed.operation.kind
}
const candidateOf = (
  operation: SliceWalletRelayOperationRequest,
  {
    row = null,
    rows = passkeys,
    source = 0
  }: {
    row?: SliceWalletAccountTargetRow | null
    rows?: readonly SliceWalletRelayPasskey[]
    source?: number | "stored"
  } = {}
): SliceWalletRelayOperationCandidate => {
  const parsed = parse(operation, { passkeys: rows, row })
  if (!("operation" in parsed))
    throw new Error(`The operation is refused: ${parsed.refused}.`)
  return { operation: parsed.operation, source }
}

describe("admitting a change the account pays for", () => {
  test("admits it signed, with no markers and no target stored", async () => {
    const change = await changeOf()
    expect(parse(change)).toEqual({
      operation: { ...change, chainIds: [chainId], kind: "change" }
    })
    // A device signs one as well, and a target stored changes nothing.
    const byPhone = await changeOf({ by: phone, kind: "device" })
    expect(refusal(byPhone)).toBe("change")
    const target = targetOf()
    const proof = await targetOperation({ by: main, target })
    expect(refusal(change, { row: storedRow(target, proof) })).toBe("change")
  })

  test("admits any shape the account-change policy takes, on every chain named", async () => {
    expect(
      refusal(
        await changeOf({
          calls: [...uninstallOf(tablet), burnOf(spare), burnOf(tablet)],
          chainIds: [1, 8453]
        })
      )
    ).toBe("change")
  })

  test("refuses one its signer didn't sign", async () => {
    const change = await changeOf()
    expect(
      refusal({
        ...change,
        userOperation: { ...change.userOperation, callGasLimit: 900_000n }
      })
    ).toBe("signature_invalid")
  })

  test("refuses one off a change key, or with a call the policy doesn't take", async () => {
    const change = await changeOf()
    expect(
      refusal({
        ...change,
        userOperation: {
          ...change.userOperation,
          nonce: requestKeyOf() << 64n
        }
      })
    ).toBe("not_admitted")
    expect(
      refusal(
        await changeOf({
          calls: [{ data: "0x", to: sender, value: 1n }],
          chainIds: [1, 8453]
        })
      )
    ).toBe("not_admitted")
  })

  test("refuses fees above a chain's caps, and a priority fee above the most", async () => {
    const base = getSliceWalletExecutionSafetyEnvelope(8453).maxFeePerGas
    const ethereum = getSliceWalletExecutionSafetyEnvelope(1).maxFeePerGas
    expect(base).toBeLessThan(ethereum)
    // Within Ethereum's cap and above Base's.
    const fee = { maxFeePerGas: base + 1n, maxPriorityFeePerGas: 1n }
    expect(refusal(await changeOf({ chainIds: [1], fields: fee }))).toBe(
      "change"
    )
    expect(refusal(await changeOf({ chainIds: [1, 8453], fields: fee }))).toBe(
      "fee_above_cap"
    )
    expect(
      refusal(
        await changeOf({
          fields: { maxFeePerGas: 1_000n, maxPriorityFeePerGas: 1_001n }
        })
      )
    ).toBe("fee_above_cap")
  })

  test("refuses preVerificationGas above 500,000", async () => {
    const cap = sliceWalletRelayLimits.operation.preVerificationGas
    expect(cap).toBe(500_000n)
    expect(
      refusal(await changeOf({ fields: { preVerificationGas: cap } }))
    ).toBe("change")
    expect(
      refusal(await changeOf({ fields: { preVerificationGas: cap + 1n } }))
    ).toBe("gas_above_cap")
  })

  test("refuses gas a relay's transaction can't execute with", async () => {
    const { callGasLimit, verificationGasLimit } =
      sliceWalletRelayLimits.operation
    // Each limit within its cap, and with EntryPoint's 200,000 past the
    // 2,000,000 a transaction executes with: refused before any chain.
    expect(
      refusal(
        await changeOf({ fields: { callGasLimit, verificationGasLimit } })
      )
    ).toBe("gas_above_cap")
    // Ten calls checked in Solidity, as the budgets sign them: 1,885,000.
    expect(
      refusal(
        await changeOf({
          fields: { callGasLimit, verificationGasLimit: 385_000n }
        })
      )
    ).toBe("change")
  })

  test("refuses a signer the account's rows don't hold, or removed", async () => {
    const change = await changeOf()
    expect(refusal(change, { passkeys: [rowOf(phone)] })).toBe("signer_unknown")
    expect(
      refusal(change, { passkeys: [rowOf(main, { removed: true })] })
    ).toBe("signer_removed")
  })
})

const planOn = async (
  chain: Chain,
  {
    install,
    operation = null,
    row = null,
    rows = passkeys,
    sponsored,
    stops = []
  }: {
    install?: readonly Hex[]
    operation?: SliceWalletRelayOperationCandidate | null
    row?: SliceWalletAccountTargetRow | null
    rows?: readonly SliceWalletRelayPasskey[]
    sponsored: boolean
    stops?: readonly SliceWalletRecoveryStop[]
  }
) =>
  planSliceWalletRelay({
    account,
    chainId,
    creation,
    idOrigin,
    ...(install === undefined ? {} : { install }),
    operation,
    passkeys: rows,
    row,
    sponsored,
    state: await readState(
      chain,
      getSliceWalletRelayScope({
        creation,
        passkeys: rows,
        row,
        stops: [
          ...(operation?.operation.kind === "stop"
            ? [operation.operation]
            : []),
          ...stops
        ]
      })
    ),
    stops
  })
const kinds = (plan: Awaited<ReturnType<typeof planOn>>) =>
  plan.status === "planned" ? plan.steps.map(({ kind }) => kind) : plan

describe("the plan for a change the account pays for", () => {
  test("is its operation alone where the chain holds its signer at its nonce", async () => {
    for (const sponsored of [false, true]) {
      expect(
        await planOn(chainWith([phone]), {
          operation: candidateOf(await changeOf()),
          sponsored
        })
      ).toMatchObject({
        status: "planned",
        steps: [{ kind: "operation", operation: { kind: "change" }, source: 0 }]
      })
      expect(
        kinds(
          await planOn(chainWith([phone]), {
            operation: candidateOf(
              await changeOf({ by: phone, kind: "device" })
            ),
            sponsored
          })
        )
      ).toEqual(["operation"])
    }
  })

  test("is refused off its nonce", async () => {
    expect(
      await planOn(chainWith([phone]), {
        operation: candidateOf(await changeOf({ sequence: 1n })),
        sponsored: false
      })
    ).toEqual({ reason: "nonce_mismatch", status: "refused" })
  })

  test("deploys the account only where Slice pays", async () => {
    const operation = candidateOf(await changeOf())
    expect(
      await planOn(chainWith([], false), { operation, sponsored: false })
    ).toEqual({ reason: "no_code", status: "refused" })
    expect(
      kinds(await planOn(chainWith([], false), { operation, sponsored: true }))
    ).toEqual(["deploy", "operation"])
  })

  test("hands an approved device in only where Slice pays", async () => {
    const operation = candidateOf(await changeOf({ by: phone, kind: "device" }))
    expect(
      kinds(await planOn(chainWith(), { operation, sponsored: true }))
    ).toEqual(["install", "operation"])
    expect(await planOn(chainWith(), { operation, sponsored: false })).toEqual({
      reason: "signer_without_authority",
      status: "refused"
    })
  })
})

const rootStop = await signStop({ by: main })

describe("a chain Slice doesn't pay on", () => {
  test("refuses an operation that charges no fee", async () => {
    expect(
      await planOn(chainWith([phone]), {
        operation: candidateOf(stopOperation(rootStop)),
        sponsored: false
      })
    ).toEqual({ reason: "not_sponsored", status: "refused" })
  })

  test("installs no passkey", async () => {
    expect(
      await planOn(chainWith(), {
        install: [phone.credentialIdHash],
        sponsored: false
      })
    ).toEqual({ reason: "not_sponsored", status: "refused" })
  })

  test("passes over the stored proof that charges no fee", async () => {
    const target = targetOf({
      removed: [{ credentialIdHash: spare.credentialIdHash, version: 1 }]
    })
    const proof = await targetOperation({
      by: main,
      calls: Array.from(
        { length: sliceWalletDeviceApprovalLimit },
        (_, approvalIndex) =>
          encodeSliceWalletDeviceApprovalBurnCall({
            account,
            approvalIndex,
            permissionId: getSliceWalletDevicePermissionId(
              spare.credentialIdHash
            )
          })
      ),
      target
    })
    const row = storedRow(target, proof)
    const rows = [
      ...passkeys,
      rowOf(spare, { approvals: [await approve(main, spare)], removed: true })
    ]
    const operation = candidateOf(proof, { row, rows, source: "stored" })
    expect(
      kinds(
        await planOn(chainWith([phone]), {
          operation,
          row,
          rows,
          sponsored: true
        })
      )
    ).toEqual(["operation"])
    expect(
      await planOn(chainWith([phone]), {
        operation,
        row,
        rows,
        sponsored: false
      })
    ).toEqual({ reason: "stored_proof_not_relayable", status: "refused" })
    // A stored proof the account pays for is a change: it runs.
    const change = await changeOf()
    expect(
      kinds(
        await planOn(chainWith([phone]), {
          operation: candidateOf(change, { source: "stored" }),
          sponsored: false
        })
      )
    ).toEqual(["operation"])
  })

  test("passes over the account's stored stops", async () => {
    expect(
      kinds(
        await planOn(chainWith([tablet]), {
          sponsored: true,
          stops: [rootStop]
        })
      )
    ).toEqual(["operation"])
    expect(
      await planOn(chainWith([tablet]), { sponsored: false, stops: [rootStop] })
    ).toEqual({ status: "current" })
  })

  test("lists no deployment or installation among a request's steps", async () => {
    const operation = candidateOf(await changeOf({ by: phone, kind: "device" }))
    const list = (sponsored: boolean) =>
      listSliceWalletRelaySteps({
        account,
        chainId,
        creation,
        install: [phone.credentialIdHash],
        operation,
        passkeys,
        sponsored,
        stops: [rootStop]
      }).map(({ kind }) => kind)
    expect(list(false)).toEqual(["operation"])
    expect(list(true)).toEqual(["deploy", "install", "operation"])
  })
})

describe("the stored proof the account pays for", async () => {
  // The spare passkey removed: its approvals burned, and the markers.
  const target = targetOf({
    removed: [{ credentialIdHash: spare.credentialIdHash, version: 1 }]
  })
  const burns = Array.from(
    { length: sliceWalletDeviceApprovalLimit },
    (_, approvalIndex) =>
      encodeSliceWalletDeviceApprovalBurnCall({
        account,
        approvalIndex,
        permissionId: getSliceWalletDevicePermissionId(spare.credentialIdHash)
      })
  )
  const proof = await targetOperation({
    by: main,
    calls: burns,
    fields: paid,
    target
  })
  const row = storedRow(target, proof)
  const rows = [
    ...passkeys,
    rowOf(spare, { approvals: [await approve(main, spare)], removed: true })
  ]
  const operation = candidateOf(proof, { row, rows, source: "stored" })

  test("is the target's proof: current on a chain already in line", async () => {
    expect(operation.operation.kind).toBe("change")
    // Another operation of the main passkey brought the chain to the
    // target: the root's key moved past the proof's nonce.
    const chain = chainWith([phone])
    if (!chain.execute([...burns, ...markersOf(target)]))
      throw new Error("The change reverted.")
    chain.model.mutate(({ nonces }) =>
      nonces.set(getKernelReplayableRootNonceKey(), 1n)
    )
    for (const sponsored of [false, true])
      expect(await planOn(chain, { operation, row, rows, sponsored })).toEqual({
        status: "current"
      })
  })

  test("is not sent where it doesn't bring the chain to the target", async () => {
    // The chain holds the removed passkey as a device: the target takes it
    // off there, and the proof only burns its approvals.
    const chain = chainWith([phone, spare])
    for (const sponsored of [false, true])
      expect(await planOn(chain, { operation, row, rows, sponsored })).toEqual({
        reason: "not_this_chains_change",
        status: "refused"
      })
    // Where it does, it runs.
    expect(
      kinds(
        await planOn(chainWith([phone]), {
          operation,
          row,
          rows,
          sponsored: false
        })
      )
    ).toEqual(["operation"])
  })
})

/**
 * A node that runs `handleOps` as EntryPoint does on `chain`, emitting the
 * operation's UserOperationEvent with whether its calls ran, and answers the
 * account's state reads.
 */
const eventNodeOf = (chain: Chain, userOperationHash: Hex) =>
  createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method !== "eth_simulateV1")
          throw new Error(`Unexpected request: ${method}`)
        const [{ blockStateCalls }] = params as [
          { blockStateCalls: [{ calls: { data: Hex; to: Address }[] }] }
        ]
        const saved = chain.model.snapshot()
        try {
          return [
            {
              calls: blockStateCalls[0].calls.map(({ data, to }) => {
                if (isAddressEqual(to, sliceWalletSimulationMulticall))
                  return {
                    gasUsed: "0x5208",
                    returnData: chain.model.read(data),
                    status: "0x1"
                  }
                if (!isAddressEqual(to, entryPoint09Address))
                  throw new Error("Not a relayed operation.")
                const decoded = decodeFunctionData({
                  abi: entryPoint09Abi,
                  data
                })
                if (decoded.functionName !== "handleOps")
                  throw new Error("Not handleOps.")
                const [[packed]] = decoded.args
                if (packed === undefined) throw new Error("No operation.")
                const { key, sequence } = splitKernelNonce(packed.nonce)
                chain.model.mutate(({ nonces }) =>
                  nonces.set(key, sequence + 1n)
                )
                const success = chain.model.call(packed.callData)
                return {
                  gasUsed: toHex(420_000),
                  logs: [
                    {
                      address: entryPoint09Address,
                      data: encodeAbiParameters(
                        [
                          { type: "uint256" },
                          { type: "bool" },
                          { type: "uint256" },
                          { type: "uint256" }
                        ],
                        [packed.nonce, success, 0n, 361_000n]
                      ),
                      topics: encodeEventTopics({
                        abi: entryPoint09Abi,
                        args: {
                          paymaster:
                            "0x0000000000000000000000000000000000000000",
                          sender: account,
                          userOpHash: userOperationHash
                        },
                        eventName: "UserOperationEvent"
                      })
                    }
                  ],
                  returnData: "0x",
                  status: "0x1"
                }
              })
            }
          ]
        } finally {
          chain.model.restore(saved)
        }
      }
    })
  }) as SliceWalletPublicClient

const simulateChange = async (
  chain: Chain,
  calls: readonly SliceWalletAccountTargetCall[]
) => {
  const request = await changeOf({ calls })
  const operation: SliceWalletRelayOperation = { ...request, kind: "change" }
  const steps: SliceWalletRelayStep[] = [
    { kind: "operation", operation, source: 0 }
  ]
  const transactions = buildSliceWalletRelayTransactions({
    account,
    chainId,
    creation,
    sender,
    steps
  })
  return simulateSliceWalletRelay({
    account,
    chainId,
    client: eventNodeOf(chain, transactions[0]?.subject ?? "0x"),
    creation,
    idOrigin,
    row: null,
    scope: getSliceWalletRelayScope({ creation, passkeys, row: null }),
    sender,
    steps,
    transactions
  })
}

describe("a change's simulation", () => {
  test("shows its effect when its event says its calls ran, and answers the event", async () => {
    const simulated = await simulateChange(chainWith([phone]), [burnOf(spare)])
    expect(simulated).toMatchObject({
      gasUsed: [420_000n],
      ok: true,
      operation: { actualGasUsed: 361_000n, sender: account, success: true }
    })
  })

  test("shows none when its calls revert: the account would pay for nothing", async () => {
    // The tablet isn't on the chain: uninstalling it reverts.
    expect(
      await simulateChange(chainWith([phone]), uninstallOf(tablet))
    ).toEqual({ failed: 0, ok: false, reason: "effect_missing" })
  })
})
