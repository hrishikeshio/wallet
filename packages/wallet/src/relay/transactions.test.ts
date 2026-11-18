import { describe, expect, test } from "bun:test"
import {
  type Address,
  concat,
  decodeAbiParameters,
  decodeFunctionData,
  type Hex,
  keccak256,
  pad,
  parseAbi,
  slice,
  toFunctionSelector,
  toHex
} from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { isSliceWalletRip7212Available } from "../p256"
import { encodeSliceWalletDeviceSignInProof } from "../protocol/accountSignature"
import { sliceWalletKernelAddresses } from "../protocol/constants"
import {
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "../protocol/devicePermission"
import { getKernelPermissionInstalls } from "../protocol/kernel"
import {
  adaptSliceWalletReplayableSignature,
  getSliceWalletReplayableEntryPointHash
} from "../rotation/operation"
import type { SliceWalletRelayStep } from "../types/relay"
import { sliceWalletRelayLimits } from "./limits"
import {
  account,
  approve,
  creation,
  credentialOf,
  main,
  phone,
  targetOf,
  targetOperation
} from "./test/relayFixtures"
import {
  buildSliceWalletRelayTransactions,
  getSliceWalletRelayGasLimit
} from "./transactions"

const sender = "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f" as Address
/** A chain with the P-256 precompile, and one without. */
const precompiled = 8453
const plain = 31_337

/** The two entries as Kernel v4 and EntryPoint 0.9 declare them. */
const kernelAbi = parseAbi([
  "struct Install { uint256 moduleType; address module; bytes moduleData; bytes internalData; }",
  "function installModule(bool replayable, uint256 nonce, Install[] packages, bytes signature) payable"
])
const entryPointAbi = parseAbi([
  "struct PackedUserOperation { address sender; uint256 nonce; bytes initCode; bytes callData; bytes32 accountGasLimits; uint256 preVerificationGas; bytes32 gasFees; bytes paymasterAndData; bytes signature; }",
  "function handleOps(PackedUserOperation[] ops, address beneficiary)"
])
const assertionParameters = [
  { type: "bytes" },
  { type: "string" },
  { type: "uint256" },
  { type: "uint256" },
  { type: "uint256" },
  { type: "bool" }
] as const
const usesPrecompile = (assertion: Hex) =>
  decodeAbiParameters(assertionParameters, assertion)[5]

const approval = await approve(main, phone)
const target = targetOf()
const byRoot = await targetOperation({ by: main, target })
const byDevice = await targetOperation({ by: phone, kind: "device", target })
const steps = [
  { kind: "deploy" },
  { approval, credential: credentialOf(phone), kind: "install" },
  { kind: "operation", operation: { ...byRoot, kind: "target" }, source: 0 }
] satisfies SliceWalletRelayStep[]
const build = (chainId: number, of: readonly SliceWalletRelayStep[] = steps) =>
  buildSliceWalletRelayTransactions({
    account,
    chainId,
    creation,
    sender,
    steps: of
  })

describe("the relayer's transactions", () => {
  test("are a deployment, an installation and an operation, in the plan's order", () => {
    expect(precompiled).not.toBe(plain)
    expect(isSliceWalletRip7212Available(precompiled)).toBe(true)
    expect(isSliceWalletRip7212Available(plain)).toBe(false)
    const [deploy, install, operation, ...more] = build(plain)
    expect(more).toEqual([])
    expect(deploy).toMatchObject({
      data: creation.call.factoryData,
      gas: sliceWalletRelayLimits.deploymentGas,
      kind: "deploy",
      subject: pad(account, { size: 32 }),
      to: sliceWalletKernelAddresses.factory
    })
    expect(install).toMatchObject({
      gas: sliceWalletRelayLimits.installationGas,
      kind: "install",
      subject: phone.credentialIdHash,
      to: account
    })
    expect(operation).toMatchObject({
      // What the passkey signed, and room for EntryPoint.
      gas: 800_000n + 1_000_000n + 200_000n,
      kind: "operation",
      to: entryPoint09Address
    })
    // Nothing carries value: a transaction has a target, data and gas.
    for (const transaction of build(plain))
      expect(Object.keys(transaction).sort()).toEqual([
        "data",
        "fingerprint",
        "gas",
        "kind",
        "subject",
        "to"
      ])
  })

  test("hand in an approval through Kernel's installModule with a signature", () => {
    const [, install] = build(plain)
    if (install === undefined) throw new Error("No installation.")
    expect(slice(install.data, 0, 4)).toBe(
      toFunctionSelector(
        "installModule(bool,uint256,(uint256,address,bytes,bytes)[],bytes)"
      )
    )
    const { args } = decodeFunctionData({ abi: kernelAbi, data: install.data })
    const [replayable, nonce, packages, signature] = args
    const permission = getSliceWalletDevicePermissionData(credentialOf(phone))
    // Checked without a chain id, at the first nonce of the approval's key.
    expect(replayable).toBe(true)
    expect(nonce).toBe(
      getSliceWalletDeviceInstallNonceKey({
        approvalIndex: approval.index,
        permissionId: getSliceWalletDevicePermissionId(phone.credentialIdHash)
      }) << 64n
    )
    expect(packages).toEqual([...getKernelPermissionInstalls(permission)])
    // The root's packed approval, handed in as signed: the weighted
    // modules choose their P-256 verifier themselves.
    expect(signature).toBe(approval.signature)
    // The preparation a device's sign-in proof carries is the same call.
    expect(
      encodeSliceWalletDeviceSignInProof({
        account,
        approvalIndex: approval.index,
        approvalSignature: signature,
        credential: credentialOf(phone),
        signature: "0x02"
      })
    ).toContain(install.data.slice(2))
  })

  test("send one operation through EntryPoint's handleOps, the relayer as its beneficiary", () => {
    const [, , operation] = build(plain)
    if (operation === undefined) throw new Error("No operation.")
    expect(slice(operation.data, 0, 4)).toBe(
      toFunctionSelector(
        "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"
      )
    )
    const { args } = decodeFunctionData({
      abi: entryPointAbi,
      data: operation.data
    })
    const [[packed, ...others], beneficiary] = args
    const { userOperation } = byRoot
    expect(others).toEqual([])
    expect(beneficiary).toBe(sender)
    expect(packed).toEqual({
      // Verification gas, then call gas: sixteen bytes each.
      accountGasLimits: concat([
        toHex(userOperation.verificationGasLimit, { size: 16 }),
        toHex(userOperation.callGasLimit, { size: 16 })
      ]),
      callData: userOperation.callData,
      // No fee, no deployment and no paymaster.
      gasFees: toHex(0n, { size: 32 }),
      initCode: "0x",
      nonce: userOperation.nonce,
      paymasterAndData: "0x",
      preVerificationGas: 0n,
      sender: account,
      // The assertion as signed, for this chain's verifier.
      signature: adaptSliceWalletReplayableSignature({
        chainId: plain,
        signature: userOperation.signature
      })
    })
    expect(operation.subject).toBe(
      getSliceWalletReplayableEntryPointHash({ chainId: plain, userOperation })
    )
  })

  test("re-encode a passkey's signature for the chain's P-256 verifier", () => {
    const signatureOf = (chainId: number, of: typeof byRoot) => {
      const [transaction] = build(chainId, [
        { kind: "operation", operation: { ...of, kind: "target" }, source: 0 }
      ])
      if (transaction === undefined) throw new Error("No operation.")
      const { args } = decodeFunctionData({
        abi: entryPointAbi,
        data: transaction.data
      })
      const [packed] = args[0]
      if (packed === undefined) throw new Error("No operation.")
      return packed.signature
    }
    // A root's packed approval names no verifier: it goes as signed.
    expect(signatureOf(plain, byRoot)).toBe(byRoot.userOperation.signature)
    expect(signatureOf(precompiled, byRoot)).toBe(
      byRoot.userOperation.signature
    )
    // A device's is a policy's empty slot, then the assertion.
    const assertionOf = (signature: Hex) => {
      const [[policy, assertion, ...others]] = decodeAbiParameters(
        [{ type: "bytes[]" }],
        signature
      )
      expect(policy).toBe("0x")
      expect(others).toEqual([])
      if (assertion === undefined) throw new Error("No assertion.")
      return assertion
    }
    expect(usesPrecompile(assertionOf(signatureOf(plain, byDevice)))).toBe(
      false
    )
    expect(
      usesPrecompile(assertionOf(signatureOf(precompiled, byDevice)))
    ).toBe(true)
    // An approval's, handed in.
    const approvalOn = (chainId: number) => {
      const [transaction] = build(chainId, [steps[1]])
      if (transaction === undefined) throw new Error("No installation.")
      return decodeFunctionData({ abi: kernelAbi, data: transaction.data })
        .args[3]
    }
    // A root's packed approval names no verifier: the same on every chain.
    expect(approvalOn(plain)).toBe(approval.signature)
    expect(approvalOn(precompiled)).toBe(approval.signature)
  })

  test("have one fingerprint for a step on a chain", () => {
    const first = build(plain)
    expect(build(plain)).toEqual(first)
    for (const { data, fingerprint, to } of first)
      expect(fingerprint).toBe(
        keccak256(concat([toHex(plain, { size: 32 }), to, data]))
      )
    const elsewhere = build(precompiled)
    const all = [...first, ...elsewhere].map(({ fingerprint }) => fingerprint)
    expect(new Set(all).size).toBe(all.length)
    // Another relayer account is another beneficiary, so another operation.
    const other = buildSliceWalletRelayTransactions({
      account,
      chainId: plain,
      creation,
      sender: "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720",
      steps
    })
    expect(other[0]?.fingerprint).toBe(first[0]?.fingerprint as Hex)
    expect(other[2]?.fingerprint).not.toBe(first[2]?.fingerprint as Hex)
  })

  test("need the creation for a deployment, and refuse more gas than a relay sends", () => {
    expect(() =>
      buildSliceWalletRelayTransactions({
        account,
        chainId: plain,
        creation: null,
        sender,
        steps: [{ kind: "deploy" }]
      })
    ).toThrow("creation")
    expect(() =>
      build(plain, [
        {
          kind: "operation",
          operation: {
            ...byRoot,
            kind: "target",
            userOperation: {
              ...byRoot.userOperation,
              callGasLimit: 1_000_001n
            }
          },
          source: 0
        }
      ])
    ).toThrow("more gas")
    expect(() => build(plain, [{ kind: "burn" } as never])).toThrow(
      "no such transaction"
    )
  })
})

describe("the gas a transaction is sent with", () => {
  test("is the simulated gas and a quarter more, at most the cap", () => {
    const [deploy, install, operation] = build(plain)
    if (
      deploy === undefined ||
      install === undefined ||
      operation === undefined
    )
      throw new Error("No transactions.")
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 400_000n,
        l1Gas: 0n,
        transaction: deploy
      })
    ).toBe(500_000n)
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 1_300_000n,
        l1Gas: 0n,
        transaction: deploy
      })
    ).toBe(sliceWalletRelayLimits.deploymentGas)
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 800_000n,
        l1Gas: 0n,
        transaction: install
      })
    ).toBe(sliceWalletRelayLimits.installationGas)
    // An operation's limit follows what was signed, whatever it used.
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 90_000n,
        l1Gas: 0n,
        transaction: operation
      })
    ).toBe(2_000_000n)
  })

  test("adds the gas a chain takes for its data, and a quarter more, beside the cap", () => {
    const [deploy, install, operation] = build(plain)
    if (
      deploy === undefined ||
      install === undefined ||
      operation === undefined
    )
      throw new Error("No transactions.")
    // Arbitrum takes 3,000,000 gas for the data at a low base fee: more
    // than any cap, and the caps bound only what the transaction executes.
    const l1Gas = 3_000_000n
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 400_000n,
        l1Gas,
        transaction: deploy
      })
    ).toBe(500_000n + 3_750_000n)
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 1_300_000n,
        l1Gas,
        transaction: deploy
      })
    ).toBe(sliceWalletRelayLimits.deploymentGas + 3_750_000n)
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 800_000n,
        l1Gas,
        transaction: install
      })
    ).toBe(sliceWalletRelayLimits.installationGas + 3_750_000n)
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 90_000n,
        l1Gas,
        transaction: operation
      })
    ).toBe(2_000_000n + 3_750_000n)
    // A quarter more, rounded up: 1.25 is 2.
    expect(
      getSliceWalletRelayGasLimit({
        gasUsed: 90_000n,
        l1Gas: 1n,
        transaction: operation
      })
    ).toBe(2_000_002n)
  })
})
