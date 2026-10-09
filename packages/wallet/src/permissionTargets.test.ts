import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  custom,
  decodeAbiParameters,
  type Hex,
  isAddressEqual,
  toFunctionSelector,
  zeroAddress
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import {
  createSliceWalletDeviceValidator,
  toSliceWalletDeviceSigner
} from "./deviceValidator"
import {
  getSliceWalletChainPolicy,
  sliceWalletChainManifests
} from "./protocol/chains"
import {
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor
} from "./protocol/execution/commerce/policies"
import {
  kernelCallPolicyPermissionsAbiParameter,
  kernelWebAuthnValidatorLifecycleAbi
} from "./protocol/kernel/abi"
import {
  createErc20ApproveCallRule,
  createErc20TransferCallRule,
  createNativeTransferCallRule,
  toWalletPermissionPolicies
} from "./protocol/policy"
import {
  createRecoveryPermission,
  createSliceWalletRecoveryKeyGuardians
} from "./protocol/recovery"
import type { SliceKernelPolicy } from "./protocol/types/kernel"
import type {
  WalletPolicyCallRule,
  WalletPolicyDescriptor
} from "./protocol/types/policy"
import {
  sliceWalletInfrastructureAddresses,
  sliceWalletInfrastructureSelectors
} from "./protocol/walletInfrastructure"

// ToB kernel-7579-plugins findings 15, 21 and 22: Kernel c960b42 does not bind
// a module's own permission id to the permission that installed it, so any
// permission that can make the account call a module could rewrite another
// permission's module state. ZeroDev's mitigation (DefaultSecurityHook) cannot
// install on Kernel v4, so the guard is Slice's: no call rule may reach the
// wallet's contracts or the account itself. `normalizeWalletPolicyDescriptor`
// refuses one for every grant (the generic grants apps request included), and
// these tests run every permission builder against the same rule.

const chainId = 8453
const account = "0x2222222222222222222222222222222222222222" as Address
const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as Address
const recipient = "0x1111111111111111111111111111111111111111" as Address
const manifest = getSliceWalletChainPolicy(chainId)
const refusal = "cannot reach the account or its wallet contracts"

type Rule = { selector: Hex; target: Address }

/**
 * The documented exceptions, each exact (never a wildcard). Slice builds the
 * recovery permission itself (`createRecoveryCallPolicy`), never through a
 * wallet policy descriptor, so the guard never sees these rules:
 * - Recovery records its own proposal with TimelockPolicy's `createProposal`;
 *   the timelock refuses one for another permission's id, or outside the
 *   operation it validated.
 * - Recovery's execution uninstalls and installs the WebAuthn root validator:
 *   that rotation is what recovery is for, and it runs only after the
 *   timelock's delay, unless the account cancels it.
 * The device permission (SudoPolicy, no CallPolicy, built by
 * `createSliceWalletDeviceValidator`) is root-equivalent by design and has no
 * rules: see the device test below.
 */
const recoveryExceptions: readonly Rule[] = [
  {
    selector: toFunctionSelector("createProposal(bytes32,bytes,uint256)"),
    target: manifest.contracts.timelockPolicy.address
  },
  ...kernelWebAuthnValidatorLifecycleAbi.map((item) => ({
    selector: toFunctionSelector(item),
    target: manifest.contracts.webAuthnRootValidator.address
  }))
]

const callRules = (policies: readonly SliceKernelPolicy[]): Rule[] =>
  policies
    .filter((policy) =>
      isAddressEqual(policy.address, manifest.contracts.callPolicy.address)
    )
    .flatMap((policy) => {
      const [permissions] = decodeAbiParameters(
        [kernelCallPolicyPermissionsAbiParameter],
        policy.data
      )
      return permissions.map(({ selector, target }) => ({ selector, target }))
    })

const isException = (rule: Rule, exceptions: readonly Rule[]) =>
  exceptions.some(
    (exception) =>
      isAddressEqual(exception.target, rule.target) &&
      exception.selector.toLowerCase() === rule.selector.toLowerCase()
  )

const reachingInfrastructure = (
  rules: readonly Rule[],
  exceptions: readonly Rule[] = []
) =>
  rules.filter((rule) =>
    isAddressEqual(rule.target, zeroAddress)
      ? sliceWalletInfrastructureSelectors.has(
          rule.selector.toLowerCase() as Hex
        )
      : !isException(rule, exceptions) &&
        [...sliceWalletInfrastructureAddresses, account].some((address) =>
          isAddressEqual(address, rule.target)
        )
  )

const window = { validAfter: 1_999_996_400, validUntil: 2_000_000_000 }

const descriptor = (
  calls: readonly WalletPolicyCallRule[],
  grantKind: WalletPolicyDescriptor["grantKind"] = "generic"
): WalletPolicyDescriptor => ({
  account,
  calls: [...calls],
  chainId,
  grantKind,
  rateLimit: { count: 1, intervalSec: 60 },
  version: 1,
  ...window
})

describe("the wallet's infrastructure", () => {
  test("names every contract of every chain and the Kernel addresses", () => {
    for (const chainManifest of Object.values(sliceWalletChainManifests)) {
      for (const { address } of Object.values(chainManifest.contracts)) {
        if (address === null) continue
        expect(
          sliceWalletInfrastructureAddresses.some((candidate) =>
            isAddressEqual(candidate, address)
          )
        ).toBe(true)
      }
    }
  })

  test("answers to every module lifecycle, Kernel management and EntryPoint function", () => {
    const packedUserOperation =
      "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
    for (const signature of [
      "onInstall(bytes)",
      "onUninstall(bytes)",
      "installModule(uint256,address,bytes)",
      "installModule((uint256,address,bytes,bytes)[])",
      "installModule(bool,uint256,(uint256,address,bytes,bytes)[],bytes)",
      "uninstallModule(uint256,address,bytes)",
      "setRoot(bytes21)",
      "setRoot((uint256,address,bytes,bytes)[],bool,bytes)",
      "grantAccess(bytes21,bytes)",
      "setNonce(uint192,uint64)",
      "setValidNonceFrom(uint64)",
      "upgradeToAndCall(address,bytes)",
      "execute(bytes32,bytes)",
      "executeFromExecutor(bytes32,bytes)",
      `executeUserOp(${packedUserOperation},bytes32)`,
      `checkUserOpPolicy(bytes32,${packedUserOperation})`,
      `checkUserOpSignature(bytes32,${packedUserOperation},bytes32)`,
      "createProposal(bytes32,bytes,uint256)",
      "cancelProposal(bytes32,address,bytes,uint256)",
      "incrementNonce(uint192)",
      "depositTo(address)",
      "withdrawTo(address,uint256)",
      "approveFactory(address,bool)"
    ])
      expect(
        sliceWalletInfrastructureSelectors.has(
          toFunctionSelector(signature).toLowerCase() as Hex
        )
      ).toBe(true)
  })
})

describe("permission builders never reach the wallet's contracts", () => {
  test("recovery reaches only its documented exceptions", () => {
    const recovery = createRecoveryPermission({
      chainId,
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(recipient)
    })
    const rules = callRules(recovery.policies)
    expect(rules).toHaveLength(recoveryExceptions.length)
    expect(reachingInfrastructure(rules, recoveryExceptions)).toEqual([])
    expect(
      rules.some(({ target }) => isAddressEqual(target, zeroAddress))
    ).toBe(false)
  })

  test("generic app grants", () => {
    const policies = toWalletPermissionPolicies(
      descriptor([
        createErc20TransferCallRule({
          maximumAmount: 10n,
          recipient,
          token: usdc
        }),
        createErc20ApproveCallRule({
          maximumAmount: 10n,
          spender: recipient,
          token: usdc
        }),
        createNativeTransferCallRule({ maximumValue: 1n, recipient })
      ])
    )
    expect(reachingInfrastructure(callRules(policies))).toEqual([])
  })

  test("checkout grants, with their wildcard approval and with a token list", () => {
    for (const tokenAddresses of [undefined, [usdc]]) {
      const policies = toWalletPermissionPolicies(
        createSliceCheckoutPolicyDescriptor({
          account,
          chainId,
          expiresAt: window.validUntil,
          startsAt: window.validAfter,
          ...(tokenAddresses === undefined ? {} : { tokenAddresses })
        })
      )
      expect(reachingInfrastructure(callRules(policies))).toEqual([])
    }
  })

  test("store management grants, with their wildcard Slicer calls", () => {
    const policies = toWalletPermissionPolicies(
      createSliceStoreManagementPolicyDescriptor({
        account,
        chainId,
        expiresAt: window.validUntil,
        startsAt: window.validAfter
      })
    )
    expect(reachingInfrastructure(callRules(policies))).toEqual([])
  })

  test("the device permission is root-equivalent by design: SudoPolicy, no rules", async () => {
    const credential = {
      credentialIdHash: `0x${"66".repeat(32)}`,
      publicKey: `0x04${"55".repeat(64)}`
    } as const
    const device = await createSliceWalletDeviceValidator({
      chainId,
      client: createPublicClient({
        chain: base,
        transport: custom({
          request: async () => {
            throw new Error("The device permission is built offline.")
          }
        })
      }),
      credential,
      signer: toSliceWalletDeviceSigner({
        account: privateKeyToAccount(`0x${"11".repeat(32)}`),
        credential
      })
    })
    expect(device.policies.map(({ address }) => address)).toEqual([
      manifest.contracts.sudoPolicy.address
    ])
    expect(callRules(device.policies)).toEqual([])
  })
})

describe("no wallet policy rule may reach the wallet", () => {
  test("refuses the account as a target", () => {
    for (const rule of [
      createErc20TransferCallRule({
        maximumAmount: 10n,
        recipient,
        token: account
      }),
      createNativeTransferCallRule({ maximumValue: 1n, recipient: account })
    ])
      expect(() => toWalletPermissionPolicies(descriptor([rule]))).toThrow(
        refusal
      )
    expect(() =>
      toWalletPermissionPolicies(
        createSliceCheckoutPolicyDescriptor({
          account,
          chainId,
          expiresAt: window.validUntil,
          startsAt: window.validAfter,
          tokenAddresses: [account]
        })
      )
    ).toThrow(refusal)
  })

  test("refuses every contract of every chain as a target", () => {
    for (const [chain, chainManifest] of Object.entries(
      sliceWalletChainManifests
    )) {
      for (const [name, { address }] of Object.entries(
        chainManifest.contracts
      )) {
        if (address === null) continue
        expect(
          () =>
            toWalletPermissionPolicies({
              ...descriptor([
                createErc20TransferCallRule({
                  maximumAmount: 10n,
                  recipient,
                  token: address
                })
              ]),
              chainId: Number(chain)
            }),
          `${name} on chain ${chain}`
        ).toThrow(refusal)
      }
    }
  })

  test("refuses a wildcard target with a selector the wallet answers to", () => {
    for (const signature of [
      "onInstall(bytes)",
      "onUninstall(bytes)",
      "installModule(uint256,address,bytes)",
      "uninstallModule(uint256,address,bytes)",
      "setRoot(bytes21)",
      "upgradeToAndCall(address,bytes)",
      "execute(bytes32,bytes)",
      "incrementNonce(uint192)",
      "createProposal(bytes32,bytes,uint256)"
    ]) {
      expect(() =>
        toWalletPermissionPolicies(
          descriptor(
            [
              {
                parameterRules: [],
                selector: toFunctionSelector(signature),
                target: zeroAddress,
                valueLimit: 0n
              }
            ],
            "management"
          )
        )
      ).toThrow(refusal)
    }
  })
})
