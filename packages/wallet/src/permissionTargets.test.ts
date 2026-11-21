import { describe, expect, test } from "bun:test"
import {
  type Address,
  createPublicClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  isAddressEqual,
  pad,
  slice,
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
  sliceWalletAuthorizationContractAddresses,
  sliceWalletChainManifests
} from "./protocol/chains"
import {
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor
} from "./protocol/execution/commerce/policies"
import {
  kernelCallPolicyPermissionsAbiParameter,
  kernelValidationManagementAbi,
  kernelValidatorLifecycleAbi
} from "./protocol/kernel/abi"
import {
  encodeSliceWalletCosignedSessionSignerData,
  encodeSliceWalletPermissionInstallCall
} from "./protocol/permission"
import {
  assertWalletPermissionSignsNoMessages,
  createErc20ApproveCallRule,
  createErc20TransferCallRule,
  createNativeTransferCallRule,
  getWalletPermissionId,
  toWalletPermissionPolicies,
  walletPermissionPoliciesRefuseSignatures
} from "./protocol/policy"
import {
  createRecoveryPermission,
  createSliceWalletRecoveryKeyGuardians
} from "./protocol/recovery"
import type { SliceWalletFrameSession } from "./protocol/types/frame"
import type { SliceKernelPolicy } from "./protocol/types/kernel"
import type {
  WalletPolicyCallRule,
  WalletPolicyDescriptor
} from "./protocol/types/policy"
import {
  isSliceWalletInfrastructureCall,
  isSliceWalletInfrastructureTarget,
  sliceWalletInfrastructureAddresses,
  sliceWalletInfrastructureSelectors
} from "./protocol/walletInfrastructure"

// Kernel c960b42 does not bind a module's permission id to the permission that
// installed it, so no call rule may reach the wallet's contracts or the account
// itself. `normalizeWalletPolicyDescriptor` refuses one for every grant, and
// these tests run every permission builder against that rule.
//
// Kernel c960b42 accepts an ERC-1271 signature from any installed permission
// whose policies and signer accept it. `toWalletPermissionPolicies` ends every
// app grant with DenySignaturePolicy, and `assertWalletPermissionSignsNoMessages`
// refuses a grant whose key could sign. The last tests run every permission
// builder through it: only a device passkey's permission signs messages for the
// account.

const chainId = 8453
const account = "0x2222222222222222222222222222222222222222" as Address
const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as Address
const recipient = "0x1111111111111111111111111111111111111111" as Address
const manifest = getSliceWalletChainPolicy(chainId)
const refusal = "cannot reach the account or its wallet contracts"
const { authorizationRevocationRegistry, delegationVerifier } =
  sliceWalletAuthorizationContractAddresses
/** The calls that end an account's grants or revoke one of them. */
const revocationSelectors = ["advanceEpoch()", "revoke(bytes32)"].map(
  (signature) => toFunctionSelector(signature)
)

type Rule = { selector: Hex; target: Address }

/**
 * The documented exceptions, each exact (never a wildcard). Slice builds the
 * recovery permission itself (`createRecoveryCallPolicy`), never through a
 * wallet policy descriptor, so the guard never sees these rules:
 * - Recovery records its own proposal with TimelockPolicy's `createProposal`;
 *   the timelock refuses one for another permission's id, or outside the
 *   operation it validated.
 * - Recovery's execution uninstalls and installs the root (WeightedValidator):
 *   that rotation is what recovery is for, and it runs only after the
 *   timelock's delay, unless the account cancels it.
 * The device permission (DevicePolicy, no ScopedCallPolicy, built by
 * `createSliceWalletDeviceValidator`) is root-equivalent by design and has no
 * rules: see the device test below.
 */
const recoveryExceptions: readonly Rule[] = [
  {
    selector: toFunctionSelector("createProposal(bytes32,bytes,uint256)"),
    target: manifest.contracts.timelockPolicy.address
  },
  ...kernelValidatorLifecycleAbi.map((item) => ({
    selector: toFunctionSelector(item),
    target: manifest.contracts.weightedValidator.address
  }))
]

const callRules = (policies: readonly SliceKernelPolicy[]): Rule[] =>
  policies
    .filter((policy) =>
      isAddressEqual(
        policy.address,
        manifest.contracts.scopedCallPolicy.address
      )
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

const devicePermission = () => {
  const credential = {
    credentialIdHash: `0x${"66".repeat(32)}`,
    publicKey: `0x04${"55".repeat(64)}`
  } as const
  return createSliceWalletDeviceValidator({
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
}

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

  test("names the authorization chain's contracts, which no manifest lists", () => {
    for (const target of [authorizationRevocationRegistry, delegationVerifier])
      expect(isSliceWalletInfrastructureTarget({ account, target })).toBe(true)
    for (const selector of revocationSelectors)
      expect(
        isSliceWalletInfrastructureCall({
          account,
          selector,
          target: authorizationRevocationRegistry,
          wildcard: zeroAddress
        })
      ).toBe(true)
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

  test("the device permission is root-equivalent by design: DevicePolicy, no rules", async () => {
    const device = await devicePermission()
    expect(device.policies.map(({ address }) => address)).toEqual([
      manifest.contracts.devicePolicy.address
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

  test("refuses the authorization chain's contracts as targets", () => {
    const rules: WalletPolicyCallRule[] = [
      ...revocationSelectors.map((selector) => ({
        parameterRules: [],
        selector,
        target: authorizationRevocationRegistry,
        valueLimit: 0n
      })),
      createErc20TransferCallRule({
        maximumAmount: 10n,
        recipient,
        token: delegationVerifier
      })
    ]
    for (const rule of rules)
      expect(() =>
        toWalletPermissionPolicies(descriptor([rule], "management"))
      ).toThrow(refusal)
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

describe("no permission but a device passkey's signs messages for the account", () => {
  const noConfiguration = "0x" as const
  const sessionPublicKey = `0x04${"33".repeat(64)}` as const
  const signerId = "0x4444444444444444444444444444444444444444" as Address
  const appPolicy = descriptor([
    createErc20TransferCallRule({ maximumAmount: 10n, recipient, token: usdc }),
    createNativeTransferCallRule({ maximumValue: 1n, recipient })
  ])
  const checkoutPolicy = createSliceCheckoutPolicyDescriptor({
    account,
    chainId,
    expiresAt: window.validUntil,
    startsAt: window.validAfter
  })

  /** The modules Kernel installs for a session, policies first, signer last. */
  const installedModules = (session: SliceWalletFrameSession) => {
    const decoded = decodeFunctionData({
      abi: kernelValidationManagementAbi,
      data: encodeSliceWalletPermissionInstallCall(session).data
    })
    if (decoded.functionName !== "installModule")
      throw new Error("Expected the permission's install packages.")
    return decoded.args[0].map(({ module, moduleData }) => ({
      address: module,
      // Each module's data follows its right-padded permission id.
      data: moduleData.length === 66 ? "0x" : slice(moduleData, 32),
      permissionId: slice(moduleData, 0, 32)
    }))
  }

  test("app grants explicitly deny account messages", () => {
    const policies = toWalletPermissionPolicies(appPolicy)
    expect(policies.map(({ address, kind }) => [kind, address])).toEqual([
      ["call", manifest.contracts.scopedCallPolicy.address],
      ["timestamp", manifest.contracts.timestampPolicy.address],
      ["rate-limit", manifest.contracts.rateLimitPolicy.address],
      ["deny-signature", manifest.contracts.denySignaturePolicy.address]
    ])
    expect(policies.at(-1)?.data).toBe(noConfiguration)
    expect(walletPermissionPoliciesRefuseSignatures(policies)).toBe(true)
  })

  test("what Kernel installs for an app grant carries it", () => {
    const permissionId = getWalletPermissionId(appPolicy, signerId)
    const modules = installedModules({
      account,
      chainId,
      expiresAt: window.validUntil,
      grantKind: "generic",
      permissionId,
      policy: appPolicy,
      publicKey: sessionPublicKey,
      signerId
    })
    expect(modules.map(({ address }) => address)).toEqual([
      manifest.contracts.scopedCallPolicy.address,
      manifest.contracts.timestampPolicy.address,
      manifest.contracts.rateLimitPolicy.address,
      manifest.contracts.denySignaturePolicy.address,
      manifest.contracts.webAuthnSigner.address
    ])
    expect(modules[3]).toEqual({
      address: manifest.contracts.denySignaturePolicy.address,
      data: noConfiguration,
      permissionId: pad(permissionId, { dir: "right", size: 32 })
    })
    expect(walletPermissionPoliciesRefuseSignatures(modules.slice(0, -1))).toBe(
      true
    )
  })

  test("the guard refuses an app grant without it, with configuration, or at another address", () => {
    const policies = toWalletPermissionPolicies(appPolicy)
    const withoutIt = policies.slice(0, -1)
    for (const unguarded of [
      withoutIt,
      [
        ...withoutIt,
        {
          address: manifest.contracts.denySignaturePolicy.address,
          data: encodeAbiParameters([{ type: "address[]" }], [[recipient]])
        }
      ],
      [...withoutIt, { address: recipient, data: noConfiguration }]
    ]) {
      expect(walletPermissionPoliciesRefuseSignatures(unguarded)).toBe(false)
      expect(() =>
        assertWalletPermissionSignsNoMessages({
          grantKind: "generic",
          policies: unguarded
        })
      ).toThrow("cannot sign messages for the account")
      // A co-signed key's signer, CosignedSessionSigner, refuses them itself.
      for (const grantKind of ["checkout", "management"] as const)
        expect(() =>
          assertWalletPermissionSignsNoMessages({
            grantKind,
            policies: unguarded
          })
        ).not.toThrow()
    }
    expect(() =>
      assertWalletPermissionSignsNoMessages({ grantKind: "generic", policies })
    ).not.toThrow()
  })

  test("store management grants refuse signatures through their signer, CosignedSessionSigner, with the session's co-signer", () => {
    const managementPolicy = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId,
      expiresAt: window.validUntil,
      startsAt: window.validAfter
    })
    // No DenySignaturePolicy: the signer answers no ERC-1271 request.
    const policies = toWalletPermissionPolicies(managementPolicy)
    expect(policies.map(({ address, kind }) => [kind, address])).toEqual([
      ["call", manifest.contracts.scopedCallPolicy.address],
      ["timestamp", manifest.contracts.timestampPolicy.address]
    ])
    expect(walletPermissionPoliciesRefuseSignatures(policies)).toBe(false)
    const permissionId = getWalletPermissionId(managementPolicy, signerId)
    const session = {
      account,
      chainId,
      coSignerAddress: recipient,
      expiresAt: window.validUntil,
      grantKind: "management",
      permissionId,
      policy: managementPolicy,
      publicKey: sessionPublicKey,
      signerId
    } satisfies SliceWalletFrameSession
    const modules = installedModules(session)
    expect(modules.map(({ address }) => address)).toEqual([
      manifest.contracts.scopedCallPolicy.address,
      manifest.contracts.timestampPolicy.address,
      manifest.contracts.cosignedSessionSigner.address,
      manifest.contracts.slicerRegistryHook.address
    ])
    // The 2-of-2 signer holds the key and the session's co-signer.
    expect(modules[2]).toEqual({
      address: manifest.contracts.cosignedSessionSigner.address,
      data: encodeSliceWalletCosignedSessionSignerData({
        coSignerAddress: recipient,
        publicKey: sessionPublicKey
      }),
      permissionId: pad(permissionId, { dir: "right", size: 32 })
    })
    // Its co-signer is the session's, never the zero address.
    expect(
      decodeAbiParameters(
        [{ type: "uint256" }, { type: "uint256" }, { type: "address" }],
        modules[2]?.data ?? "0x"
      )[2]
    ).toBe(recipient)
    // Without one, or with the zero address, there is no install.
    const { coSignerAddress: _coSignerAddress, ...withoutCoSigner } = session
    for (const unsigned of [
      withoutCoSigner,
      { ...session, coSignerAddress: zeroAddress }
    ])
      expect(() => installedModules(unsigned)).toThrow(
        "needs Slice's co-signer"
      )
  })

  test("recovery refuses signatures through TimelockPolicy", () => {
    const recovery = createRecoveryPermission({
      chainId,
      recoveryGuardians: createSliceWalletRecoveryKeyGuardians(recipient)
    })
    expect(
      recovery.policies.some(({ address }) =>
        isAddressEqual(address, manifest.contracts.timelockPolicy.address)
      )
    ).toBe(true)
    expect(walletPermissionPoliciesRefuseSignatures(recovery.policies)).toBe(
      true
    )
  })

  test("checkout grants refuse signatures through their signer, CosignedSessionSigner", () => {
    // Their policies let signatures through; the guard leaves them to the signer.
    expect(
      walletPermissionPoliciesRefuseSignatures(
        toWalletPermissionPolicies(checkoutPolicy)
      )
    ).toBe(false)
    const modules = installedModules({
      account,
      chainId,
      checkout: { allowanceUsdMicros: "25000000" },
      coSignerAddress: recipient,
      expiresAt: window.validUntil,
      grantKind: "checkout",
      permissionId: getWalletPermissionId(checkoutPolicy, signerId),
      policy: checkoutPolicy,
      publicKey: sessionPublicKey,
      signerId
    })
    expect(modules.at(-1)?.address).toBe(
      manifest.contracts.cosignedSessionSigner.address
    )
  })

  test("the device permission signs by design: nothing in it refuses", async () => {
    const device = await devicePermission()
    expect(walletPermissionPoliciesRefuseSignatures(device.policies)).toBe(
      false
    )
    expect(device.signer.address).toBe(
      manifest.contracts.webAuthnSigner.address
    )
  })
})
