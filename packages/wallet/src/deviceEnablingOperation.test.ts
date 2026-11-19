import { describe, expect, test } from "bun:test"
import {
  type Address,
  concat,
  encodeFunctionData,
  type Hex,
  numberToHex,
  pad
} from "viem"
import { entryPoint09Address } from "viem/account-abstraction"
import { anvil, base } from "viem/chains"
import { encodeKernelCalls } from "./kernel/execution"
import {
  buildSliceWalletAccountTargetMarkerCalls,
  sliceWalletAccountTargetVersionKey
} from "./protocol/accountTargetMarkers"
import {
  encodeSliceWalletDeviceApprovalBurnCall,
  getSliceWalletDeviceInstallNonceKey,
  getSliceWalletDevicePermissionData,
  getSliceWalletDevicePermissionId
} from "./protocol/devicePermission"
import {
  isAcceptedSliceUserOperation,
  isAcceptedSliceWalletSenderUserOperation,
  isSliceWalletChainAgnosticEnableNonce,
  parseSliceWalletDeviceEnablingUserOperation,
  type SliceSenderAccountSnapshot,
  type SliceUserOperation,
  sliceKernelAddresses
} from "./protocol/execution"
import {
  getSliceWalletChainPolicy,
  sliceKernelRootValidatorAddress,
  sliceWalletKernelAddresses
} from "./protocol/index"
import {
  encodeKernelEnableSignature,
  encodeKernelPermissionSignature,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  getKernelStakerFactoryArgs,
  kernelFactoryAbi,
  kernelPermissionExecuteSelector,
  kernelValidationManagementAbi
} from "./protocol/kernel"
import type { SliceKernelInstall } from "./protocol/types/kernel"
import {
  getSliceWalletSimulationSignature,
  getSliceWalletSimulationValidatorAddresses,
  isSliceWalletSimulationSignature
} from "./simulationExecution"

const sender = "0x00000000000000000000000000000000000000a1" as Address
const credential = {
  credentialIdHash: `0x${"11".repeat(32)}` as Hex,
  publicKey: `0x04${"22".repeat(32)}${"33".repeat(32)}` as Hex
}
const other = {
  credentialIdHash: `0x${"44".repeat(32)}` as Hex,
  publicKey: `0x04${"55".repeat(32)}${"66".repeat(32)}` as Hex
}
const permission = getSliceWalletDevicePermissionData(credential)
const packages = getKernelPermissionInstalls(permission)
const installNonce = (approvalIndex = 0, permissionId: Hex = permission.id) =>
  getSliceWalletDeviceInstallNonceKey({ approvalIndex, permissionId }) << 64n
const deviceSignature = encodeKernelPermissionSignature({
  policySignatures: ["0x"],
  signerSignature: "0xdeadbeef"
})

const enablingNonce = ({
  customKey = 0n,
  permissionId = permission.id,
  sequence = 0n
}: {
  customKey?: bigint
  permissionId?: Hex
  sequence?: bigint
} = {}) =>
  (getKernelPermissionNonceKey({
    customKey,
    enable: true,
    enableReplayable: true,
    permissionId
  }) <<
    64n) |
  sequence

const envelope = (
  overrides: {
    enableSignature?: Hex
    installNonce?: bigint
    packages?: readonly SliceKernelInstall[]
  } = {}
) =>
  encodeKernelEnableSignature({
    enableSignature: overrides.enableSignature ?? "0xa11ce0",
    installNonce: overrides.installNonce ?? installNonce(),
    packages: overrides.packages ?? packages,
    userOperationSignature: deviceSignature
  })

const installGrant = encodeFunctionData({
  abi: kernelValidationManagementAbi,
  functionName: "installModule",
  args: [
    [
      {
        internalData: "0x12345678",
        module: sliceWalletKernelAddresses.devicePolicy,
        moduleData: "0x",
        moduleType: 5n
      },
      {
        internalData: concat(["0x12345678", kernelPermissionExecuteSelector]),
        module: sliceWalletKernelAddresses.weightedSigner,
        moduleData: "0x",
        moduleType: 6n
      }
    ]
  ]
})
const administration = encodeKernelCalls([{ data: installGrant, to: sender }])

const operation = (
  overrides: Partial<SliceUserOperation> & { nonce?: Hex } = {}
): SliceUserOperation => ({
  callData: administration,
  nonce: numberToHex(enablingNonce()),
  sender,
  signature: envelope(),
  ...overrides
})

/** Runtime code of accounts deployed by the pinned Slice Kernel factory. */
const kernelProxyCode =
  "0x363d3d373d3d363d7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc545af43d6000803e6038573d6000fd5b3d6000f3" satisfies Hex
const deployed: SliceSenderAccountSnapshot = {
  code: kernelProxyCode,
  erc1967Implementation: pad(sliceKernelAddresses.implementation, { size: 32 })
}
const undeployed: SliceSenderAccountSnapshot = {
  code: "0x",
  erc1967Implementation: pad("0x00", { size: 32 })
}
const localStaker = getSliceWalletChainPolicy(anvil.id).contracts.sliceStaker
  .address
if (localStaker === null) throw new Error("Anvil's Slice Staker is missing.")
const deployment = getKernelStakerFactoryArgs({
  factory: sliceKernelAddresses.factory,
  factoryData: encodeFunctionData({
    abi: kernelFactoryAbi,
    args: [
      [
        {
          internalData: "0x",
          module: sliceKernelRootValidatorAddress,
          moduleData: "0x1234",
          moduleType: 1n
        }
      ],
      0n
    ],
    functionName: "deploy"
  }),
  staker: localStaker
})

describe("a device passkey's enabling operation, as a relay reads it", () => {
  test("names the passkey, its approval and its permission", () => {
    expect(
      parseSliceWalletDeviceEnablingUserOperation(
        operation({
          nonce: numberToHex(enablingNonce({ sequence: 3n })),
          signature: envelope({ installNonce: installNonce(2) })
        })
      )
    ).toEqual({
      approvalIndex: 2,
      approvalSignature: "0xa11ce0",
      credential,
      installNonce: installNonce(2),
      permissionId: getSliceWalletDevicePermissionId(
        credential.credentialIdHash
      ),
      userOperationSignature: deviceSignature
    })
  })

  const [policy, signer] = packages
  if (policy === undefined || signer === undefined)
    throw new Error("The device permission is two packages.")
  const foreign = getKernelPermissionInstalls(
    getSliceWalletDevicePermissionData(other)
  )
  const refused: readonly [string, Partial<SliceUserOperation>][] = [
    [
      "another policy module",
      {
        signature: envelope({
          packages: [
            { ...policy, module: sliceWalletKernelAddresses.scopedCallPolicy },
            signer
          ]
        })
      }
    ],
    [
      "another signer module",
      {
        signature: envelope({
          packages: [
            policy,
            {
              ...signer,
              module: sliceWalletKernelAddresses.cosignedCheckoutSigner
            }
          ]
        })
      }
    ],
    [
      "a policy that is given data",
      {
        signature: envelope({
          packages: [
            { ...policy, moduleData: concat([policy.moduleData, "0x01"]) },
            signer
          ]
        })
      }
    ],
    [
      "a signer allowed another selector",
      {
        signature: envelope({
          packages: [
            policy,
            {
              ...signer,
              internalData: concat([permission.id, "0xdeadbeef"])
            }
          ]
        })
      }
    ],
    [
      "two permissions",
      { signature: envelope({ packages: [...packages, ...foreign] }) }
    ],
    [
      "a validator installed beside the permission",
      {
        signature: envelope({
          packages: [
            ...packages,
            {
              internalData: "0x",
              module: sliceKernelRootValidatorAddress,
              moduleData: "0x1234",
              moduleType: 1n
            }
          ]
        })
      }
    ],
    [
      "a validator alone",
      {
        signature: envelope({
          packages: [
            {
              internalData: "0x",
              module: sliceKernelRootValidatorAddress,
              moduleData: "0x1234",
              moduleType: 1n
            }
          ]
        })
      }
    ],
    ["the signer alone", { signature: envelope({ packages: [signer] }) }],
    [
      "another passkey's permission under this nonce",
      { signature: envelope({ packages: foreign }) }
    ],
    [
      "an approval on the app grants' key",
      { signature: envelope({ installNonce: 0n }) }
    ],
    [
      "an approval on another permission's key",
      {
        signature: envelope({
          installNonce: installNonce(
            0,
            getSliceWalletDevicePermissionId(other.credentialIdHash)
          )
        })
      }
    ],
    [
      "an approval past its key's first nonce",
      { signature: envelope({ installNonce: installNonce() + 1n }) }
    ],
    ["no approval", { signature: envelope({ enableSignature: "0x" }) }],
    [
      "an approval too long to be a passkey's",
      { signature: envelope({ enableSignature: `0x${"00".repeat(4_097)}` }) }
    ],
    ["bytes after the envelope", { signature: concat([envelope(), "0x00"]) }],
    ["no signature", { signature: undefined }],
    ["a bare signature", { signature: deviceSignature }],
    [
      "a nonce key of its own",
      { nonce: numberToHex(enablingNonce({ customKey: 1n })) }
    ],
    [
      "bytes set after the permission id",
      { nonce: numberToHex(enablingNonce() | (1n << 100n)) }
    ],
    [
      "the chain-bound enable mode (0x08)",
      {
        nonce: numberToHex(
          getKernelPermissionNonceKey({
            enable: true,
            permissionId: permission.id
          }) << 64n
        )
      }
    ],
    [
      "the replayable enable mode (0x4c)",
      {
        nonce: numberToHex(
          getKernelPermissionNonceKey({
            enable: true,
            enableReplayable: true,
            permissionId: permission.id,
            replayable: true
          }) << 64n
        )
      }
    ],
    [
      "a mode byte with another bit set (0x1c)",
      { nonce: numberToHex(enablingNonce() | (0x10n << 248n)) }
    ],
    [
      "a validator's nonce in mode 0x0c",
      {
        nonce: numberToHex(
          (0x0cn << 248n) |
            (0x01n << 240n) |
            (BigInt(sliceKernelRootValidatorAddress) << 80n)
        )
      }
    ]
  ]
  for (const [name, overrides] of refused) {
    test(`is not ${name}`, () => {
      expect(
        parseSliceWalletDeviceEnablingUserOperation(operation(overrides))
      ).toBeNull()
    })
  }

  test("tells which nonces carry an approval without a chain id", () => {
    expect(isSliceWalletChainAgnosticEnableNonce(enablingNonce())).toBe(true)
    expect(
      isSliceWalletChainAgnosticEnableNonce(enablingNonce() | (0x10n << 248n))
    ).toBe(true)
    expect(
      isSliceWalletChainAgnosticEnableNonce(
        getKernelPermissionNonceKey({
          enable: true,
          enableReplayable: true,
          permissionId: permission.id,
          replayable: true
        }) << 64n
      )
    ).toBe(true)
    for (const plain of [
      0n,
      getKernelPermissionNonceKey({ permissionId: permission.id }) << 64n,
      getKernelPermissionNonceKey({
        enable: true,
        permissionId: permission.id
      }) << 64n,
      getKernelPermissionNonceKey({
        permissionId: permission.id,
        replayable: true
      }) << 64n
    ])
      expect(isSliceWalletChainAgnosticEnableNonce(plain)).toBe(false)
    // What can't be read is never waved through.
    expect(isSliceWalletChainAgnosticEnableNonce("0xzz" as Hex)).toBe(true)
  })
})

describe("the public wallet bundler's admission", () => {
  const accepts = (
    userOperation: SliceUserOperation,
    snapshot = deployed,
    chainId: number = base.id
  ) =>
    isAcceptedSliceWalletSenderUserOperation({
      acceptedChainIds: [chainId],
      chainId,
      entryPoint: entryPoint09Address,
      fetchSenderAccount: async () => snapshot,
      userOperation
    })

  test("takes a device's enabling operation, deployed or deploying", async () => {
    expect(await accepts(operation())).toBe(true)
    expect(
      await accepts(operation({ ...deployment }), undeployed, anvil.id)
    ).toBe(true)
  })

  test("refuses mode 0x0c for anything but one device permission", async () => {
    const [policy, signer] = packages
    if (policy === undefined || signer === undefined) throw new Error("two")
    for (const signature of [
      envelope({
        packages: [
          ...packages,
          ...getKernelPermissionInstalls(
            getSliceWalletDevicePermissionData(other)
          )
        ]
      }),
      envelope({
        packages: [
          policy,
          {
            ...signer,
            module: sliceWalletKernelAddresses.cosignedCheckoutSigner
          }
        ]
      }),
      envelope({ installNonce: 0n }),
      deviceSignature
    ])
      expect(await accepts(operation({ signature }))).toBe(false)
    expect(
      await accepts(
        operation({ nonce: numberToHex(enablingNonce() | (0x40n << 248n)) })
      )
    ).toBe(false)
  })

  test("still takes every other nonce of a canonical account as before", async () => {
    for (const nonce of [
      0n,
      getKernelPermissionNonceKey({ permissionId: permission.id }) << 64n,
      getKernelPermissionNonceKey({
        enable: true,
        permissionId: permission.id
      }) << 64n
    ])
      expect(
        await accepts(
          operation({ nonce: numberToHex(nonce), signature: "0x1234" })
        )
      ).toBe(true)
  })
})

describe("the sponsorship policy", () => {
  const sponsors = (
    userOperation: SliceUserOperation,
    {
      chainId = base.id,
      snapshot = deployed
    }: { chainId?: number; snapshot?: SliceSenderAccountSnapshot } = {}
  ) =>
    isAcceptedSliceUserOperation({
      acceptedChainIds: [chainId],
      chainId,
      entryPoint: entryPoint09Address,
      fetchSenderAccount: async () => snapshot,
      requireVerifiedSender: true,
      userOperation
    })

  test("judges an enabling operation's calls as the root's, through execute", async () => {
    expect(await sponsors(operation())).toBe(true)
    expect(
      await sponsors(operation({ ...deployment }), {
        chainId: anvil.id,
        snapshot: undeployed
      })
    ).toBe(true)
    // Kernel takes no direct self-call from a permission.
    expect(await sponsors(operation({ callData: installGrant }))).toBe(false)
    // An account whose code is not Slice's Kernel declares nothing.
    expect(
      await sponsors(operation(), {
        snapshot: { ...deployed, code: "0x6000" }
      })
    ).toBe(false)
  })

  test("refuses mode 0x0c for anything but one device permission", async () => {
    expect(
      await sponsors(operation({ signature: envelope({ installNonce: 0n }) }))
    ).toBe(false)
    expect(
      await sponsors(
        operation({
          signature: envelope({
            packages: [
              ...packages,
              ...getKernelPermissionInstalls(
                getSliceWalletDevicePermissionData(other)
              )
            ]
          })
        })
      )
    ).toBe(false)
  })

  test("takes a change that carries the target's markers and ends a device's approval, from the root or an enabling device", async () => {
    const change = [
      { data: installGrant, to: sender },
      encodeSliceWalletDeviceApprovalBurnCall({
        account: sender,
        permissionId: getSliceWalletDevicePermissionId(other.credentialIdHash)
      }),
      ...buildSliceWalletAccountTargetMarkerCalls({
        account: sender,
        targetHash: `0x${"7e".repeat(32)}`,
        version: 4
      })
    ]
    const setNonce = (key: bigint, sequence = 1n) => ({
      data: encodeFunctionData({
        abi: kernelValidationManagementAbi,
        args: [key, sequence],
        functionName: "setNonce"
      }),
      to: sender
    })
    for (const signed of [
      // The device's first operation, and the root's own.
      {},
      { nonce: numberToHex(0n), signature: "0x1234" as Hex }
    ]) {
      expect(
        await sponsors(
          operation({ ...signed, callData: encodeKernelCalls(change) })
        )
      ).toBe(true)
      // The same change with one more key of the account's set: any key
      // that is none of the four kinds, or a sequence one has no use for.
      for (const refused of [
        setNonce(1n),
        setNonce(4n << 184n),
        setNonce(sliceWalletAccountTargetVersionKey | 1n),
        setNonce(
          getSliceWalletDeviceInstallNonceKey({ permissionId: permission.id }),
          2n
        )
      ])
        expect(
          await sponsors(
            operation({
              ...signed,
              callData: encodeKernelCalls([...change, refused])
            })
          )
        ).toBe(false)
    }
    // An installed device's own nonce still administers nothing here.
    expect(
      await sponsors(
        operation({
          callData: encodeKernelCalls(change),
          nonce: numberToHex(
            getKernelPermissionNonceKey({ permissionId: permission.id }) << 64n
          ),
          signature: deviceSignature
        })
      )
    ).toBe(false)
  })

  test("an installed permission's nonce administers nothing, as before", async () => {
    expect(
      await sponsors(
        operation({
          nonce: numberToHex(
            getKernelPermissionNonceKey({ permissionId: permission.id }) << 64n
          ),
          signature: deviceSignature
        })
      )
    ).toBe(false)
  })

  test("takes an installed device passkey's account change once the caller knows its permission for one of the account's devices", async () => {
    // Signed by the device's installed permission (mode 0x00), as its
    // payments are once the chain holds it: turning Faster checkout on, say.
    const installed = (callData: Hex = administration) =>
      operation({
        callData,
        nonce: numberToHex(
          getKernelPermissionNonceKey({ permissionId: permission.id }) << 64n
        ),
        signature: deviceSignature
      })
    const asked: Hex[] = []
    const knowing = (known: boolean, userOperation = installed()) =>
      isAcceptedSliceUserOperation({
        acceptedChainIds: [base.id],
        chainId: base.id,
        entryPoint: entryPoint09Address,
        fetchSenderAccount: async () => deployed,
        isDevicePermission: async ({ account, permissionId }) => {
          expect(account).toBe(sender)
          asked.push(permissionId.toLowerCase() as Hex)
          return known
        },
        requireVerifiedSender: true,
        userOperation
      })
    // A permission's nonce alone says nothing of its policy.
    expect(await sponsors(installed())).toBe(false)
    expect(await knowing(false)).toBe(false)
    expect(await knowing(true)).toBe(true)
    expect(asked).toEqual([
      permission.id.toLowerCase() as Hex,
      permission.id.toLowerCase() as Hex
    ])
    // A device's calls elsewhere stay as unsponsored as anyone's.
    expect(
      await knowing(
        true,
        installed(
          encodeKernelCalls([
            {
              data: "0x1234",
              to: other.credentialIdHash.slice(0, 42) as Address
            }
          ])
        )
      )
    ).toBe(false)
  })
})

describe("simulating a device's enabling operation", () => {
  const nonce = enablingNonce()

  test("stubs the permission's signer and keeps the root's check", () => {
    expect(getSliceWalletSimulationValidatorAddresses(nonce)).toEqual([
      sliceWalletKernelAddresses.cosignedCheckoutSigner,
      sliceWalletKernelAddresses.webAuthnSigner
    ])
    expect(() =>
      getSliceWalletSimulationValidatorAddresses(nonce | (0x40n << 248n))
    ).toThrow("Wallet simulation does not support this validation mode.")
  })

  test("swaps the device's signature alone", () => {
    const simulated = getSliceWalletSimulationSignature(
      nonce,
      undefined,
      envelope()
    )
    const parsed = parseSliceWalletDeviceEnablingUserOperation({
      nonce,
      signature: simulated
    })
    expect(parsed?.approvalSignature).toBe("0xa11ce0")
    expect(parsed?.installNonce).toBe(installNonce())
    expect(parsed?.credential).toEqual(credential)
    expect(parsed?.userOperationSignature).not.toBe(deviceSignature)
    expect(isSliceWalletSimulationSignature(nonce, simulated)).toBe(true)
    expect(isSliceWalletSimulationSignature(nonce, envelope())).toBe(false)
  })

  test("needs the prepared signature, and only a device's", () => {
    expect(() => getSliceWalletSimulationSignature(nonce)).toThrow(
      "Wallet enable-mode simulation requires its prepared signature."
    )
    expect(() =>
      getSliceWalletSimulationSignature(
        nonce,
        undefined,
        envelope({ installNonce: 0n })
      )
    ).toThrow("Wallet enable-mode simulation requires its prepared signature.")
  })
})
