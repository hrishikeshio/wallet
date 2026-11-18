import { describe, expect, test } from "bun:test"
import { iEntryPointAbi } from "@slicekit/abi/wallet"
import {
  concat,
  createPublicClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  type Hex,
  hashTypedData,
  hexToNumber,
  hexToString,
  keccak256,
  size,
  slice,
  stringToHex,
  zeroHash
} from "viem"
import type { UserOperation } from "viem/account-abstraction"
import { privateKeyToAccount } from "viem/accounts"
import { base } from "viem/chains"
import { SliceWalletExecutionKeyRemovedError } from "../execution/utils/slicePermissionErrors"
import {
  type SliceKernelPermission,
  type SliceKernelValidator,
  type SliceWalletKernelTypedDataValue,
  sliceWalletKernelAddresses
} from "../protocol/index"
import {
  decodeKernelNonce,
  encodeKernelPermissionUninstallCalls,
  getKernelChainAgnosticUserOperationHash,
  getKernelPermissionInstalls,
  getKernelPermissionNonceKey,
  getKernelReplayableRootNonceKey,
  getKernelRootNonceKey,
  getKernelValidatorNonceKey,
  kernelAccountAbi,
  kernelEntryPoint,
  kernelModuleType
} from "../protocol/kernel"
import { createKernelV4Account } from "./account"
import { decodeKernelCalls, encodeKernelCalls } from "./execution"
import {
  signKernelMessage,
  signKernelPermissionTypedData,
  signKernelTypedData
} from "./signatures"

const accountAddress = "0x1111111111111111111111111111111111111111"
const validatorAddress = "0x2222222222222222222222222222222222222222"
const target = "0x3333333333333333333333333333333333333333"

const client = createPublicClient({
  chain: base,
  transport: custom({
    async request({ method }) {
      throw new Error(`Unexpected adapter test RPC request: ${method}`)
    }
  })
})

const createValidator = (
  signHash: SliceKernelValidator["signHash"] = async () => "0x1234"
): SliceKernelValidator => ({
  address: validatorAddress,
  getEnableData: async () => "0x0102",
  getStubSignature: async () => "0x1234",
  signHash
})

/**
 * The hash Kernel v0.4.0 checks a `TypedDataSign` signature against
 * (`src/lib/ERC1271.sol`, from Solady): `TypedDataSign(Name contents,…)`
 * followed by `contentsType`, both read from the signature's appended
 * `contentsDescription`.
 */
const rebuildKernelTypedDataHash = (signature: Hex) => {
  const length = hexToNumber(slice(signature, size(signature) - 2))
  const appended = slice(signature, size(signature) - (0x42 + length))
  const appDomainSeparator = slice(appended, 0, 32)
  const contents = slice(appended, 32, 64)
  const description = hexToString(slice(appended, 64, 64 + length))
  const nameStart = description.endsWith(")")
    ? undefined
    : description.lastIndexOf(")") + 1
  const contentsName =
    nameStart === undefined
      ? description.slice(0, description.indexOf("("))
      : description.slice(nameStart)
  const contentsType =
    nameStart === undefined ? description : description.slice(0, nameStart)
  const typeHash = keccak256(
    stringToHex(
      `TypedDataSign(${contentsName} contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)${contentsType}`
    )
  )
  const structHash = keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "uint256" },
        { type: "address" },
        { type: "bytes32" }
      ],
      [
        typeHash,
        contents,
        keccak256(stringToHex("Kernel")),
        keccak256(stringToHex("0.4.0")),
        BigInt(base.id),
        accountAddress,
        zeroHash
      ]
    )
  )
  return {
    applicationHash: keccak256(
      concat(["0x1901", appDomainSeparator, contents])
    ),
    hash: keccak256(concat(["0x1901", appDomainSeparator, structHash]))
  }
}

/**
 * The validation Kernel's ERC-1271 parser (`ModuleManager.sol`) selects once
 * the ERC-7739 appendix is removed: a one-byte validation type, then the
 * four-byte permission id for permissions, then the validation's signature.
 */
const parseKernelErc1271Envelope = (signature: Hex) => {
  const length = hexToNumber(slice(signature, size(signature) - 2))
  const envelope = slice(signature, 0, size(signature) - (0x42 + length))
  const validationType = slice(envelope, 0, 1)
  return validationType === "0x02"
    ? {
        permissionId: slice(envelope, 1, 5),
        signature: slice(envelope, 5),
        validationType
      }
    : { signature: slice(envelope, 1), validationType }
}

/** ERC-8395 grants nest `AudienceScope`, which sorts before `Delegation`. */
const nestedTypedData = {
  domain: {
    chainId: base.id,
    name: "ERC-8128 Delegation",
    verifyingContract: target,
    version: "1"
  },
  message: {
    audienceScopes: [{ audience: "https://api.example", scopes: ["base"] }],
    issuer: `eip155:${base.id}:${accountAddress}`
  },
  primaryType: "Delegation",
  types: {
    AudienceScope: [
      { name: "audience", type: "string" },
      { name: "scopes", type: "string[]" }
    ],
    Delegation: [
      { name: "issuer", type: "string" },
      { name: "audienceScopes", type: "AudienceScope[]" }
    ]
  }
} as const

describe("internal Kernel v4 adapter", () => {
  test("round-trips exact single and batch execution modes", () => {
    const single = [{ to: target, value: 7n }] as const
    expect(decodeKernelCalls(encodeKernelCalls(single))).toEqual([
      { data: "0x", to: target, value: 7n }
    ])

    const batch = [
      { data: "0x1234", to: target, value: 7n },
      { data: "0xabcd", to: validatorAddress, value: 0n }
    ] as const
    expect(decodeKernelCalls(encodeKernelCalls(batch))).toEqual(batch)
  })

  test("encodes the v4 validator and permission nonce layouts", () => {
    const permissionKey = getKernelPermissionNonceKey({
      customKey: 0xabcdn,
      enable: true,
      permissionId: "0x12345678"
    })
    expect(decodeKernelNonce((permissionKey << 64n) | 7n)).toEqual({
      customKey: 0xabcdn,
      permissionId: "0x12345678",
      sequence: 7n,
      validationMode: 8,
      validationType: 2,
      validator: undefined
    })

    const validatorKey = getKernelValidatorNonceKey({
      customKey: 9n,
      validator: validatorAddress
    })
    expect(decodeKernelNonce((validatorKey << 64n) | 3n)).toEqual({
      customKey: 9n,
      permissionId: undefined,
      sequence: 3n,
      validationMode: 0,
      validationType: 1,
      validator: validatorAddress
    })
  })

  test("reads the root's and the permission's own nonce key for every operation", async () => {
    const askedKeys: bigint[] = []
    const nonceClient = createPublicClient({
      chain: base,
      transport: custom({
        async request({ method, params }) {
          const [call] = params as [{ data: Hex; to: Hex }]
          if (
            method !== "eth_call" ||
            call.to.toLowerCase() !== kernelEntryPoint.address.toLowerCase()
          ) {
            throw new Error(`Unexpected adapter test RPC request: ${method}`)
          }
          const decoded = decodeFunctionData({
            abi: iEntryPointAbi,
            data: call.data
          })
          if (decoded.functionName !== "getNonce")
            throw new Error(
              `Unexpected EntryPoint call: ${decoded.functionName}`
            )
          const { args } = decoded
          askedKeys.push(args[1])
          return encodeAbiParameters([{ type: "uint256" }], [args[1] << 64n])
        }
      })
    })
    const permissionSigner = privateKeyToAccount(`0x${"77".repeat(32)}`)
    const permission = {
      id: "0x12345678",
      policies: [],
      signer: {
        account: permissionSigner,
        address: permissionSigner.address,
        data: "0x",
        stubSignature: "0x1234"
      }
    } as const satisfies SliceKernelPermission
    const accountParameters = {
      address: accountAddress,
      client: nonceClient,
      factory: sliceWalletKernelAddresses.factory,
      implementation: sliceWalletKernelAddresses.implementation,
      rootValidator: createValidator(),
      staker: null
    } as const
    const rootAccount = await createKernelV4Account(accountParameters)
    const permissionAccount = await createKernelV4Account({
      ...accountParameters,
      permission,
      permissionPreinstalled: true
    })

    for (const account of [rootAccount, permissionAccount]) {
      await account.getNonce()
      await account.getNonce()
    }
    const rootKey = getKernelRootNonceKey()
    const permissionKey = getKernelPermissionNonceKey({
      permissionId: permission.id
    })
    expect(askedKeys).toEqual([rootKey, rootKey, permissionKey, permissionKey])
    // A key the caller names is the one asked.
    await rootAccount.getNonce({ key: 7n })
    expect(askedKeys.at(-1)).toBe(7n)
  })

  test("installs policies before the signer and uninstalls them LIFO", () => {
    const signerAddress = privateKeyToAccount(`0x${"44".repeat(32)}`).address
    const permission = {
      id: "0x12345678",
      policies: [
        { address: target, data: "0x01", kind: "call" },
        { address: validatorAddress, data: "0x02", kind: "timestamp" }
      ],
      signer: {
        account: privateKeyToAccount(`0x${"44".repeat(32)}`),
        address: signerAddress,
        data: "0x03",
        stubSignature: "0x1234"
      }
    } as const satisfies SliceKernelPermission

    expect(
      getKernelPermissionInstalls(permission).map((install) => ({
        module: install.module,
        moduleType: install.moduleType
      }))
    ).toEqual([
      { module: target, moduleType: kernelModuleType.policy },
      { module: validatorAddress, moduleType: kernelModuleType.policy },
      { module: signerAddress, moduleType: kernelModuleType.signer }
    ])

    const uninstall = encodeKernelPermissionUninstallCalls(
      accountAddress,
      permission
    ).map((call) => {
      const decoded = decodeFunctionData({
        abi: kernelAccountAbi,
        data: call.data
      })
      if (decoded.functionName !== "uninstallModule") {
        throw new Error("Expected a Kernel module uninstall call.")
      }
      const [installData, internalData] = decodeAbiParameters(
        [
          { name: "installData", type: "bytes" },
          { name: "internalData", type: "bytes" }
        ],
        decoded.args[2]
      )
      return {
        installData,
        internalData,
        module: decoded.args[1],
        moduleType: decoded.args[0]
      }
    })
    expect(uninstall).toEqual([
      {
        installData:
          "0x123456780000000000000000000000000000000000000000000000000000000002",
        internalData: "0x12345678",
        module: validatorAddress,
        moduleType: kernelModuleType.policy
      },
      {
        installData:
          "0x123456780000000000000000000000000000000000000000000000000000000001",
        internalData: "0x12345678",
        module: target,
        moduleType: kernelModuleType.policy
      },
      {
        installData:
          "0x123456780000000000000000000000000000000000000000000000000000000003",
        internalData: "0x12345678e9ae5c53",
        module: signerAddress,
        moduleType: kernelModuleType.signer
      }
    ])
  })

  test("rejects a permission it can neither use nor enable as a removed key", async () => {
    const permissionSigner = privateKeyToAccount(`0x${"55".repeat(32)}`)
    const permission = {
      id: "0x12345678",
      policies: [{ address: target, data: "0x", kind: "device" }],
      signer: {
        account: permissionSigner,
        address: permissionSigner.address,
        data: permissionSigner.address,
        stubSignature: "0x1234"
      }
    } as const satisfies SliceKernelPermission
    const undeployedClient = createPublicClient({
      chain: base,
      transport: custom({
        async request({ method }) {
          if (method === "eth_getCode") return "0x"
          throw new Error(`Unexpected adapter test RPC request: ${method}`)
        }
      })
    })
    const account = await createKernelV4Account({
      address: accountAddress,
      client: undeployedClient,
      factory: sliceWalletKernelAddresses.factory,
      implementation: sliceWalletKernelAddresses.implementation,
      permission,
      rootValidator: createValidator(),
      staker: null
    })

    const error = await account.getStubSignature().then(
      () => null,
      (caught: Error) => caught
    )
    expect(error).toBeInstanceOf(SliceWalletExecutionKeyRemovedError)
    expect(error).toMatchObject({
      account: accountAddress,
      chainId: base.id,
      code: "execution_key_removed",
      permissionId: permission.id
    })
  })

  test("signs the pinned EntryPoint v0.9 UserOperation hash", async () => {
    let signedHash = "0x" as `0x${string}`
    const validator = createValidator(async (hash) => {
      signedHash = hash
      return "0x1234"
    })
    const account = await createKernelV4Account({
      address: accountAddress,
      client,
      factory: sliceWalletKernelAddresses.factory,
      implementation: sliceWalletKernelAddresses.implementation,
      rootValidator: validator,
      staker: null
    })
    const operation = {
      callData: "0x",
      callGasLimit: 100_000n,
      maxFeePerGas: 2_000_000_000n,
      maxPriorityFeePerGas: 1_000_000_000n,
      nonce: 0n,
      preVerificationGas: 30_000n,
      sender: accountAddress,
      signature: "0x",
      verificationGasLimit: 200_000n
    } satisfies UserOperation<"0.9">

    expect(
      await account.signUserOperation({ ...operation, chainId: base.id })
    ).toBe("0x1234")
    expect(signedHash).toBe(
      "0x1bc322d0c27ca2860eb220ef149ef71573a526b9c8d3f945f512398ef65de99f"
    )
    expect(account.entryPoint).toEqual(kernelEntryPoint)
  })

  test("signs a replayable nonce over the chain-agnostic hash", async () => {
    const signed: `0x${string}`[] = []
    const validator = createValidator(async (hash) => {
      signed.push(hash)
      return "0x1234"
    })
    const account = await createKernelV4Account({
      address: accountAddress,
      client,
      factory: sliceWalletKernelAddresses.factory,
      implementation: sliceWalletKernelAddresses.implementation,
      rootValidator: validator,
      staker: null
    })
    const operation = {
      callData: "0x",
      callGasLimit: 100_000n,
      maxFeePerGas: 2_000_000_000n,
      maxPriorityFeePerGas: 1_000_000_000n,
      nonce: getKernelReplayableRootNonceKey() << 64n,
      preVerificationGas: 30_000n,
      sender: accountAddress,
      signature: "0x",
      verificationGasLimit: 200_000n
    } satisfies UserOperation<"0.9">

    await account.signUserOperation({ ...operation, chainId: base.id })
    expect(signed).toEqual([
      getKernelChainAgnosticUserOperationHash({
        entryPointAddress: kernelEntryPoint.address,
        userOperation: operation
      })
    ])
  })

  test("matches Kernel ERC-1271 personal-sign and ERC-7739 vectors", async () => {
    const validator = createValidator()
    expect(
      await signKernelMessage({
        account: accountAddress,
        chainId: base.id,
        message: "hello",
        validator
      })
    ).toBe("0x001234")
    expect(
      await signKernelTypedData({
        account: accountAddress,
        chainId: base.id,
        source: {
          domain: {
            chainId: base.id,
            name: "Example",
            verifyingContract: target,
            version: "1"
          },
          message: { value: 7n },
          primaryType: "Example",
          types: { Example: [{ name: "value", type: "uint256" }] }
        },
        validator
      })
    ).toBe(
      "0x0012346b5840a7962d8ffb33edb6b3d1b825957db9afda0847f1446173b1c293aedbad533e2bbe16dfdb1a34f01f55af12def73590188bf92bf338ce00e2b30a6607af4578616d706c652875696e743235362076616c7565290016"
    )
  })

  test("wraps application typed data with the account chain", async () => {
    const wrappedChainIds: SliceWalletKernelTypedDataValue[] = []
    const validator = createValidator(async (_hash, context) => {
      if (context.purpose === "typed_data") {
        wrappedChainIds.push(context.typedData.message.chainId)
      }
      return "0x1234"
    })
    const types = {
      Example: [{ name: "value", type: "uint256" }]
    } as const

    for (const domain of [
      { chainId: 1, name: "Example" },
      { name: "Example" }
    ]) {
      await signKernelTypedData({
        account: accountAddress,
        chainId: base.id,
        source: {
          domain,
          message: { value: 7n },
          primaryType: "Example",
          types
        },
        validator
      })
    }

    expect(wrappedChainIds).toEqual([base.id, base.id])
  })

  test("signs nested typed data as Kernel rebuilds it", async () => {
    const signedHashes: Hex[] = []
    const signature = await signKernelTypedData({
      account: accountAddress,
      chainId: base.id,
      source: nestedTypedData,
      validator: createValidator(async (hash) => {
        signedHashes.push(hash)
        return "0x1234"
      })
    })
    const permissionSigner = privateKeyToAccount(`0x${"66".repeat(32)}`)
    const permissionSignature = await signKernelPermissionTypedData({
      account: accountAddress,
      chainId: base.id,
      permission: {
        id: "0x12345678",
        policies: [],
        signer: {
          account: {
            ...permissionSigner,
            signMessage: async ({ message }) => {
              if (
                typeof message === "string" ||
                typeof message.raw !== "string"
              )
                throw new Error("Expected a raw hash.")
              signedHashes.push(message.raw)
              return "0x1234"
            }
          },
          address: permissionSigner.address,
          data: "0x",
          stubSignature: "0x1234"
        }
      },
      source: nestedTypedData
    })

    const applicationHash = hashTypedData(nestedTypedData)
    expect(parseKernelErc1271Envelope(signature)).toEqual({
      signature: "0x1234",
      validationType: "0x00"
    })
    const permissionEnvelope = parseKernelErc1271Envelope(permissionSignature)
    expect(permissionEnvelope.validationType).toBe("0x02")
    expect(permissionEnvelope.permissionId).toBe("0x12345678")
    expect(
      decodeAbiParameters(
        [{ name: "signatures", type: "bytes[]" }],
        permissionEnvelope.signature
      )
    ).toEqual([["0x1234"]])
    expect(signedHashes).toHaveLength(2)
    for (const [index, wrapped] of [signature, permissionSignature].entries()) {
      const rebuilt = rebuildKernelTypedDataHash(wrapped)
      expect(rebuilt.applicationHash).toBe(applicationHash)
      expect(rebuilt.hash).toBe(signedHashes[index])
    }
  })
})
