import {
  type Address,
  concat,
  domainSeparator,
  type Hex,
  hashStruct,
  hashTypedData,
  numberToHex,
  type SignableMessage,
  size,
  stringToHex,
  type TypedDataDefinition,
  toPrefixedMessage,
  zeroHash
} from "viem"
import type {
  SliceKernelPermission,
  SliceKernelValidator,
  SliceWalletKernelTypedData,
  SliceWalletKernelTypedDataValue
} from "../protocol/index"
import {
  encodeKernelPermissionSignature,
  getKernelDomain,
  kernelValidationType,
  kernelVersion
} from "../protocol/kernel"

/**
 * Kernel's ERC-1271 parser reads the validation type from the first byte:
 * root signatures follow it directly, permission signatures follow the
 * four-byte permission id.
 */
const kernelRootSignaturePrefix = numberToHex(kernelValidationType.root, {
  size: 1
})
const kernelPermissionSignaturePrefix = numberToHex(
  kernelValidationType.permission,
  { size: 1 }
)

const kernelPersonalSignTypes = {
  PersonalSign: [{ name: "prefixed", type: "bytes" }]
} as const

const kernelTypedDataSignFields = [
  { name: "contents", type: "contents" },
  { name: "name", type: "string" },
  { name: "version", type: "string" },
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" },
  { name: "salt", type: "bytes32" }
] as const

const toKernelProtocolTypedData = (
  typedData: Parameters<typeof hashTypedData>[0]
) => typedData as SliceWalletKernelTypedData

export const signKernelMessage = async ({
  account,
  chainId,
  message,
  validator
}: {
  account: Address
  chainId: number
  message: SignableMessage
  validator: SliceKernelValidator
}) => {
  const typedData = {
    domain: getKernelDomain({ account, chainId }),
    message: { prefixed: toPrefixedMessage(message) },
    primaryType: "PersonalSign",
    types: kernelPersonalSignTypes
  } as const
  const signature = await validator.signHash(hashTypedData(typedData), {
    message,
    purpose: "message",
    typedData: toKernelProtocolTypedData(typedData)
  })
  return concat([kernelRootSignaturePrefix, signature])
}

export const signKernelPermissionMessage = async ({
  account,
  chainId,
  message,
  permission
}: {
  account: Address
  chainId: number
  message: SignableMessage
  permission: SliceKernelPermission
}) => {
  const typedData = {
    domain: getKernelDomain({ account, chainId }),
    message: { prefixed: toPrefixedMessage(message) },
    primaryType: "PersonalSign",
    types: kernelPersonalSignTypes
  } as const
  const signature = encodeKernelPermissionSignature({
    policySignatures: permission.policies.map(() => "0x"),
    signerSignature: await permission.signer.account.signMessage({
      message: { raw: hashTypedData(typedData) }
    })
  })
  return concat([kernelPermissionSignaturePrefix, permission.id, signature])
}

const toWrappedTypedData = (
  source: TypedDataDefinition,
  account: Address,
  chainId: number
) => {
  return {
    domain: source.domain,
    message: {
      chainId,
      contents: source.message as SliceWalletKernelTypedDataValue,
      name: "Kernel",
      salt: zeroHash,
      verifyingContract: account,
      version: kernelVersion
    },
    primaryType: "TypedDataSign",
    types: {
      ...source.types,
      TypedDataSign: kernelTypedDataSignFields.map((field) =>
        field.name === "contents"
          ? { ...field, type: source.primaryType }
          : field
      )
    }
  } as const
}

type KernelContentsTypes = Record<
  string,
  readonly { name: string; type: string }[]
>

/** The struct types `type` references, itself included (EIP-712 dependencies). */
const collectContentsTypes = (
  types: KernelContentsTypes,
  type: string,
  found: Set<string>
) => {
  const name = /^\w*/u.exec(type)?.[0] ?? ""
  const fields = types[name]
  if (found.has(name) || fields === undefined) return found
  found.add(name)
  for (const field of fields) collectContentsTypes(types, field.type, found)
  return found
}

/**
 * The ERC-7739 `contentsDescription` of `source`. Kernel rebuilds the signed
 * type as `TypedDataSign(Name contents,…,bytes32 salt)` followed by
 * `contentsType`, while the signed hash is the EIP-712 hash of
 * `TypedDataSign`, whose type lists the contents' struct types sorted by name.
 * When a referenced type sorts before the contents' own (`AudiencePermission`
 * before `Delegation`), that list no longer starts with the contents' name,
 * so the name follows it (explicit mode).
 */
const getKernelContentsDescription = (source: TypedDataDefinition) => {
  const types = source.types as KernelContentsTypes
  const contentsType = [
    ...collectContentsTypes(types, source.primaryType, new Set())
  ]
    .sort()
    .map((name) => {
      const fields = (types[name] ?? []).map(
        (field) => `${field.type} ${field.name}`
      )
      return `${name}(${fields.join(",")})`
    })
    .join("")
  return contentsType.startsWith(`${source.primaryType}(`)
    ? contentsType
    : `${contentsType}${source.primaryType}`
}

/**
 * `signature ‖ APP_DOMAIN_SEPARATOR ‖ contents ‖ contentsDescription ‖
 * uint16(contentsDescription.length)`, the ERC-7739 `TypedDataSign`
 * signature Kernel's ERC-1271 verifies.
 */
const wrapKernelTypedDataSignature = (
  source: TypedDataDefinition,
  signature: Hex
) => {
  const description = stringToHex(getKernelContentsDescription(source))
  return concat([
    signature,
    domainSeparator({ domain: source.domain ?? {} }),
    hashStruct({
      data: source.message,
      primaryType: source.primaryType,
      types: source.types
    } as Parameters<typeof hashStruct>[0]),
    description,
    numberToHex(size(description), { size: 2 })
  ])
}

export const signKernelTypedData = async ({
  account,
  chainId,
  source,
  validator
}: {
  account: Address
  chainId: number
  source: TypedDataDefinition
  validator: SliceKernelValidator
}) => {
  const wrapped = toWrappedTypedData(source, account, chainId)
  const signature = await validator.signHash(
    hashTypedData(wrapped as Parameters<typeof hashTypedData>[0]),
    {
      purpose: "typed_data",
      source,
      typedData: toKernelProtocolTypedData(
        wrapped as Parameters<typeof hashTypedData>[0]
      )
    }
  )
  return concat([
    kernelRootSignaturePrefix,
    wrapKernelTypedDataSignature(source, signature)
  ])
}

export const signKernelPermissionTypedData = async ({
  account,
  chainId,
  permission,
  source
}: {
  account: Address
  chainId: number
  permission: SliceKernelPermission
  source: TypedDataDefinition
}) => {
  const wrapped = toWrappedTypedData(source, account, chainId)
  const signature = encodeKernelPermissionSignature({
    policySignatures: permission.policies.map(() => "0x"),
    signerSignature: await permission.signer.account.signMessage({
      message: {
        raw: hashTypedData(wrapped as Parameters<typeof hashTypedData>[0])
      }
    })
  })
  return concat([
    kernelPermissionSignaturePrefix,
    permission.id,
    wrapKernelTypedDataSignature(source, signature)
  ])
}
