import {
  type Address,
  concat,
  domainSeparator,
  hashStruct,
  hashTypedData,
  numberToHex,
  type SignableMessage,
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
import {
  encodeKernelTypedDataSignTail,
  getKernelTypedDataSignHash
} from "../protocol/kernel/typedDataSign"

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
 * `source` as Kernel's ERC-7739 `TypedDataSign`: the hash the key signs, the
 * tail that follows its signature (`signature ‖ APP_DOMAIN_SEPARATOR ‖
 * contents ‖ contentsDescription ‖ uint16(contentsDescription.length)`), and
 * the same as typed data, for a ceremony to show. Kernel rebuilds the signed
 * type as `TypedDataSign(Name contents,…,bytes32 salt)` followed by
 * `contentsType`, while the typed data's own type lists the contents' struct
 * types sorted by name, so `contentsType` lists them sorted. When a
 * referenced type sorts before the contents' own (`AudienceScope` before
 * `Delegation`), that list no longer starts with the contents' name, so the
 * tail names it (explicit mode).
 */
const toKernelTypedDataSign = (
  source: TypedDataDefinition,
  account: Address,
  chainId: number
) => {
  const wrapped = toWrappedTypedData(source, account, chainId) as Parameters<
    typeof hashTypedData
  >[0]
  const wrappedHash = hashTypedData(wrapped)
  const types = source.types as KernelContentsTypes
  const contents = {
    appDomainSeparator: domainSeparator({ domain: source.domain ?? {} }),
    contents: hashStruct({
      data: source.message,
      primaryType: source.primaryType,
      types: source.types
    } as Parameters<typeof hashStruct>[0]),
    contentsName: source.primaryType,
    contentsType: [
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
  }
  const hash = getKernelTypedDataSignHash({ account, chainId, ...contents })
  // The key signs what Kernel rebuilds from the tail: only typed data whose
  // shown form hashes to it is signed.
  if (wrappedHash !== hash) {
    throw new Error("Kernel cannot check a signature of this typed data.")
  }
  return { hash, tail: encodeKernelTypedDataSignTail(contents), wrapped }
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
  const { hash, tail, wrapped } = toKernelTypedDataSign(
    source,
    account,
    chainId
  )
  const signature = await validator.signHash(hash, {
    purpose: "typed_data",
    source,
    typedData: toKernelProtocolTypedData(wrapped)
  })
  return concat([kernelRootSignaturePrefix, signature, tail])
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
  const { hash, tail } = toKernelTypedDataSign(source, account, chainId)
  const signature = encodeKernelPermissionSignature({
    policySignatures: permission.policies.map(() => "0x"),
    signerSignature: await permission.signer.account.signMessage({
      message: { raw: hash }
    })
  })
  return concat([
    kernelPermissionSignaturePrefix,
    permission.id,
    signature,
    tail
  ])
}
