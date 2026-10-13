import {
  type Address,
  concat,
  encodeAbiParameters,
  type Hex,
  hexToNumber,
  hexToString,
  keccak256,
  numberToHex,
  size,
  slice,
  stringToHex,
  zeroHash
} from "viem"
import { getKernelDomain } from "./typedData"

/**
 * What a Kernel ERC-7739 `TypedDataSign` signature carries of the app's typed
 * data (Kernel v0.4.0 `ERC1271.sol`, from Solady): the hash the app asks
 * about is `keccak256(0x1901 ‖ appDomainSeparator ‖ contents)`.
 */
type KernelTypedDataSignContents = {
  /** The domain separator of the app's typed data. */
  appDomainSeparator: Hex
  /** The struct hash of the app's message. */
  contents: Hex
  /** The name of the message's type. */
  contentsName: string
  /** The message's type and those it references, as Kernel hashes them. */
  contentsType: string
}

/** `TypedDataSign`'s type after the contents' name: the account's domain. */
const typedDataSignFields =
  " contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"

const typedDataSignParameters = [
  { name: "typeHash", type: "bytes32" },
  { name: "contents", type: "bytes32" },
  { name: "name", type: "bytes32" },
  { name: "version", type: "bytes32" },
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" },
  { name: "salt", type: "bytes32" }
] as const

/**
 * The hash `account`'s key signs on `chainId` for an app's typed data: the
 * EIP-712 hash, under the app's domain, of
 * `TypedDataSign(Name contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)`
 * followed by `contentsType`, holding the app's struct hash, the account's
 * own domain (`getKernelDomain`) and no salt. Kernel rebuilds it from the
 * signature's tail; the signers and the verifiers take it from here.
 */
export const getKernelTypedDataSignHash = ({
  account,
  appDomainSeparator,
  chainId,
  contents,
  contentsName,
  contentsType
}: KernelTypedDataSignContents & { account: Address; chainId: number }) => {
  const domain = getKernelDomain({ account, chainId })
  return keccak256(
    concat([
      "0x1901",
      appDomainSeparator,
      keccak256(
        encodeAbiParameters(typedDataSignParameters, [
          keccak256(
            stringToHex(
              `TypedDataSign(${contentsName}${typedDataSignFields}${contentsType}`
            )
          ),
          contents,
          keccak256(stringToHex(domain.name)),
          keccak256(stringToHex(domain.version)),
          BigInt(chainId),
          domain.verifyingContract,
          zeroHash
        ])
      )
    ])
  )
}

/**
 * What follows the key's signature: `APP_DOMAIN_SEPARATOR ‖ contents ‖
 * contentsDescription ‖ uint16(contentsDescription.length)`. The description
 * is `contentsType` alone when it starts with the contents' name (implicit
 * mode), and `contentsType` followed by the name otherwise (explicit mode).
 */
export const encodeKernelTypedDataSignTail = ({
  appDomainSeparator,
  contents,
  contentsName,
  contentsType
}: KernelTypedDataSignContents): Hex => {
  const description = stringToHex(
    contentsType.startsWith(`${contentsName}(`)
      ? contentsType
      : `${contentsType}${contentsName}`
  )
  return concat([
    appDomainSeparator,
    contents,
    description,
    numberToHex(size(description), { size: 2 })
  ])
}

/**
 * A contents name Kernel takes: not empty, not starting with a lowercase
 * letter, and with no `(`, `)`, `,`, space or zero byte.
 */
const isKernelContentsName = (name: string) =>
  name.length > 0 &&
  !/^[a-z]/u.test(name) &&
  !["(", ")", ",", " ", "\0"].some((character) => name.includes(character))

/**
 * `signature` split at its `TypedDataSign` tail: what precedes the tail, and
 * what the tail carries. Null unless the signature ends with a tail in the
 * one encoding `encodeKernelTypedDataSignTail` writes: a description of the
 * length its last two bytes give, whose type ends with `)` and whose name
 * Kernel takes, in implicit mode wherever that mode can name it.
 */
export const readKernelTypedDataSignTail = (signature: Hex) => {
  const given = signature.toLowerCase() as Hex
  const length = size(given)
  if (length < 2) return null
  const descriptionSize = hexToNumber(slice(given, length - 2))
  // Two words and the length, around a description of at least one byte.
  const start = length - (0x42 + descriptionSize)
  if (descriptionSize === 0 || start < 0) return null
  const description = hexToString(slice(given, start + 64, length - 2))
  const typeEnd = description.lastIndexOf(")") + 1
  const nameEnd = description.indexOf("(")
  if (typeEnd === 0 || nameEnd === -1) return null
  const read = {
    appDomainSeparator: slice(given, start, start + 32),
    contents: slice(given, start + 32, start + 64),
    contentsName:
      typeEnd === description.length
        ? description.slice(0, nameEnd)
        : description.slice(typeEnd),
    contentsType: description.slice(0, typeEnd)
  }
  return isKernelContentsName(read.contentsName) &&
    encodeKernelTypedDataSignTail(read) === slice(given, start)
    ? { ...read, signature: slice(given, 0, start) }
    : null
}
