import { describe, expect, it, mock } from "bun:test"
import {
  bytesToBigInt,
  bytesToHex,
  concat,
  createPublicClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeFunctionResult,
  getAddress,
  type Hex,
  hexToBytes,
  keccak256,
  multicall3Abi,
  sha256,
  stringToBytes,
  toHex,
  zeroAddress,
  zeroHash
} from "viem"
import { anvil, base } from "viem/chains"
import { generateSliceWalletP256KeyPair, signSliceWalletP256 } from "./p256"
import { resolveSliceWalletDeployment } from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import {
  compressSliceWalletP256PublicKey,
  decodeSliceWalletPasskeyApproval,
  encodeSliceWalletRootInstallData,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootConfigurationHash,
  sliceWalletRootCreationSalt,
  sliceWalletWeightedValidatorAbi,
  verifySliceWalletPasskeyApproval
} from "./protocol/weightedRoot"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRootValidator,
  getSliceWalletRoot,
  getSliceWalletRootDummySignature,
  getSliceWalletWebAuthnDummySignature,
  parseSliceWalletUncompressedPublicKey
} from "./rootValidator"

const account = "0x1000000000000000000000000000000000000001" as const
const publicKey =
  "0x04000000000000000000000000000000000000000000000000000000000000007b00000000000000000000000000000000000000000000000000000000000001c8" as const
const p256Order =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n

/**
 * A chain whose WeightedValidator holds `installed` for the account (the
 * install data of its root, or null for none), answering Multicall3's
 * `aggregate3` of its views alone.
 */
const createRootClient = (installed: Hex | null) =>
  createPublicClient({
    chain: base,
    transport: custom({
      request: async ({ method, params }) => {
        if (method !== "eth_call")
          throw new Error(`Unexpected method: ${method}.`)
        const [{ data }] = params as [{ data: Hex }]
        const { args } = decodeFunctionData({ abi: multicall3Abi, data })
        const [calls] = args as readonly [readonly { callData: Hex }[]]
        const owners =
          installed === null
            ? []
            : decodeAbiParameters(
                [
                  { type: "address[]" },
                  { type: "uint24[]" },
                  { type: "uint24" }
                ],
                installed
              )[0]
        return encodeFunctionResult({
          abi: multicall3Abi,
          functionName: "aggregate3",
          result: calls.map(({ callData }) => {
            const view = decodeFunctionData({
              abi: sliceWalletWeightedValidatorAbi,
              data: callData
            })
            return {
              returnData:
                view.functionName === "configurationHash"
                  ? encodeFunctionResult({
                      abi: sliceWalletWeightedValidatorAbi,
                      functionName: "configurationHash",
                      result:
                        installed === null ? zeroHash : keccak256(installed)
                    })
                  : encodeFunctionResult({
                      abi: sliceWalletWeightedValidatorAbi,
                      functionName: "weightedStorage",
                      result:
                        owners.length === 0
                          ? [0, 0, zeroAddress]
                          : [owners.length, 1, owners[0] ?? zeroAddress]
                    }),
              success: true
            }
          })
        })
      }
    })
  })

const toBase64Url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "")

describe("Slice wallet root validator state", () => {
  it("uses environment-matched origin and RP data in device stub assertions", () => {
    const parameters = [
      { name: "authenticatorData", type: "bytes" },
      { name: "clientDataJSON", type: "string" },
      { name: "responseTypeLocation", type: "uint256" },
      { name: "r", type: "uint256" },
      { name: "s", type: "uint256" },
      { name: "usePrecompiled", type: "bool" }
    ] as const
    const [productionAuthData, productionClientData] = decodeAbiParameters(
      parameters,
      getSliceWalletWebAuthnDummySignature(base.id)
    )
    const [developmentAuthData, developmentClientData] = decodeAbiParameters(
      parameters,
      getSliceWalletWebAuthnDummySignature(anvil.id)
    )

    expect(productionAuthData).toStartWith(
      "0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4"
    )
    expect(productionClientData).toContain('"origin":"https://id.slice.so"')
    expect(developmentAuthData).toStartWith(
      "0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763"
    )
    expect(developmentClientData).toContain('"origin":"http://localhost"')
  })

  it("estimates the root with a packed approval at a real one's size, for the chain's origin", () => {
    for (const [chainId, origin, rpIdHash] of [
      [
        base.id,
        "https://id.slice.so",
        "0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4"
      ],
      [
        anvil.id,
        "http://localhost",
        "0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763"
      ]
    ] as const) {
      const stub = decodeSliceWalletPasskeyApproval(
        getSliceWalletRootDummySignature(chainId)
      )
      expect(stub.authenticatorData).toStartWith(rpIdHash)
      expect(hexToBytes(stub.authenticatorData)).toHaveLength(37)
      expect(stub.clientDataTail).toContain(`"origin":"${origin}"`)
      // A valid key and a low s: the validator verifies it, and it fails.
      expect(stub.publicKey).toStartWith("0x03")
      expect(stub.s <= p256Order / 2n).toBe(true)
    }
  })

  it("parses uncompressed root public keys", () => {
    expect(parseSliceWalletUncompressedPublicKey(publicKey)).toEqual({
      x: 123n,
      y: 456n
    })
    expect(() => parseSliceWalletUncompressedPublicKey("0x04")).toThrow(
      "uncompressed P-256"
    )
  })

  it("reads the root's sole owner and configuration hash in one call, and none without code", async () => {
    const installed = getSliceWalletRootConfigurationHash({
      publicKey,
      salt: sliceWalletRootCreationSalt
    })
    // WeightedValidator stores the keccak of the install data.
    const data = encodeSliceWalletRootInstallData({
      publicKey,
      salt: sliceWalletRootCreationSalt
    })
    expect(
      await getSliceWalletRoot({
        account,
        chainId: 8453,
        client: createRootClient(data)
      })
    ).toEqual({
      configuration: installed,
      owner: getAddress(getSliceWalletP256SignerId(publicKey))
    })
    expect(
      await getSliceWalletRoot({
        account,
        chainId: 8453,
        client: createRootClient(null)
      })
    ).toEqual({ configuration: zeroHash, owner: null })
  })

  it("signs a held passkey's root approval under the chain's configuration, or its creation's without code", async () => {
    const keyPair = await generateSliceWalletP256KeyPair()
    const salt = `0x${"5a".repeat(32)}` as const
    const sign = async (challenge: Hex) => {
      const authenticatorData = concat([
        sha256(bytesToHex(stringToBytes("id.slice.so"))),
        "0x05",
        "0x00000000"
      ])
      const clientDataJSON = `{"type":"webauthn.get","challenge":"${toBase64Url(hexToBytes(challenge))}","origin":"https://id.slice.so","crossOrigin":false}`
      const signature = hexToBytes(
        await signSliceWalletP256({
          key: keyPair.privateKey,
          message: hexToBytes(
            concat([
              authenticatorData,
              sha256(bytesToHex(stringToBytes(clientDataJSON)))
            ])
          )
        })
      )
      return {
        authenticatorData,
        clientDataJSON,
        r: bytesToBigInt(signature.slice(0, 32)),
        s: bytesToBigInt(signature.slice(32))
      }
    }
    const validator = resolveSliceWalletDeployment({
      chainId: 8453
    }).rootValidator
    const userOperation = {
      callData: "0x" as Hex,
      callGasLimit: 1n,
      maxFeePerGas: 1n,
      maxPriorityFeePerGas: 1n,
      nonce: 0n,
      preVerificationGas: 1n,
      sender: account,
      signature: "0x" as Hex,
      verificationGasLimit: 1n
    }
    const hash = keccak256(toHex("Kernel's hash"))
    for (const [installed, configuration] of [
      [
        encodeSliceWalletRootInstallData({
          publicKey: keyPair.publicKeyHex,
          salt
        }),
        getSliceWalletRootConfigurationHash({
          publicKey: keyPair.publicKeyHex,
          salt
        })
      ],
      [
        null,
        getSliceWalletRootConfigurationHash({
          publicKey: keyPair.publicKeyHex,
          salt: sliceWalletRootCreationSalt
        })
      ]
    ] as const) {
      const approval = await createSliceWalletLocalRootSigner({
        chainId: 8453,
        client: createRootClient(installed),
        publicKey: keyPair.publicKeyHex,
        sign
      })(hash, "user_operation", { purpose: "user_operation", userOperation })
      expect(decodeSliceWalletPasskeyApproval(approval).publicKey).toBe(
        compressSliceWalletP256PublicKey(keyPair.publicKeyHex)
      )
      expect(
        verifySliceWalletPasskeyApproval({
          approval,
          challenge: getSliceWalletRootApprovalHash({
            chainId: 8453,
            configuration,
            hash,
            nonce: userOperation.nonce,
            validator
          }),
          idOrigin: "https://id.slice.so",
          publicKey: keyPair.publicKeyHex
        })
      ).toBe(true)
    }
  })

  it("runs the malicious-transport drill before invoking the root signer", async () => {
    const rootSigner = mock(async () => "0x1234" as const)
    const validator = createSliceWalletRootValidator({
      chainId: base.id,
      credential: { credentialIdHash: `0x${"11".repeat(32)}`, publicKey },
      rootSigner
    })

    await expect(
      validator.signHash(`0x${"11".repeat(32)}`, {
        purpose: "user_operation",
        userOperation: {
          callData: "0x",
          callGasLimit: 3_000_001n,
          maxFeePerGas: 1n,
          maxPriorityFeePerGas: 1n,
          nonce: 0n,
          preVerificationGas: 1n,
          sender: account,
          signature: "0x",
          verificationGasLimit: 1n
        }
      })
    ).rejects.toThrow("gas safety envelope")
    expect(rootSigner).not.toHaveBeenCalled()
  })
})
