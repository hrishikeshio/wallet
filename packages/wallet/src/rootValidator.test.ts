import { describe, expect, it, mock } from "bun:test"
import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  createPublicClient,
  custom,
  decodeAbiParameters,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  getAddress,
  type Hex,
  hexToBytes,
  keccak256,
  multicall3Abi,
  size,
  toHex,
  zeroAddress,
  zeroHash
} from "viem"
import { anvil, base } from "viem/chains"
import { generateSliceWalletP256KeyPair } from "./p256"
import { resolveSliceWalletDeployment } from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import {
  compressSliceWalletP256PublicKey,
  decodeSliceWalletPasskeyApproval,
  encodeSliceWalletRootInstallData,
  getSliceWalletRootApprovalHash,
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootMessageApprovalHash,
  sliceWalletRootCreationSalt,
  verifySliceWalletPasskeyApproval
} from "./protocol/weightedRoot"
import {
  createSliceWalletLocalRootSigner,
  createSliceWalletRootValidator,
  getSliceWalletRoot,
  getSliceWalletRootDummySignature,
  getSliceWalletWebAuthnDummySignature
} from "./rootValidator"
import { assertTestPasskey } from "./test/passkeyApproval"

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
              abi: weightedValidatorAbi,
              data: callData
            })
            return {
              returnData:
                view.functionName === "configurationHash"
                  ? encodeFunctionResult({
                      abi: weightedValidatorAbi,
                      functionName: "configurationHash",
                      result:
                        installed === null ? zeroHash : keccak256(installed)
                    })
                  : encodeFunctionResult({
                      abi: weightedValidatorAbi,
                      functionName: "soleOwner",
                      // The only owner listed, whatever its weight.
                      result:
                        owners.length === 1
                          ? (owners[0] ?? zeroAddress)
                          : zeroAddress
                    }),
              success: true
            }
          })
        })
      }
    })
  })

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
    // An embedded prompt's client data, with Chrome's extra key: the device
    // signs no more than its operation was estimated with.
    for (const clientData of [productionClientData, developmentClientData]) {
      expect(clientData).toContain('"crossOrigin":true,"topOrigin":')
      expect(clientData).toContain('"other_keys_can_be_added_here"')
    }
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
      // No smaller than a real one at its largest: Slice ID's dialog embedded
      // on slice.so, with the key Chrome adds to some assertions (331 bytes
      // on Base).
      expect(stub.clientDataTail).toContain('"crossOrigin":true,"topOrigin":')
      expect(stub.clientDataTail).toContain('"other_keys_can_be_added_here"')
      expect(
        size(getSliceWalletRootDummySignature(chainId))
      ).toBeGreaterThanOrEqual(331)
      // A valid key and a low s: the validator verifies it, and it fails.
      expect(stub.publicKey).toStartWith("0x03")
      expect(stub.s <= p256Order / 2n).toBe(true)
    }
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

  it("reads a root's only owner whatever its weight, and none for several", async () => {
    const owner = getSliceWalletP256SignerId(publicKey)
    const install = (owners: Hex[], weights: number[], threshold: number) =>
      encodeAbiParameters(
        [
          { type: "address[]" },
          { type: "uint24[]" },
          { type: "uint24" },
          { type: "bytes32" }
        ],
        [owners, weights, threshold, sliceWalletRootCreationSalt]
      )
    const heavy = install([owner], [2], 2)
    expect(
      await getSliceWalletRoot({
        account,
        chainId: 8453,
        client: createRootClient(heavy)
      })
    ).toEqual({ configuration: keccak256(heavy), owner: getAddress(owner) })
    const shared = install([owner, `0x${"c1".repeat(20)}`], [2, 1], 2)
    expect(
      await getSliceWalletRoot({
        account,
        chainId: 8453,
        client: createRootClient(shared)
      })
    ).toEqual({ configuration: keccak256(shared), owner: null })
  })

  it("signs a held passkey's root approval under the chain's configuration, or its creation's without code", async () => {
    const keyPair = await generateSliceWalletP256KeyPair()
    const salt = `0x${"5a".repeat(32)}` as const
    const sign = (challenge: Hex) =>
      assertTestPasskey({ challenge, key: keyPair.privateKey })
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

  it("signs under a given configuration without reading the chain, and Kernel's typed data as a message approval", async () => {
    const keyPair = await generateSliceWalletP256KeyPair()
    const configuration = getSliceWalletRootConfigurationHash({
      publicKey: keyPair.publicKeyHex,
      salt: `0x${"6b".repeat(32)}`
    })
    const validator = resolveSliceWalletDeployment({
      chainId: 8453
    }).rootValidator
    const signer = createSliceWalletLocalRootSigner({
      chainId: 8453,
      // Any read would fail.
      client: createPublicClient({
        chain: base,
        transport: custom({
          request: async ({ method }) => {
            throw new Error(`Unexpected method: ${method}.`)
          }
        })
      }),
      publicKey: keyPair.publicKeyHex,
      rootConfiguration: configuration,
      sign: (challenge) =>
        assertTestPasskey({ challenge, key: keyPair.privateKey })
    })
    const hash = keccak256(toHex("Kernel's hash"))
    const verifies = (approval: Hex, challenge: Hex) =>
      verifySliceWalletPasskeyApproval({
        approval,
        challenge,
        idOrigin: "https://id.slice.so",
        publicKey: keyPair.publicKeyHex
      })
    const nonce = 7n
    expect(
      verifies(
        await signer(hash, "user_operation", {
          purpose: "user_operation",
          userOperation: {
            callData: "0x",
            callGasLimit: 1n,
            maxFeePerGas: 1n,
            maxPriorityFeePerGas: 1n,
            nonce,
            preVerificationGas: 1n,
            sender: account,
            verificationGasLimit: 1n
          }
        }),
        getSliceWalletRootApprovalHash({
          chainId: 8453,
          configuration,
          hash,
          nonce,
          validator
        })
      )
    ).toBe(true)
    const typedData = {
      domain: { chainId: 8453, verifyingContract: account },
      message: { hash },
      primaryType: "Kernel",
      types: { Kernel: [{ name: "hash", type: "bytes32" }] }
    }
    expect(
      verifies(
        await signer(hash, "typed_data", { purpose: "typed_data", typedData }),
        getSliceWalletRootMessageApprovalHash({
          configuration,
          hash,
          validator
        })
      )
    ).toBe(true)
    await expect(
      signer(hash, "typed_data", {
        purpose: "typed_data",
        typedData: { ...typedData, domain: { chainId: 8453 } }
      })
    ).rejects.toThrow("The root request does not name its account.")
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
