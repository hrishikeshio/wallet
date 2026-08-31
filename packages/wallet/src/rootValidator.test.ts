import { describe, expect, it, mock } from "bun:test"
import {
  createPublicClient,
  custom,
  decodeAbiParameters,
  encodeAbiParameters
} from "viem"
import { anvil, base } from "viem/chains"
import {
  createSliceWalletRootValidator,
  getSliceWalletRootValidatorPublicKey,
  getSliceWalletWebAuthnDummySignature,
  parseSliceWalletUncompressedPublicKey
} from "./rootValidator"

const account = "0x1000000000000000000000000000000000000001" as const
const publicKey =
  "0x04000000000000000000000000000000000000000000000000000000000000007b00000000000000000000000000000000000000000000000000000000000001c8" as const
const createRootStorageClient = (x: bigint, y: bigint) =>
  createPublicClient({
    chain: base,
    transport: custom({
      request: async () =>
        encodeAbiParameters([{ type: "uint256" }, { type: "uint256" }], [x, y])
    })
  })

describe("Slice wallet root validator state", () => {
  it("uses environment-matched origin and RP data in stub assertions", () => {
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

  it("parses uncompressed root public keys", () => {
    expect(parseSliceWalletUncompressedPublicKey(publicKey)).toEqual({
      x: 123n,
      y: 456n
    })
    expect(() => parseSliceWalletUncompressedPublicKey("0x04")).toThrow(
      "uncompressed P-256"
    )
  })

  it("returns the installed coordinates and treats zero storage as absent", async () => {
    const installed = await getSliceWalletRootValidatorPublicKey({
      account,
      chainId: 8453,
      client: createRootStorageClient(123n, 456n)
    })
    const absent = await getSliceWalletRootValidatorPublicKey({
      account,
      chainId: 8453,
      client: createRootStorageClient(0n, 0n)
    })

    expect(installed).toEqual({ x: 123n, y: 456n })
    expect(absent).toBeNull()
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
