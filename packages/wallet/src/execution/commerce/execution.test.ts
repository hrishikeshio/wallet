import { describe, expect, it } from "bun:test"
import { type Address, type Hex, zeroAddress } from "viem"
import {
  createSliceCheckoutPolicyDescriptor,
  createSliceStoreManagementPolicyDescriptor
} from "../../protocol/execution"
import {
  getSliceWalletP256SignerId,
  getWalletPermissionId,
  type SliceWalletCheckoutPaymentAuthorization,
  type SliceWalletPermissionAuthorization,
  walletExecutionPermissionExecutionScope,
  walletExecutionPermissionStoreManagementScope
} from "../../protocol/index"
import {
  createSliceWalletCheckoutExecutionClient,
  createSliceWalletManagementExecutionClient
} from "./execution"

const account = "0x1000000000000000000000000000000000000001" as Address
const coSigner = "0x2000000000000000000000000000000000000002" as Address
const token = "0x4000000000000000000000000000000000000004" as Address
const publicKey = `0x04${"11".repeat(64)}` as Hex
const rootCredential = {
  credentialIdHash: `0x${"55".repeat(32)}` as Hex,
  publicKey: `0x04${"66".repeat(64)}` as Hex
}
const signer = getSliceWalletP256SignerId(publicKey)
const now = Math.floor(Date.now() / 1_000)
const policy = createSliceCheckoutPolicyDescriptor({
  account,
  chainId: 8453,
  expiresAt: now + 3_600,
  startsAt: now - 1,
  tokenAddresses: [token]
})
const permissionId = getWalletPermissionId(policy, signer)
const authorization = {
  accountIndex: 3,
  appOrigin: "https://store.example",
  enableNonce: "0",
  enableSignature: "0x01",
  executionGrant: {
    expiresAt: policy.validUntil,
    nonce: `0x${"22".repeat(32)}` as Hex,
    scopes: [walletExecutionPermissionExecutionScope],
    signerProof: `0x${"44".repeat(64)}` as Hex
  },
  rootCredential,
  session: {
    account,
    chainId: 8453,
    checkout: { allowanceUsdMicros: "100000000" },
    coSignerAddress: coSigner,
    expiresAt: policy.validUntil,
    grantKind: "checkout",
    permissionId,
    policy,
    publicKey,
    signerId: signer
  }
} satisfies SliceWalletPermissionAuthorization

describe("Slice checkout execution client", () => {
  it("requests co-signer configuration for the selected chain", async () => {
    let requestUrl = ""
    const client = createSliceWalletCheckoutExecutionClient({
      fetch: async (input) => {
        requestUrl = input.toString()
        return Response.json({ coSignerAddress: coSigner })
      }
    })

    await expect(client.getConfiguration(31337)).resolves.toEqual({
      coSignerAddress: coSigner
    })
    const url = new URL(requestUrl)
    expect(url.origin).toBe("https://api.slice.so")
    expect(url.pathname).toBe(
      "/v1/wallet-permissions/execution/p256/configuration"
    )
    expect(url.searchParams.get("chainId")).toBe("31337")
    // A zero co-signer can never sign: no key names it.
    for (const coSignerAddress of [zeroAddress, "0x1234"])
      await expect(
        createSliceWalletCheckoutExecutionClient({
          fetch: async () => Response.json({ coSignerAddress })
        }).getConfiguration(31337)
      ).rejects.toThrow("Slice execution configuration is invalid.")
  })

  it("reaches the Slice API the harness selects when each request starts", async () => {
    const serviceOriginsHook = Symbol.for("slice.serviceOrigins")
    const requestUrls: string[] = []
    const client = createSliceWalletCheckoutExecutionClient({
      fetch: async (input) => {
        requestUrls.push(input.toString())
        return Response.json({ coSignerAddress: coSigner })
      }
    })
    Reflect.set(globalThis, serviceOriginsHook, {
      api: "http://127.0.0.1:18787"
    })
    try {
      await client.getConfiguration(31337)
    } finally {
      Reflect.deleteProperty(globalThis, serviceOriginsHook)
    }
    expect(requestUrls.map((url) => new URL(url).origin)).toEqual([
      "http://127.0.0.1:18787"
    ])
  })

  it("requests and validates the one-use grant nonce", async () => {
    let body = ""
    const nonce = `0x${"ab".repeat(32)}` as Hex
    const client = createSliceWalletCheckoutExecutionClient({
      fetch: async (input, init) => {
        expect(new URL(input.toString()).pathname).toBe(
          "/v1/wallet-permissions/nonce"
        )
        body = String(init?.body)
        return Response.json({
          nonce,
          expiresAt: new Date(Date.now() + 120_123).toISOString()
        })
      }
    })
    expect(await client.createGrantChallenge("https://store.example")).toEqual({
      nonce
    })
    expect(JSON.parse(body)).toEqual({ appOrigin: "https://store.example" })
  })
  it("registers the full root payment operation and both signed budgets", async () => {
    let body = ""
    const limits = { currency: "EUR", daily: 75, monthly: 250 } as const
    const {
      enableNonce: _enableNonce,
      enableSignature: _enableSignature,
      ...fields
    } = authorization
    const paymentAuthorization: SliceWalletCheckoutPaymentAuthorization = {
      ...fields,
      session: {
        ...fields.session,
        // A browser's key: new terms of the account, with their version and salt.
        checkout: {
          limits,
          termsSalt: `0x${"ab".repeat(32)}`,
          termsVersion: 2
        }
      },
      rootUserOperation: {
        sender: account,
        nonce: "0x0",
        callData: "0x1234",
        signature: "0xabcd"
      }
    }
    const client = createSliceWalletCheckoutExecutionClient({
      fetch: async (_input, init) => {
        body = String(init?.body)
        return Response.json({
          coSignerAddress: coSigner,
          limits,
          termsSalt: `0x${"ab".repeat(32)}`,
          termsVersion: 2,
          walletPermissionId: "pending-install",
          expiresAt: new Date(policy.validUntil * 1_000).toISOString(),
          permissionId,
          previousSessions: [],
          requiresFinalization: true,
          signerAddress: signer
        })
      }
    })
    const result = await client.registerAuthorization(paymentAuthorization)
    expect(result.requiresFinalization).toBe(true)
    expect(JSON.parse(body)).toMatchObject({
      limits,
      enableNonce: "0",
      rootUserOperation: {
        sender: account,
        nonce: "0x0",
        callData: "0x1234",
        signature: "0xabcd"
      },
      signerProof: fields.executionGrant.signerProof
    })
    expect(JSON.parse(body).enableSignature).toBeUndefined()
  })

  it("serializes only ceremony-authorized grant fields", async () => {
    let requestBody = ""
    const fetchImpl = async (_input: RequestInfo | URL, init?: RequestInit) => {
      requestBody = String(init?.body ?? "")
      return new Response(
        JSON.stringify({
          allowanceUsdMicros: "100000000",
          coSignerAddress: coSigner,
          walletPermissionId: "permission-1",
          expiresAt: new Date(policy.validUntil * 1_000).toISOString(),
          permissionId,
          previousSessions: [],
          requiresFinalization: false,
          signerAddress: signer
        }),
        { headers: { "content-type": "application/json" }, status: 200 }
      )
    }
    const client = createSliceWalletCheckoutExecutionClient({
      fetch: fetchImpl
    })

    await client.registerAuthorization(authorization)
    const body = JSON.parse(requestBody) as {
      accountAddress: Address
      accountIndex: number
      appOrigin: string
      enableSignature: Hex
      permissionId: Hex
      privateKey?: Hex
      rootCredentialIdHash: Hex
      rootPublicKey: Hex
      signerId: Address
      signerScheme: string
    }
    expect(body).toMatchObject({
      accountAddress: account,
      accountIndex: 3,
      appOrigin: "https://store.example",
      enableSignature: "0x01",
      permissionId,
      rootCredentialIdHash: rootCredential.credentialIdHash,
      rootPublicKey: rootCredential.publicKey,
      signerId: signer,
      signerScheme: "p256"
    })
    expect(body.privateKey).toBeUndefined()
  })

  it("uses challenge-bound proof routes and hex-serializes user operations", async () => {
    const bodies: string[] = []
    const fetchImpl = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : input.toString()
      if (url.endsWith("/challenge")) {
        return Response.json({
          challenge: `0x${"55".repeat(32)}`,
          challengeExpiresAt: now + 120,
          challengeIssuedAt: now,
          validUntil: now + 120,
          windowEndExclusive: now + 86_400,
          windowId: "lifetime",
          windowStart: now - 100
        })
      }
      bodies.push(String(init?.body ?? ""))
      return Response.json({
        coSignature: `0x${"66".repeat(65)}`,
        currency: "USD",
        proposalHash: `0x${"77".repeat(32)}`,
        remainingMicros: "99000000",
        userOperationHash: `0x${"88".repeat(32)}`,
        validUntil: now + 120
      })
    }
    const client = createSliceWalletCheckoutExecutionClient({
      fetch: fetchImpl
    })
    const challenge = await client.createChallenge("permission-1")
    await client.coSign({
      ...challenge,
      walletPermissionId: "permission-1",
      proofSignature: `0x${"99".repeat(64)}`,
      userOperation: {
        callData: "0x1234",
        callGasLimit: 1n,
        maxFeePerGas: 2n,
        maxPriorityFeePerGas: 1n,
        nonce: 3n,
        preVerificationGas: 4n,
        sender: account,
        verificationGasLimit: 5n
      }
    })

    const body = JSON.parse(bodies[0] ?? "") as {
      challengeExpiresAt: number
      userOperation: { nonce: string }
      windowId: string
    }
    expect(body.challengeExpiresAt).toBe(now + 120)
    expect(body.userOperation.nonce).toBe("0x3")
    expect(body.windowId).toBe("lifetime")
  })

  it("surfaces a non-final replacement so the caller can renew its proof", async () => {
    const client = createSliceWalletCheckoutExecutionClient({
      fetch: async () =>
        Response.json({ error: "revocation_not_final" }, { status: 409 })
    })
    await expect(
      client.finalizeReplacement({
        challenge: `0x${"55".repeat(32)}`,
        walletPermissionId: "permission-1",
        expectedDisableCallHash: `0x${"66".repeat(32)}`,
        expiresAt: now + 120,
        proofSignature: `0x${"77".repeat(64)}`,
        userOperationHash: `0x${"88".repeat(32)}`
      })
    ).rejects.toMatchObject({ code: "revocation_not_final", status: 409 })
  })
})

describe("Slice management execution client", () => {
  it("sends a grant the account installed again once where the API can't see the install yet, and a root-signed one never", async () => {
    const managementPolicy = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: now + 3_600,
      startsAt: now - 1
    })
    const managementPermissionId = getWalletPermissionId(
      managementPolicy,
      signer
    )
    const installUserOperationHash = `0x${"66".repeat(32)}` as Hex
    const authorizationOf = (
      authority:
        | { enableSignature: Hex }
        | { enableSignature: "0x"; installUserOperationHash: Hex }
    ) =>
      ({
        accountIndex: 0,
        appOrigin: "https://dashboard.example",
        enableNonce: "0",
        ...authority,
        executionGrant: {
          expiresAt: managementPolicy.validUntil,
          nonce: `0x${"22".repeat(32)}` as Hex,
          scopes: [walletExecutionPermissionStoreManagementScope],
          signerProof: `0x${"44".repeat(64)}` as Hex
        },
        rootCredential,
        session: {
          account,
          chainId: 8453,
          coSignerAddress: coSigner,
          expiresAt: managementPolicy.validUntil,
          grantKind: "management",
          permissionId: managementPermissionId,
          policy: managementPolicy,
          publicKey,
          signerId: signer
        }
      }) satisfies SliceWalletPermissionAuthorization
    const registered = Response.json({
      coSignerAddress: coSigner,
      walletPermissionId: "management-1",
      expiresAt: new Date(managementPolicy.validUntil * 1_000).toISOString(),
      permissionId: managementPermissionId,
      previousSessions: [],
      requiresFinalization: false,
      signerAddress: signer
    })
    const answering = (answers: Response[]) => {
      const bodies: string[] = []
      return {
        bodies,
        client: createSliceWalletManagementExecutionClient({
          fetch: async (_input, init) => {
            bodies.push(String(init?.body ?? ""))
            const answer = answers.shift()
            if (answer === undefined) throw new Error("No answer left.")
            return answer
          }
        })
      }
    }
    const lagging = answering([
      Response.json({ error: "permission_not_installed" }, { status: 409 }),
      registered.clone()
    ])
    await expect(
      lagging.client.registerAuthorization(
        authorizationOf({ enableSignature: "0x", installUserOperationHash })
      )
    ).resolves.toMatchObject({ walletPermissionId: "management-1" })
    // The same request, twice: its nonce is spent only on acceptance.
    expect(lagging.bodies).toHaveLength(2)
    expect(lagging.bodies[1]).toBe(lagging.bodies[0])
    // It names the install operation in place of a root approval.
    expect(JSON.parse(lagging.bodies[0] ?? "{}")).toMatchObject({
      enableNonce: "0",
      installUserOperationHash
    })
    expect(JSON.parse(lagging.bodies[0] ?? "{}")).not.toHaveProperty(
      "enableSignature"
    )

    const signed = answering([
      Response.json({ error: "verification_unavailable" }, { status: 503 }),
      registered.clone()
    ])
    await expect(
      signed.client.registerAuthorization(
        authorizationOf({ enableSignature: "0x01" })
      )
    ).rejects.toThrow()
    expect(signed.bodies).toHaveLength(1)
  }, 10_000)

  it("forwards only the root-authorized account-wide P-256 grant", async () => {
    const managementPolicy = createSliceStoreManagementPolicyDescriptor({
      account,
      chainId: 8453,
      expiresAt: now + 3_600,
      startsAt: now - 1
    })
    const managementPermissionId = getWalletPermissionId(
      managementPolicy,
      signer
    )
    const managementAuthorization = {
      accountIndex: 2,
      appOrigin: "https://dashboard.example",
      enableNonce: "1",
      enableSignature: "0x01",
      executionGrant: {
        expiresAt: managementPolicy.validUntil,
        nonce: `0x${"22".repeat(32)}` as Hex,
        scopes: [walletExecutionPermissionStoreManagementScope],
        signerProof: `0x${"44".repeat(64)}` as Hex
      },
      rootCredential,
      session: {
        account,
        chainId: 8453,
        coSignerAddress: coSigner,
        expiresAt: managementPolicy.validUntil,
        grantKind: "management",
        permissionId: managementPermissionId,
        policy: managementPolicy,
        publicKey,
        signerId: signer
      }
    } satisfies SliceWalletPermissionAuthorization
    let requestBody = ""
    let answeredCoSigner: Address = coSigner
    const client = createSliceWalletManagementExecutionClient({
      fetch: async (_input, init) => {
        requestBody = String(init?.body ?? "")
        return Response.json({
          coSignerAddress: answeredCoSigner,
          walletPermissionId: "management-1",
          expiresAt: new Date(
            managementPolicy.validUntil * 1_000
          ).toISOString(),
          permissionId: managementPermissionId,
          previousSessions: [],
          requiresFinalization: false,
          signerAddress: signer
        })
      }
    })
    await client.registerAuthorization(managementAuthorization)
    const body = JSON.parse(requestBody) as {
      accountIndex: number
      coSignerAddress: Address
      enableSignature: Hex
      grantKind: string
      privateKey?: string
      rootCredentialIdHash: Hex
      rootPublicKey: Hex
      signerScheme: string
    }
    expect(body).toMatchObject({
      accountIndex: 2,
      // The key's co-signer, which Slice records and echoes.
      coSignerAddress: coSigner,
      grantKind: "management",
      enableSignature: "0x01",
      rootCredentialIdHash: rootCredential.credentialIdHash,
      rootPublicKey: rootCredential.publicKey,
      signerScheme: "p256"
    })
    expect("slicerId" in body).toBe(false)
    expect("slicerAddress" in body).toBe(false)
    expect(body.privateKey).toBeUndefined()
    // A registration naming another co-signer is not this key's.
    answeredCoSigner = token
    await expect(
      client.registerAuthorization(managementAuthorization)
    ).rejects.toThrow(
      "Slice management grant response does not match its request."
    )
  })

  it("asks Slice to co-sign a store-management key's operation, and checks the answer", async () => {
    const coSignature = `0x${"bb".repeat(65)}` as Hex
    const proposalHash = `0x${"66".repeat(32)}` as Hex
    const userOperationHash = `0x${"67".repeat(32)}` as Hex
    const requests: { body: string; method?: string; url: string }[] = []
    let answer: Record<string, string | number> = {
      coSignature,
      proposalHash,
      userOperationHash,
      validUntil: now + 120
    }
    const client = createSliceWalletManagementExecutionClient({
      fetch: async (input, init) => {
        requests.push({
          body: String(init?.body ?? ""),
          method: init?.method,
          url: input.toString()
        })
        return new URL(input.toString()).pathname.endsWith("/configuration")
          ? Response.json({ coSignerAddress: coSigner })
          : Response.json(answer)
      }
    })
    const request = {
      signature: `0x${"77".repeat(64)}` as Hex,
      userOperation: {
        callData: "0x1234" as Hex,
        callGasLimit: 100_000n,
        maxFeePerGas: 1n,
        maxPriorityFeePerGas: 1n,
        nonce: 7n,
        preVerificationGas: 50_000n,
        sender: account,
        verificationGasLimit: 100_000n
      },
      validUntil: now + 120,
      walletPermissionId: "management 1"
    }
    await expect(client.coSign(request)).resolves.toEqual({
      coSignature,
      proposalHash,
      userOperationHash,
      validUntil: now + 120
    })
    const [sent] = requests
    expect(sent?.method).toBe("POST")
    expect(new URL(sent?.url ?? "").pathname).toBe(
      "/v1/wallet-permissions/execution/p256/management%201/management/co-sign"
    )
    // The key's proposal and the operation it covers, quantities as hex.
    expect(JSON.parse(sent?.body ?? "{}")).toEqual({
      signature: request.signature,
      userOperation: {
        callData: "0x1234",
        callGasLimit: "0x186a0",
        maxFeePerGas: "0x1",
        maxPriorityFeePerGas: "0x1",
        nonce: "0x7",
        preVerificationGas: "0xc350",
        sender: account,
        verificationGasLimit: "0x186a0"
      },
      validUntil: now + 120
    })
    for (const invalid of [
      { validUntil: now + 121 },
      { coSignature: `0x${"bb".repeat(64)}` },
      { proposalHash: "0x66" },
      { userOperationHash: "0x67" }
    ]) {
      answer = {
        coSignature,
        proposalHash,
        userOperationHash,
        validUntil: now + 120,
        ...invalid
      }
      await expect(client.coSign(request)).rejects.toThrow(
        "Slice co-signer response is invalid."
      )
    }
    // Slice's co-signer on the chain, which a new key names.
    await expect(client.getConfiguration(8453)).resolves.toEqual({
      coSignerAddress: coSigner
    })
    expect(
      new URL(requests.at(-1)?.url ?? "").searchParams.get("chainId")
    ).toBe("8453")
  })
})
