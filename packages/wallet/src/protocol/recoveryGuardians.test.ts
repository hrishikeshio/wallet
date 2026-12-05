import { describe, expect, it } from "bun:test"
import {
  type Address,
  concat,
  encodeAbiParameters,
  getAddress,
  type Hex,
  hashTypedData,
  hexToBytes,
  keccak256,
  pad,
  parseAbiParameters,
  parseSignature,
  serializeCompactSignature,
  signatureToCompactSignature,
  slice,
  stringToHex,
  toHex
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import {
  encodeSliceWalletCompositeSignature,
  getSliceWalletCompositeKeyDigest,
  getSliceWalletCompositeKeyId,
  getSliceWalletCompositeKeySigner,
  readSliceWalletCompositeKey
} from "./compositeKey"
import { sliceWalletLeanSphincsKeyBytes } from "./leanSphincs"
import { getSliceWalletOwnerId, sliceWalletOwnerVerifiers } from "./ownerKey"
import {
  createSliceWalletRecoveryGuardians,
  createSliceWalletRecoveryKeyGuardians,
  decodeSliceWalletRecoveryGuardians,
  encodeSliceWalletRecoveryGuardians,
  getSliceWalletRecoveryCodeCompositeKey,
  getSliceWalletRecoveryConfigurationHash,
  getSliceWalletRecoveryGuardianId,
  isSameSliceWalletRecoveryGuardians,
  normalizeSliceWalletRecoveryGuardians
} from "./recovery"
import {
  encodeSliceWalletRecoveryGuardianSignature,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryApprovalWeight,
  getSliceWalletRecoveryFinalizationTypedData,
  getSliceWalletRecoveryGuardianProofTypedData,
  recoverSliceWalletRecoveryApprovalSigner,
  verifySliceWalletRecoveryApproval,
  verifySliceWalletRecoveryGuardianProof
} from "./recoveryGuardians"
import {
  getTestLeanSphincsSeed,
  getTestLeanSphincsSigner,
  testOwnerKey
} from "./test/testOwnerKey"
import type { SliceWalletRecoveryGuardians } from "./types/recovery"
import {
  encodeSliceWalletKeyApproval,
  encodeSliceWalletSecp256k1Approval,
  splitSliceWalletWeightedApprovals
} from "./weightedApproval"

// WeightedSigner's address in Slice's manifest.
const signerModule: Address = "0xD026c00C33c06a32b770d68e490cb295583e05Fb"
const account = getAddress("0x000000000000000000000000000000000000acc0")
const permissionId = "0x5ec0e7ed"
const replayableNonce =
  (0x40n << 248n) | (0x02n << 240n) | (0x5ec0e7edn << 208n) | 7n
const chainBoundNonce = (0x02n << 240n) | (0x5ec0e7edn << 208n) | 7n
const callData = "0xe9ae5c53"
const operationHash = keccak256(stringToHex("operation"))

// Foundry's private keys 0xA11CE, 0xB0B and 0xC0C, as the Solidity tests use.
const alice = privateKeyToAccount(toHex(0xa11cen, { size: 32 }))
const bob = privateKeyToAccount(toHex(0xb0bn, { size: 32 }))
const carol = privateKeyToAccount(toHex(0xc0cn, { size: 32 }))

const twoOfThree: SliceWalletRecoveryGuardians = {
  guardians: [alice, bob, carol].map(({ address }) => ({ address, weight: 1 })),
  threshold: 2
}
const configuration = getSliceWalletRecoveryConfigurationHash({
  generation: 0,
  recoveryGuardians: twoOfThree
})

const approval = (nonce = replayableNonce) =>
  getSliceWalletRecoveryApprovalTypedData({
    chainId: 8453,
    configuration,
    operation: { callData, nonce, sender: account },
    permissionId,
    signerModule
  })

const finalization = (replayable = true) =>
  getSliceWalletRecoveryFinalizationTypedData({
    chainId: 8453,
    configuration,
    replayable,
    signerModule,
    userOperationHash: operationHash
  })

/** A guardian's packed approval of the replayable operation's proposal. */
const approve = async (guardian: typeof alice) =>
  encodeSliceWalletSecp256k1Approval(await guardian.signTypedData(approval()))

/** A guardian's packed final approval of the replayable operation. */
const finalize = async (guardian: typeof alice) =>
  encodeSliceWalletSecp256k1Approval(
    await guardian.signTypedData(finalization())
  )

/**
 * A recovery code's guardian: `wallet`'s secp256k1 key and a leanSPHINCS
 * key named by `secret`, one composite key, and its packed approval of any
 * typed data, both keys signing the key's digest of its hash.
 */
const recoveryCode = (wallet: typeof alice, secret: string) => {
  const seed = getTestLeanSphincsSeed(secret)
  const leanSphincsKey = getTestLeanSphincsSigner().publicKey(seed)
  const key = getSliceWalletRecoveryCodeCompositeKey({
    address: wallet.address,
    leanSphincs: toHex(leanSphincsKey)
  })
  return {
    approve: async (typedData: Parameters<typeof hashTypedData>[0]) => {
      const digest = getSliceWalletCompositeKeyDigest({
        hash: hashTypedData(typedData)
      })
      return encodeSliceWalletKeyApproval({
        signature: encodeSliceWalletCompositeSignature([
          { index: 0, signature: await wallet.sign({ hash: digest }) },
          {
            index: 1,
            signature: toHex(
              getTestLeanSphincsSigner().sign({
                message: hexToBytes(digest),
                publicKey: leanSphincsKey,
                seed
              })
            )
          }
        ]),
        signer: getSliceWalletCompositeKeySigner(key)
      })
    },
    id: getSliceWalletCompositeKeyId(key),
    key: {
      address: wallet.address,
      kind: "recovery-code" as const,
      leanSphincs: toHex(leanSphincsKey)
    }
  }
}

describe("recovery guardians", () => {
  it("keeps guardians in ascending address order, whatever order they come in", () => {
    const shuffled = normalizeSliceWalletRecoveryGuardians({
      guardians: [carol, alice, bob].map(({ address }) => ({
        address: address.toLowerCase() as Address,
        weight: 1
      })),
      threshold: 2
    })
    const addresses = shuffled.guardians.map(({ address }) => address)

    expect(addresses).toEqual(
      [...addresses].sort((left, right) =>
        BigInt(left) < BigInt(right) ? -1 : 1
      )
    )
    expect(isSameSliceWalletRecoveryGuardians(shuffled, twoOfThree)).toBe(true)
  })

  it("refuses sets the signer would refuse or nobody could use", () => {
    const guardians = twoOfThree.guardians
    expect(() =>
      normalizeSliceWalletRecoveryGuardians({ guardians: [], threshold: 1 })
    ).toThrow("between 1 and 16")
    expect(() =>
      normalizeSliceWalletRecoveryGuardians({
        guardians: [...guardians, guardians[0] as (typeof guardians)[number]],
        threshold: 2
      })
    ).toThrow("listed twice")
    expect(() =>
      normalizeSliceWalletRecoveryGuardians({
        guardians: [
          {
            address: "0x0000000000000000000000000000000000000000",
            weight: 1
          }
        ],
        threshold: 1
      })
    ).toThrow("zero address")
    expect(() =>
      normalizeSliceWalletRecoveryGuardians({ guardians, threshold: 4 })
    ).toThrow("reachable")
    expect(() =>
      normalizeSliceWalletRecoveryGuardians({ guardians, threshold: 0 })
    ).toThrow("reachable")
    expect(() =>
      normalizeSliceWalletRecoveryGuardians({
        guardians: [{ address: alice.address, weight: 0.5 }],
        threshold: 1
      })
    ).toThrow("positive integer")
  })

  it("encodes the install data the signer decodes, and only reads it back canonical", () => {
    const encoded = encodeSliceWalletRecoveryGuardians(twoOfThree, 3)

    const decoded = decodeSliceWalletRecoveryGuardians(encoded)
    expect(decoded.generation).toBe(3)
    expect(
      isSameSliceWalletRecoveryGuardians(decoded.recoveryGuardians, twoOfThree)
    ).toBe(true)
    // WeightedSigner's install data: guardians, weights, threshold, then the
    // generation as the salt.
    expect(slice(encoded, 32 * 3, 32 * 4)).toBe(toHex(3, { size: 32 }))
    expect(encodeSliceWalletRecoveryGuardians(twoOfThree)).toBe(
      encodeSliceWalletRecoveryGuardians(twoOfThree, 0)
    )
    // Guardians in another order are the same set but not its install data.
    const [first, second, third] = normalizeSliceWalletRecoveryGuardians(
      twoOfThree
    ).guardians.map(({ address }) => slice(address, 0))
    const reordered = concat([
      slice(encoded, 0, 32 * 5),
      ...[third, first, second].map((address) =>
        concat(["0x000000000000000000000000", address as Hex])
      ),
      slice(encoded, 32 * 8)
    ])
    expect(() => decodeSliceWalletRecoveryGuardians(reordered)).toThrow(
      "not canonical"
    )
    // A salt no generation takes.
    const salted = concat([
      slice(encoded, 0, 32 * 3),
      toHex(8, { size: 32 }),
      slice(encoded, 32 * 4)
    ])
    expect(() => decodeSliceWalletRecoveryGuardians(salted)).toThrow(
      "not canonical"
    )
    expect(() => encodeSliceWalletRecoveryGuardians(twoOfThree, 8)).toThrow(
      "generation"
    )
  })

  it("binds each generation of the same guardians to a configuration of its own", () => {
    const hashes = [0, 1, 7].map((generation) =>
      getSliceWalletRecoveryConfigurationHash({
        generation,
        recoveryGuardians: twoOfThree
      })
    )
    expect(new Set(hashes).size).toBe(3)
    expect(hashes[0]).toBe(
      keccak256(encodeSliceWalletRecoveryGuardians(twoOfThree, 0))
    )
  })

  it("makes a recovery code one guardian, its composite key, enough alone", () => {
    const leanSphincs =
      `0x${"5a".repeat(sliceWalletLeanSphincsKeyBytes)}` as const
    const key = getSliceWalletRecoveryCodeCompositeKey({
      address: alice.address,
      leanSphincs
    })
    // Both keys sign: the secp256k1 key's address, then the leanSPHINCS key
    // under its verifier, with no salt.
    expect(readSliceWalletCompositeKey(key)).toEqual({
      members: [
        alice.address.toLowerCase() as Hex,
        concat([
          sliceWalletOwnerVerifiers.leanSphincs,
          leanSphincs
        ]).toLowerCase() as Hex
      ],
      salt: "0x",
      threshold: 2
    })
    const id = getSliceWalletCompositeKeyId(key)
    expect(
      getSliceWalletRecoveryGuardianId({
        address: alice.address,
        kind: "recovery-code",
        leanSphincs
      })
    ).toBe(id)
    expect(
      createSliceWalletRecoveryKeyGuardians({
        address: alice.address,
        leanSphincs
      })
    ).toEqual({ guardians: [{ address: id, weight: 1 }], threshold: 1 })
    expect(() =>
      createSliceWalletRecoveryKeyGuardians({
        address: alice.address,
        leanSphincs: "0x1234"
      })
    ).toThrow("32 bytes")
  })

  it("names a passkey guardian as an owner, and a wallet by its address", () => {
    const passkey = `0x04${"11".repeat(64)}${"22".repeat(32)}` as const
    expect(
      getSliceWalletRecoveryGuardianId({ kind: "passkey", publicKey: passkey })
    ).toBe(getSliceWalletOwnerId(passkey))
    expect(
      getSliceWalletRecoveryGuardianId({
        address: alice.address.toLowerCase() as Address,
        kind: "wallet"
      })
    ).toBe(alice.address)
  })

  it("weighs each guardian as set up: a code at k or required, the others at 1", () => {
    const passkey = `0x04${"11".repeat(64)}${"22".repeat(32)}` as const
    const code = {
      address: alice.address,
      kind: "recovery-code" as const,
      leanSphincs: `0x${"5b".repeat(32)}` as const
    }
    const others = [
      { kind: "passkey" as const, publicKey: passkey },
      { address: bob.address, kind: "wallet" as const },
      { address: carol.address, kind: "wallet" as const }
    ]
    const weightOf = (
      guardians: SliceWalletRecoveryGuardians,
      key: Parameters<typeof getSliceWalletRecoveryGuardianId>[0]
    ) =>
      guardians.guardians.find(
        ({ address }) => address === getSliceWalletRecoveryGuardianId(key)
      )?.weight
    // The code alone, or any two of the three others.
    const either = createSliceWalletRecoveryGuardians({
      keys: [{ ...code, weight: 2 }, ...others],
      threshold: 2
    })
    expect(either.threshold).toBe(2)
    expect(weightOf(either, code)).toBe(2)
    for (const other of others) expect(weightOf(either, other)).toBe(1)
    // The code and two of the others: the code at 3 − 2 + 1, threshold 4.
    const required = createSliceWalletRecoveryGuardians({
      keys: [{ ...code, weight: 2 }, ...others],
      threshold: 4
    })
    expect(required.threshold).toBe(4)
    expect(weightOf(required, code)).toBe(2)
    expect(
      createSliceWalletRecoveryGuardians({ keys: others, threshold: 1 })
    ).toEqual(
      normalizeSliceWalletRecoveryGuardians({
        guardians: others.map((key) => ({
          address: getSliceWalletRecoveryGuardianId(key),
          weight: 1
        })),
        threshold: 1
      })
    )
    expect(() =>
      createSliceWalletRecoveryGuardians({
        keys: [{ ...code, weight: 2 }, ...others],
        threshold: 6
      })
    ).toThrow("reachable")
    expect(() =>
      createSliceWalletRecoveryGuardians({
        keys: [code, { ...code, weight: 3 }],
        threshold: 1
      })
    ).toThrow("listed twice")
  })

  it("hashes approvals and finalizations as WeightedSigner does", () => {
    // EIP-712 by hand, as packages/contracts/wallet's GuardianSignatures
    // renders it; its Foundry suite pins the same digests and checks them
    // against WeightedSigner through Kernel and EntryPoint.
    const domain = (chainId?: number) =>
      keccak256(
        chainId === undefined
          ? encodeAbiParameters(
              parseAbiParameters("bytes32, bytes32, bytes32, address"),
              [
                keccak256(
                  stringToHex(
                    "EIP712Domain(string name,string version,address verifyingContract)"
                  )
                ),
                keccak256(stringToHex("WeightedSigner")),
                keccak256(stringToHex("0.0.1")),
                signerModule
              ]
            )
          : encodeAbiParameters(
              parseAbiParameters("bytes32, bytes32, bytes32, uint256, address"),
              [
                keccak256(
                  stringToHex(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                  )
                ),
                keccak256(stringToHex("WeightedSigner")),
                keccak256(stringToHex("0.0.1")),
                BigInt(chainId),
                signerModule
              ]
            )
      )
    const digest = (separator: Hex, struct: Hex) =>
      keccak256(concat(["0x1901", separator, struct]))
    const proposal = (nonce: bigint) =>
      keccak256(
        encodeAbiParameters(
          parseAbiParameters(
            "bytes32, address, bytes32, bytes32, uint256, bytes32"
          ),
          [
            keccak256(
              stringToHex(
                "Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 configurationHash)"
              )
            ),
            account,
            pad(permissionId, { dir: "right", size: 32 }),
            keccak256(callData),
            nonce,
            configuration
          ]
        )
      )
    const userOperation = keccak256(
      encodeAbiParameters(parseAbiParameters("bytes32, bytes32, bytes32"), [
        keccak256(
          stringToHex(
            "WeightedUserOperation(bytes32 userOpHash,bytes32 configurationHash)"
          )
        ),
        operationHash,
        configuration
      ])
    )

    expect(hashTypedData(approval())).toBe(
      digest(domain(), proposal(replayableNonce))
    )
    expect(hashTypedData(approval(chainBoundNonce))).toBe(
      digest(domain(8453), proposal(chainBoundNonce))
    )
    expect(hashTypedData(finalization())).toBe(digest(domain(), userOperation))
    expect(hashTypedData(finalization(false))).toBe(
      digest(domain(8453), userOperation)
    )
    // The configuration and digests WeightedRecoveryKernel.t.sol pins for
    // the same inputs.
    expect(configuration).toBe(
      "0xa5abc3874b84660be9cfd22be90794258e9fba85dc5d23902dc3a69dee8b99b1"
    )
    expect(hashTypedData(approval())).toBe(
      "0xe4e6b8f83699541ed251e6d454d9eeb1c5e7b7772f5b8629e9f1c3a53c835e0e"
    )
    expect(hashTypedData(finalization())).toBe(
      "0x709e3e1e11a0e68e35bf6d72599b558f42429a39e63728d750a8b7afb5a531af"
    )
  })

  it("leaves the chain out of a replayable operation's approval only", () => {
    expect("chainId" in approval().domain).toBe(false)
    expect(approval(chainBoundNonce).domain).toMatchObject({ chainId: 8453 })
    expect(() =>
      getSliceWalletRecoveryApprovalTypedData({
        configuration,
        operation: { callData, nonce: chainBoundNonce, sender: account },
        permissionId,
        signerModule
      })
    ).toThrow("needs its chain")
  })

  it("packs a wallet's typed-data signature, in any form a wallet answers", async () => {
    const signature = await alice.signTypedData(approval())
    const { r, s, yParity } = parseSignature(signature)
    const yParityForm = concat([r, s, toHex(yParity as number, { size: 1 })])
    const compact = serializeCompactSignature(
      signatureToCompactSignature(parseSignature(signature))
    )
    const packed = concat(["0x00", signature])

    expect(encodeSliceWalletSecp256k1Approval(signature)).toBe(packed)
    expect(encodeSliceWalletSecp256k1Approval(yParityForm)).toBe(packed)
    expect(encodeSliceWalletSecp256k1Approval(compact)).toBe(packed)
    expect(() => encodeSliceWalletSecp256k1Approval("0x1234")).toThrow(
      "65 bytes"
    )
    expect(
      await recoverSliceWalletRecoveryApprovalSigner({
        approval: packed,
        typedData: approval()
      })
    ).toBe(alice.address)
    // Only the form the signer's ecrecover reads, and only an Ethereum key's.
    expect(
      await recoverSliceWalletRecoveryApprovalSigner({
        approval: concat(["0x00", yParityForm]),
        typedData: approval()
      })
    ).toBeNull()
    expect(
      await recoverSliceWalletRecoveryApprovalSigner({
        approval: concat(["0x02", signature]),
        typedData: approval()
      })
    ).toBeNull()
  })

  it("encodes approvals in ascending order and the finalization last", async () => {
    const approvals = await Promise.all(
      [carol, alice].map(async (guardian) => ({
        approval: await approve(guardian),
        guardian: guardian.address
      }))
    )
    const final = await finalize(bob)

    const encoded = await encodeSliceWalletRecoveryGuardianSignature({
      approvalTypedData: approval(),
      approvals,
      finalization: { approval: final, guardian: bob.address },
      finalizationTypedData: finalization(),
      recoveryGuardians: twoOfThree
    })

    const ordered = [...approvals].sort((left, right) =>
      BigInt(left.guardian) < BigInt(right.guardian) ? -1 : 1
    )
    expect(encoded).toBe(
      concat([...ordered.map(({ approval }) => approval), final])
    )
    expect(splitSliceWalletWeightedApprovals(encoded)).toEqual([
      ...ordered.map(({ approval }) => approval),
      final
    ])
  })

  it("lets a finalizer who also approved count once", async () => {
    const aliceApproval = {
      approval: await approve(alice),
      guardian: alice.address
    }
    const aliceFinal = {
      approval: await finalize(alice),
      guardian: alice.address
    }

    await expect(
      encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData: approval(),
        approvals: [aliceApproval],
        finalization: aliceFinal,
        finalizationTypedData: finalization(),
        recoveryGuardians: twoOfThree
      })
    ).rejects.toThrow("add up to 1 of the 2 needed")
    expect(
      getSliceWalletRecoveryApprovalWeight({
        recoveryGuardians: twoOfThree,
        signers: [alice.address, alice.address, bob.address]
      })
    ).toBe(2)
  })

  it("refuses, before submitting, any approval the signer would reject", async () => {
    const fromOutsider = privateKeyToAccount(toHex(0xbadn, { size: 32 }))
    const aliceFinal = {
      approval: await finalize(alice),
      guardian: alice.address
    }
    const encode = (
      approvals: readonly { approval: Hex; guardian: Address }[],
      final = aliceFinal
    ) =>
      encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData: approval(),
        approvals,
        finalization: final,
        finalizationTypedData: finalization(),
        recoveryGuardians: twoOfThree
      })

    // An approval of another operation, or claimed by someone else.
    await expect(
      encode([
        {
          approval: encodeSliceWalletSecp256k1Approval(
            await bob.signTypedData(approval(chainBoundNonce))
          ),
          guardian: bob.address
        }
      ])
    ).rejects.toThrow("is not this recovery's")
    await expect(
      encode([{ approval: await approve(carol), guardian: bob.address }])
    ).rejects.toThrow("is not this recovery's")
    // An approval under another configuration: the same guardians set up
    // again, at their next generation.
    await expect(
      encode([
        {
          approval: encodeSliceWalletSecp256k1Approval(
            await bob.signTypedData(
              getSliceWalletRecoveryApprovalTypedData({
                chainId: 8453,
                configuration: getSliceWalletRecoveryConfigurationHash({
                  generation: 1,
                  recoveryGuardians: twoOfThree
                }),
                operation: {
                  callData,
                  nonce: replayableNonce,
                  sender: account
                },
                permissionId,
                signerModule
              })
            )
          ),
          guardian: bob.address
        }
      ])
    ).rejects.toThrow("is not this recovery's")
    // A non-guardian's approval.
    await expect(
      encode([
        {
          approval: await approve(fromOutsider),
          guardian: fromOutsider.address
        }
      ])
    ).rejects.toThrow("is not this recovery's")
    // The same guardian twice.
    const bobApproval = { approval: await approve(bob), guardian: bob.address }
    await expect(encode([bobApproval, bobApproval])).rejects.toThrow(
      "approved twice"
    )
    // A finalization of another operation.
    await expect(
      encode([bobApproval], {
        approval: encodeSliceWalletSecp256k1Approval(
          await alice.signTypedData(finalization(false))
        ),
        guardian: alice.address
      })
    ).rejects.toThrow("is not this operation's")
    // A personal signature is no approval.
    await expect(
      encode([
        {
          approval: encodeSliceWalletSecp256k1Approval(
            await bob.signMessage({
              message: { raw: hashTypedData(approval()) }
            })
          ),
          guardian: bob.address
        }
      ])
    ).rejects.toThrow("is not this recovery's")
    await expect(encode([bobApproval])).resolves.toMatch(/^0x/)
  })

  it("checks one approval at a time as it arrives", async () => {
    const approvalFrom = async (
      guardian: typeof alice,
      claimed: Address = guardian.address
    ) =>
      verifySliceWalletRecoveryApproval({
        approval: { approval: await approve(guardian), guardian: claimed },
        recoveryGuardians: twoOfThree,
        typedData: approval()
      })

    expect(await approvalFrom(carol)).toBe(true)
    expect(await approvalFrom(carol, bob.address)).toBe(false)
  })

  it("reads a recovery code's composite approval as coming from its id", async () => {
    const code = recoveryCode(alice, "recovery code")
    const signed = await code.approve(approval())
    expect(
      await recoverSliceWalletRecoveryApprovalSigner({
        approval: signed,
        typedData: approval()
      })
    ).toBe(code.id)
    // Another operation's typed data, or the secp256k1 key's signature
    // alone, comes from no one.
    expect(
      await recoverSliceWalletRecoveryApprovalSigner({
        approval: signed,
        typedData: approval(chainBoundNonce)
      })
    ).toBeNull()
    const key = getSliceWalletRecoveryCodeCompositeKey(code.key)
    const digest = getSliceWalletCompositeKeyDigest({
      hash: hashTypedData(approval())
    })
    expect(
      await recoverSliceWalletRecoveryApprovalSigner({
        approval: encodeSliceWalletKeyApproval({
          signature: encodeSliceWalletCompositeSignature([
            { index: 0, signature: await alice.sign({ hash: digest }) }
          ]),
          signer: getSliceWalletCompositeKeySigner(key)
        }),
        typedData: approval()
      })
    ).toBeNull()
  })

  it("lets a code weighted at k recover alone, and k others without it", async () => {
    const code = recoveryCode(alice, "weighted code")
    const passkey = testOwnerKey(`0x04${"11".repeat(64)}`, "passkey guardian")
    const guardians = createSliceWalletRecoveryGuardians({
      keys: [
        { ...code.key, weight: 2 },
        { kind: "passkey", publicKey: passkey },
        { address: bob.address, kind: "wallet" },
        { address: carol.address, kind: "wallet" }
      ],
      threshold: 2
    })
    const setup = {
      configuration: getSliceWalletRecoveryConfigurationHash({
        generation: 0,
        recoveryGuardians: guardians
      }),
      signerModule
    }
    const approvalOf = getSliceWalletRecoveryApprovalTypedData({
      ...setup,
      operation: { callData, nonce: replayableNonce, sender: account },
      permissionId
    })
    const finalizationOf = getSliceWalletRecoveryFinalizationTypedData({
      ...setup,
      replayable: true,
      userOperationHash: operationHash
    })
    const final = {
      approval: await code.approve(finalizationOf),
      guardian: code.id
    }
    // The code signs last, and alone.
    expect(
      await encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData: approvalOf,
        approvals: [],
        finalization: final,
        finalizationTypedData: finalizationOf,
        recoveryGuardians: guardians
      })
    ).toBe(final.approval)
    // Two wallets, one approving and one signing last, without the code.
    const bobFinal = {
      approval: encodeSliceWalletSecp256k1Approval(
        await bob.signTypedData(finalizationOf)
      ),
      guardian: bob.address
    }
    const carolApproval = {
      approval: encodeSliceWalletSecp256k1Approval(
        await carol.signTypedData(approvalOf)
      ),
      guardian: carol.address
    }
    expect(
      await encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData: approvalOf,
        approvals: [carolApproval],
        finalization: bobFinal,
        finalizationTypedData: finalizationOf,
        recoveryGuardians: guardians
      })
    ).toBe(concat([carolApproval.approval, bobFinal.approval]))
    // One wallet alone is short.
    await expect(
      encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData: approvalOf,
        approvals: [],
        finalization: bobFinal,
        finalizationTypedData: finalizationOf,
        recoveryGuardians: guardians
      })
    ).rejects.toThrow("add up to 1 of the 2 needed")
  })

  it("requires the code where it is set up so: n − k + 1 for it, threshold n + 1", async () => {
    const code = recoveryCode(alice, "required code")
    // Two others, one of them needed: the code at 2, threshold 3.
    const guardians = createSliceWalletRecoveryGuardians({
      keys: [
        { ...code.key, weight: 2 },
        { address: bob.address, kind: "wallet" },
        { address: carol.address, kind: "wallet" }
      ],
      threshold: 3
    })
    const setup = {
      configuration: getSliceWalletRecoveryConfigurationHash({
        generation: 0,
        recoveryGuardians: guardians
      }),
      signerModule
    }
    const approvalOf = getSliceWalletRecoveryApprovalTypedData({
      ...setup,
      operation: { callData, nonce: replayableNonce, sender: account },
      permissionId
    })
    const finalizationOf = getSliceWalletRecoveryFinalizationTypedData({
      ...setup,
      replayable: true,
      userOperationHash: operationHash
    })
    const encode = (
      approvals: readonly { approval: Hex; guardian: Address }[],
      finalization: { approval: Hex; guardian: Address }
    ) =>
      encodeSliceWalletRecoveryGuardianSignature({
        approvalTypedData: approvalOf,
        approvals,
        finalization,
        finalizationTypedData: finalizationOf,
        recoveryGuardians: guardians
      })
    const codeFinal = {
      approval: await code.approve(finalizationOf),
      guardian: code.id
    }
    const wallet = async (guardian: typeof alice) => ({
      approval: encodeSliceWalletSecp256k1Approval(
        await guardian.signTypedData(approvalOf)
      ),
      guardian: guardian.address
    })
    // The code with one other recovers.
    await expect(encode([await wallet(bob)], codeFinal)).resolves.toMatch(/^0x/)
    // The code alone, or both others without it, doesn't.
    await expect(encode([], codeFinal)).rejects.toThrow(
      "add up to 2 of the 3 needed"
    )
    await expect(
      encode([await wallet(bob)], {
        approval: encodeSliceWalletSecp256k1Approval(
          await carol.signTypedData(finalizationOf)
        ),
        guardian: carol.address
      })
    ).rejects.toThrow("add up to 2 of the 3 needed")
    // The code may approve while another signs last.
    await expect(
      encode(
        [{ approval: await code.approve(approvalOf), guardian: code.id }],
        {
          approval: encodeSliceWalletSecp256k1Approval(
            await carol.signTypedData(finalizationOf)
          ),
          guardian: carol.address
        }
      )
    ).resolves.toMatch(/^0x/)
  })

  it("accepts a guardian proof by ecrecover alone, never as a recovery signature", async () => {
    const challenge = keccak256(stringToHex("setup"))
    const proof = getSliceWalletRecoveryGuardianProofTypedData({
      challenge,
      guardian: alice.address
    })
    const signature = await alice.signTypedData(proof)

    expect("chainId" in proof.domain).toBe(false)
    expect(
      await verifySliceWalletRecoveryGuardianProof({
        challenge,
        guardian: alice.address,
        signature
      })
    ).toBe(true)
    expect(
      await verifySliceWalletRecoveryGuardianProof({
        challenge: keccak256(stringToHex("another setup")),
        guardian: alice.address,
        signature
      })
    ).toBe(false)
    expect(
      await verifySliceWalletRecoveryGuardianProof({
        challenge,
        guardian: bob.address,
        signature
      })
    ).toBe(false)
    expect(
      await verifySliceWalletRecoveryGuardianProof({
        challenge,
        guardian: alice.address,
        signature: "0x"
      })
    ).toBe(false)
    expect(
      await verifySliceWalletRecoveryApproval({
        approval: {
          approval: encodeSliceWalletSecp256k1Approval(signature),
          guardian: alice.address
        },
        recoveryGuardians: twoOfThree,
        typedData: approval()
      })
    ).toBe(false)
  })
})
