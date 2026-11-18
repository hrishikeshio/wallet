import { describe, expect, it } from "bun:test"
import {
  type Address,
  concat,
  encodeAbiParameters,
  getAddress,
  type Hex,
  hashTypedData,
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
  createSliceWalletRecoveryKeyGuardians,
  decodeSliceWalletRecoveryGuardians,
  encodeSliceWalletRecoveryGuardians,
  getSliceWalletRecoveryConfigurationHash,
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
import type { SliceWalletRecoveryGuardians } from "./types/recovery"
import {
  encodeSliceWalletSecp256k1Approval,
  splitSliceWalletWeightedApprovals
} from "./weightedApproval"

// WeightedSigner's address in Slice's manifest.
const signerModule = "0x09dD919844A360F59D6e3d386261C72a7f40F94E"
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

  it("makes a browser recovery key a single guardian enough alone", () => {
    expect(createSliceWalletRecoveryKeyGuardians(alice.address)).toEqual({
      guardians: [{ address: alice.address, weight: 1 }],
      threshold: 1
    })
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
      "0x7730800d428db569cae50a2f0f1a427b32423c53aab1663d0759e2100b45cb91"
    )
    expect(hashTypedData(finalization())).toBe(
      "0x35667d384e569f6b1140a53ec4f83d74bbad578c65346440c6821881002d45e8"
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
