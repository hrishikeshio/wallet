import { describe, expect, it } from "bun:test"
import {
  type Address,
  concat,
  getAddress,
  type Hex,
  hashTypedData,
  keccak256,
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
  isSameSliceWalletRecoveryGuardians,
  normalizeSliceWalletRecoveryGuardians
} from "./recovery"
import {
  encodeSliceWalletRecoveryGuardianSignature,
  getSliceWalletRecoveryApprovalTypedData,
  getSliceWalletRecoveryApprovalWeight,
  getSliceWalletRecoveryFinalizationTypedData,
  getSliceWalletRecoveryGuardianProofTypedData,
  normalizeSliceWalletRecoveryGuardianSignature,
  verifySliceWalletRecoveryApproval,
  verifySliceWalletRecoveryGuardianProof
} from "./recoveryGuardians"
import type { SliceWalletRecoveryGuardians } from "./types/recovery"

const signerModule = "0x092edb7a5cb65725e3e78452c1C79B13d7B4f32a"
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

const approval = (nonce = replayableNonce) =>
  getSliceWalletRecoveryApprovalTypedData({
    chainId: 8453,
    configurationEpoch: 1n,
    operation: { callData, nonce, sender: account },
    permissionId,
    signerModule
  })

const finalization = (replayable = true) =>
  getSliceWalletRecoveryFinalizationTypedData({
    chainId: 8453,
    configurationEpoch: 1n,
    replayable,
    signerModule,
    userOperationHash: operationHash
  })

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
    const encoded = encodeSliceWalletRecoveryGuardians(twoOfThree)

    expect(
      isSameSliceWalletRecoveryGuardians(
        decodeSliceWalletRecoveryGuardians(encoded),
        twoOfThree
      )
    ).toBe(true)
    // Guardians in another order are the same set but not its install data.
    const [first, second, third] = normalizeSliceWalletRecoveryGuardians(
      twoOfThree
    ).guardians.map(({ address }) => slice(address, 0))
    const reordered = concat([
      slice(encoded, 0, 32 * 4),
      ...[third, first, second].map((address) =>
        concat(["0x000000000000000000000000", address as Hex])
      ),
      slice(encoded, 32 * 7)
    ])
    expect(() => decodeSliceWalletRecoveryGuardians(reordered)).toThrow(
      "not canonical"
    )
  })

  it("makes a browser recovery key a single guardian enough alone", () => {
    expect(createSliceWalletRecoveryKeyGuardians(alice.address)).toEqual({
      guardians: [{ address: alice.address, weight: 1 }],
      threshold: 1
    })
  })

  it("hashes approvals and finalizations as WeightedECDSASigner does", () => {
    // The digests packages/contracts/wallet's GuardianSignatures computes for
    // the same inputs on chain 8453; the Foundry suite checks those against
    // the deployed signer through Kernel and EntryPoint.
    expect(hashTypedData(approval())).toBe(
      "0xa72932de03b57586871ea26e95e94b1c95e45c3c9afdc97821fd581d71dd4730"
    )
    expect(hashTypedData(approval(chainBoundNonce))).toBe(
      "0x95a048630431e898be12ccbaa637716a41f2625da9640b81d0ea7633be2b3442"
    )
    const epochTwo = (replayable: boolean) =>
      getSliceWalletRecoveryFinalizationTypedData({
        chainId: 8453,
        configurationEpoch: 2n,
        replayable,
        signerModule,
        userOperationHash: operationHash
      })
    expect(hashTypedData(epochTwo(true))).toBe(
      "0xcfeec1cfe01d5a0a4e307f459316c057c2637699b47a8f1ec102fb30f644a22b"
    )
    expect(hashTypedData(epochTwo(false))).toBe(
      "0xea4417f9b57e7e5439382b49a079c6655a8eba7d796994b65afb57578328eb3e"
    )
  })

  it("leaves the chain out of a replayable operation's approval only", () => {
    expect("chainId" in approval().domain).toBe(false)
    expect(approval(chainBoundNonce).domain).toMatchObject({ chainId: 8453 })
    expect(() =>
      getSliceWalletRecoveryApprovalTypedData({
        configurationEpoch: 1n,
        operation: { callData, nonce: chainBoundNonce, sender: account },
        permissionId,
        signerModule
      })
    ).toThrow("needs its chain")
  })

  it("signs with a wallet's typed-data signature, in any form a wallet answers", async () => {
    const signature = await alice.signTypedData(approval())
    // Foundry's vm.sign of the same digest with the same key.
    expect(signature).toBe(
      "0xb81eda7060375ed0e12d3a4308c17b4ceda801769cee065c18bef857b6288f7f4a81ff1eaace784f0ba727215036a268d8d1d29c71feb033c226c84bbb5bbd201c"
    )
    const { r, s, yParity } = parseSignature(signature)
    const yParityForm = concat([r, s, toHex(yParity as number, { size: 1 })])
    const compact = serializeCompactSignature(
      signatureToCompactSignature(parseSignature(signature))
    )

    expect(normalizeSliceWalletRecoveryGuardianSignature(yParityForm)).toBe(
      signature
    )
    expect(normalizeSliceWalletRecoveryGuardianSignature(compact)).toBe(
      signature
    )
    expect(() =>
      normalizeSliceWalletRecoveryGuardianSignature("0x1234")
    ).toThrow("65 bytes")
  })

  it("encodes approvals in ascending order and the finalization last", async () => {
    const approvals = await Promise.all(
      [carol, alice].map(async (guardian) => ({
        guardian: guardian.address,
        signature: await guardian.signTypedData(approval())
      }))
    )
    const final = await bob.signTypedData(finalization())

    const encoded = await encodeSliceWalletRecoveryGuardianSignature({
      approvalTypedData: approval(),
      approvals,
      finalization: { guardian: bob.address, signature: final },
      finalizationTypedData: finalization(),
      recoveryGuardians: twoOfThree
    })

    const ordered = [...approvals].sort((left, right) =>
      BigInt(left.guardian) < BigInt(right.guardian) ? -1 : 1
    )
    expect(encoded).toBe(
      concat([...ordered.map(({ signature }) => signature), final])
    )
  })

  it("lets a finalizer who also approved count once", async () => {
    const aliceApproval = {
      guardian: alice.address,
      signature: await alice.signTypedData(approval())
    }
    const aliceFinal = {
      guardian: alice.address,
      signature: await alice.signTypedData(finalization())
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

  it("refuses, before submitting, any signature the signer would reject", async () => {
    const fromOutsider = privateKeyToAccount(toHex(0xbadn, { size: 32 }))
    const aliceFinal = {
      guardian: alice.address,
      signature: await alice.signTypedData(finalization())
    }
    const encode = (
      approvals: readonly { guardian: Address; signature: Hex }[],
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
          guardian: bob.address,
          signature: await bob.signTypedData(approval(chainBoundNonce))
        }
      ])
    ).rejects.toThrow("is not this recovery's")
    await expect(
      encode([
        {
          guardian: bob.address,
          signature: await carol.signTypedData(approval())
        }
      ])
    ).rejects.toThrow("is not this recovery's")
    // A non-guardian's approval.
    await expect(
      encode([
        {
          guardian: fromOutsider.address,
          signature: await fromOutsider.signTypedData(approval())
        }
      ])
    ).rejects.toThrow("is not this recovery's")
    // The same guardian twice.
    const bobApproval = {
      guardian: bob.address,
      signature: await bob.signTypedData(approval())
    }
    await expect(encode([bobApproval, bobApproval])).rejects.toThrow(
      "approved twice"
    )
    // A finalization of another operation.
    await expect(
      encode([bobApproval], {
        guardian: alice.address,
        signature: await alice.signTypedData(finalization(false))
      })
    ).rejects.toThrow("is not this operation's")
    // A personal signature is no approval.
    await expect(
      encode([
        {
          guardian: bob.address,
          signature: await bob.signMessage({
            message: { raw: hashTypedData(approval()) }
          })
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
        approval: {
          guardian: claimed,
          signature: await guardian.signTypedData(approval())
        },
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
        approval: { guardian: alice.address, signature },
        recoveryGuardians: twoOfThree,
        typedData: approval()
      })
    ).toBe(false)
  })
})
