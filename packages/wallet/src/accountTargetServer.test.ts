import { describe, expect, test } from "bun:test"
import { concat, getAddress, type Hex, zeroAddress, zeroHash } from "viem"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import {
  getKernelChainAgnosticUserOperationHash,
  kernelEntryPoint
} from "./protocol/kernel"
import { getSliceWalletOwnerId } from "./protocol/ownerKey"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "./protocol/rotationNonce"
import { testOwnerKey } from "./protocol/test/testOwnerKey"
import {
  getSliceWalletRootInstallHash,
  getSliceWalletRootOperationApprovalHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
// Everything a server needs to bring a chain to the target, from its entry.
import {
  buildSliceWalletAccountTargetCalls,
  encodeKernelCalls,
  getSliceWalletAccountTargetKey,
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetScope,
  hashSliceWalletAccountTarget,
  hasSliceWalletAccountTargetAuthority,
  parseSliceWalletAccountTarget,
  parseSliceWalletAccountTargetProof,
  readSliceWalletAccountState,
  readSliceWalletAccountTargetMarkers,
  resolveSliceWalletAccountTargetAction,
  type SliceWalletAccountChangeScope,
  type SliceWalletAccountState,
  type SliceWalletAccountTargetProof,
  selectSliceWalletAccountTargetRemoved,
  serializeSliceWalletAccountTargetProof,
  sliceWalletAccountTargetVersionKey
} from "./server"
import { createTestOwner, signTestOwnerApproval } from "./test/testOwner"

const idOrigin = "https://id.slice.so"
const chainId = 8453
const account = "0x2222222222222222222222222222222222222222" as const
type Credential = { credentialIdHash: Hex; publicKey: Hex }

const ownerKeys = await createTestOwner("owner")
const owner = {
  credentialIdHash: `0x${"a1".repeat(32)}`,
  publicKey: ownerKeys.publicKey
} as const
/** An owner the target removes. Its keys sign nothing here. */
const tablet = {
  credentialIdHash: `0x${"d2".repeat(32)}`,
  publicKey: testOwnerKey(
    `0x04${"00".repeat(31)}05${"00".repeat(31)}06`,
    "tablet"
  )
} as const
const target = parseSliceWalletAccountTarget({
  account,
  owners: [owner],
  recovery: null,
  removed: [{ ...tablet, version: 1 }],
  version: 1
})
const scope = getSliceWalletAccountTargetScope({ target })
/** The account's creation: the owner and the tablet. */
const installHash = getSliceWalletRootInstallHash({
  owners: [owner, tablet],
  salt: sliceWalletRootCreationSalt
})

/**
 * A chain's state as one read answers it, written out by hand for the
 * scope: no client, no request. `owners` are the root's owners, every key
 * stands at `sequence`.
 */
const stateOf = ({
  of = scope,
  owners = [owner, tablet],
  sequence = 0n,
  version = 0n
}: {
  of?: SliceWalletAccountChangeScope
  owners?: readonly Credential[]
  sequence?: bigint
  version?: bigint
} = {}): SliceWalletAccountState => {
  const held = new Set(
    owners.map(({ publicKey }) =>
      getSliceWalletOwnerId(publicKey).toLowerCase()
    )
  )
  return {
    chainId,
    deployed: true,
    digest: zeroHash,
    funds: { balance: 0n, deposit: 0n },
    installNonceFloor: 0n,
    installNonces: new Map(
      (of.installNonceKeys ?? []).map((key) => [
        key,
        key === sliceWalletAccountTargetVersionKey ? version : 0n
      ])
    ),
    nonces: new Map(of.keys.map((key) => [key, sequence])),
    pendingProposals: [],
    permissions: new Map(
      of.permissionIds.map((permissionId) => [
        permissionId,
        { installed: false, policies: [], signer: zeroAddress }
      ])
    ),
    root: {
      configuration: installHash,
      installHash,
      owners: of.owners
        .filter((id) => held.has(id.toLowerCase() as Hex))
        .map((id) => getAddress(id)),
      removed: [],
      threshold: 1,
      totalWeight: owners.length,
      validationId: concat([
        "0x01",
        sliceWalletKernelAddresses.weightedValidator
      ])
    }
  }
}

/** The chain the change was signed for: it still holds the tablet. */
const signedFor = stateOf()
const built = buildSliceWalletAccountTargetCalls({
  chainId,
  state: signedFor,
  target
})
const [calls = []] = built.operations
/** The row's proof: the change, signed once by the owner for every chain. */
const unsigned = {
  callData: encodeKernelCalls(calls),
  callGasLimit: 700_000n,
  maxFeePerGas: 0n,
  maxPriorityFeePerGas: 0n,
  nonce: sliceWalletReplayableRotationNonceKey << 64n,
  preVerificationGas: 100_000n,
  sender: account,
  signature: "0x" as Hex,
  verificationGasLimit: 2_000_000n
}
const signed: SliceWalletAccountTargetProof = {
  chainId: null,
  signer: { ...owner, installHash },
  userOperation: {
    ...unsigned,
    signature: await signTestOwnerApproval({
      hash: getSliceWalletRootOperationApprovalHash({
        chainId,
        installHash,
        replayable: true,
        userOperationHash: getKernelChainAgnosticUserOperationHash({
          entryPointAddress: kernelEntryPoint.address,
          userOperation: unsigned
        }),
        validator: sliceWalletKernelAddresses.weightedValidator
      }),
      origin: idOrigin,
      owner: ownerKeys
    })
  }
}
/** As a server holds it: read back from what the registry stores. */
const row = {
  proof: parseSliceWalletAccountTargetProof(
    JSON.parse(JSON.stringify(serializeSliceWalletAccountTargetProof(signed)))
  ),
  target
}

/**
 * What a server that signs nothing checks before it sends the row's stored
 * operation to a chain, from the rows and that chain's state alone.
 */
const storedOperationServes = (state: SliceWalletAccountState) => {
  const { proof } = row
  const decision = resolveSliceWalletAccountTargetAction({
    // Nobody signs now: the passkey that acts is the one that signed.
    acting: proof.signer,
    idOrigin,
    row,
    state
  })
  if (!decision.apply) return decision.reason
  const { nonce } = proof.userOperation
  if (state.nonces.get(nonce >> 64n) !== (nonce & 0xffff_ffff_ffff_ffffn))
    return "another_nonce"
  const [operation, ...more] = buildSliceWalletAccountTargetCalls({
    chainId,
    state,
    target: row.target
  }).operations
  return operation !== undefined &&
    more.length === 0 &&
    encodeKernelCalls(operation) === proof.userOperation.callData
    ? "serves"
    : "other_calls"
}

describe("bringing a chain to the target from the server entry", () => {
  test("takes rows and a chain's state, and no client, signer or session", () => {
    expect(typeof readSliceWalletAccountState).toBe("function")
    expect(scope.keys).toEqual([
      sliceWalletChainRotationNonceKey,
      sliceWalletReplayableRotationNonceKey
    ])
    expect(
      getSliceWalletAccountTargetMarkers({
        state: signedFor,
        targetHash: hashSliceWalletAccountTarget(target)
      })
    ).toEqual({ floor: 0n, holdsTarget: false, version: 0n })
    // The tablet's removal and two markers.
    expect(built.operations).toHaveLength(1)
    expect(calls).toHaveLength(3)
    expect(calls.slice(-2)).toEqual([...built.markers])
    expect(
      readSliceWalletAccountTargetMarkers({
        account,
        callData: row.proof.userOperation.callData
      })
    ).toEqual({
      targetKey: getSliceWalletAccountTargetKey(
        hashSliceWalletAccountTarget(target)
      ),
      version: 1
    })
    expect(
      hasSliceWalletAccountTargetAuthority({
        creation: undefined,
        credential: owner,
        installHash,
        state: signedFor
      })
    ).toBe(true)
  })

  test("tells the chains the row's one signed operation serves from those it does not", () => {
    // A chain in the state the change was signed for.
    expect(storedOperationServes(signedFor)).toBe("serves")
    // One that never held the tablet needs other calls: the stored ones
    // would revert there, and spend the operation's nonce for nothing.
    expect(storedOperationServes(stateOf({ owners: [owner] }))).toBe(
      "other_calls"
    )
    // One where the copies' key already moved on.
    expect(storedOperationServes(stateOf({ sequence: 1n }))).toBe(
      "another_nonce"
    )
    // One whose root no longer holds the signer, and one already at the
    // target.
    expect(storedOperationServes(stateOf({ owners: [tablet] }))).toBe(
      "signer_without_authority"
    )
    expect(storedOperationServes(stateOf({ version: 1n }))).toBe(
      "not_above_version"
    )
  })

  test("keeps the removed list bounded from what the chains' states still hold", () => {
    // A chain that took the removal: the tablet is gone, whatever version
    // the chain is marked with.
    const applied = stateOf({ owners: [owner] })
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [
          { chainId: 1, state: applied },
          { chainId, state: signedFor }
        ],
        removed: target.removed
      })
    ).toEqual({ removed: target.removed })
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [{ chainId, state: applied }],
        removed: target.removed
      })
    ).toEqual({ removed: [] })
    // A version marker says nothing: marked, the chain still holds the
    // tablet, and the entry stays.
    expect(
      selectSliceWalletAccountTargetRemoved({
        chains: [{ chainId, state: stateOf({ version: 9n }) }],
        removed: target.removed
      })
    ).toEqual({ removed: target.removed })
  })
})
