import { describe, expect, test } from "bun:test"
import { concat, type Hex, zeroAddress, zeroHash } from "viem"
import { sliceWalletKernelAddresses } from "./protocol/constants"
import { parseSliceWalletUncompressedPublicKey } from "./protocol/devicePermission"
import {
  getKernelChainAgnosticUserOperationHash,
  getKernelReplayableRootNonceKey,
  kernelEntryPoint
} from "./protocol/kernel"
import { getSliceWalletP256SignerId } from "./protocol/p256Server"
import {
  getSliceWalletRootConfigurationHash,
  getSliceWalletRootOperationApprovalHash,
  sliceWalletRootCreationSalt
} from "./protocol/weightedRoot"
// Everything a server needs to bring a chain to the target, from its entry.
import {
  buildSliceWalletAccountTargetCalls,
  encodeKernelCalls,
  generateSliceWalletP256KeyPair,
  getSliceWalletAccountTargetAuthority,
  getSliceWalletAccountTargetKey,
  getSliceWalletAccountTargetMarkers,
  getSliceWalletAccountTargetScope,
  getSliceWalletDevicePermissionId,
  hashSliceWalletAccountTarget,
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
import { signTestPasskeyApproval } from "./test/passkeyApproval"

const idOrigin = "https://id.slice.so"
const chainId = 8453
const account = "0x2222222222222222222222222222222222222222" as const
type Credential = { credentialIdHash: Hex; publicKey: Hex }

const mainKey = await generateSliceWalletP256KeyPair()
const main = {
  credentialIdHash: `0x${"a1".repeat(32)}`,
  publicKey: mainKey.publicKeyHex
} as const
/** A device the target removes. Its key signs nothing here. */
const tablet = {
  credentialIdHash: `0x${"d2".repeat(32)}`,
  publicKey: `0x04${"00".repeat(31)}05${"00".repeat(31)}06`
} as const
const target = parseSliceWalletAccountTarget({
  account,
  recovery: null,
  removed: [{ credentialIdHash: tablet.credentialIdHash, version: 1 }],
  root: main,
  rootSalt: sliceWalletRootCreationSalt,
  version: 1
})
const scope = getSliceWalletAccountTargetScope({
  passkeys: [{ credential: main }],
  target
})

/**
 * A chain's state as one read answers it, written out by hand for the
 * scope: no client, no request. `root` is the chain's root passkey and
 * `devices` the passkeys it holds as devices; every key stands unused.
 */
const stateOf = ({
  devices = [],
  of = scope,
  root = main,
  version = 0n
}: {
  devices?: readonly Credential[]
  of?: SliceWalletAccountChangeScope
  root?: Credential
  version?: bigint
} = {}): SliceWalletAccountState => ({
  chainId,
  deployed: true,
  digest: zeroHash,
  installNonceFloor: 0n,
  installNonces: new Map(
    (of.installNonceKeys ?? []).map((key) => [
      key,
      key === sliceWalletAccountTargetVersionKey ? version : 0n
    ])
  ),
  nonces: new Map(of.keys.map((key) => [key, 0n])),
  pendingProposals: [],
  permissions: new Map(
    of.permissionIds.map((permissionId) => {
      const device = devices.find(
        ({ credentialIdHash }) =>
          getSliceWalletDevicePermissionId(credentialIdHash) === permissionId
      )
      return [
        permissionId,
        device === undefined
          ? {
              installed: false,
              policies: [],
              publicKey: null,
              signer: zeroAddress
            }
          : {
              installed: true,
              policies: [sliceWalletKernelAddresses.devicePolicy],
              publicKey: parseSliceWalletUncompressedPublicKey(
                device.publicKey
              ),
              signer: sliceWalletKernelAddresses.webAuthnSigner
            }
      ]
    })
  ),
  root: {
    configuration: getSliceWalletRootConfigurationHash({
      publicKey: root.publicKey,
      salt: sliceWalletRootCreationSalt
    }),
    owner: getSliceWalletP256SignerId(root.publicKey),
    validationId: concat(["0x01", sliceWalletKernelAddresses.weightedValidator])
  }
})

/** The chain the change was signed for: it still holds the tablet. */
const signedFor = stateOf({ devices: [tablet] })
const built = buildSliceWalletAccountTargetCalls({
  chainId,
  state: signedFor,
  target
})
const [calls = []] = built.operations
/** The row's proof: the change, signed once by the main passkey for every chain. */
const unsigned = {
  callData: encodeKernelCalls(calls),
  callGasLimit: 700_000n,
  maxFeePerGas: 0n,
  maxPriorityFeePerGas: 0n,
  nonce: getKernelReplayableRootNonceKey() << 64n,
  preVerificationGas: 100_000n,
  sender: account,
  signature: "0x" as Hex,
  verificationGasLimit: 2_000_000n
}
/** The main passkey's root on every chain: the creation's. */
const configuration = getSliceWalletRootConfigurationHash({
  publicKey: main.publicKey,
  salt: sliceWalletRootCreationSalt
})
const signed: SliceWalletAccountTargetProof = {
  chainId: null,
  signer: { ...main, configuration, kind: "root" },
  userOperation: {
    ...unsigned,
    signature: await signTestPasskeyApproval({
      challenge: getSliceWalletRootOperationApprovalHash({
        chainId,
        configuration,
        replayable: true,
        userOperationHash: getKernelChainAgnosticUserOperationHash({
          entryPointAddress: kernelEntryPoint.address,
          userOperation: unsigned
        }),
        validator: sliceWalletKernelAddresses.weightedValidator
      }),
      key: mainKey.privateKey,
      origin: idOrigin,
      publicKey: main.publicKey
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
    acting: { credential: proof.signer },
    creationRoot: main,
    idOrigin,
    row,
    state
  })
  if (!decision.apply) return decision.reason
  // The operation is validated as its signer signed it: as the root.
  if (
    getSliceWalletAccountTargetAuthority({
      account,
      creationRoot: main,
      credential: proof.signer,
      idOrigin,
      state
    }) !== proof.signer.kind
  )
    return "another_validation"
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
    expect(
      getSliceWalletAccountTargetMarkers({
        state: signedFor,
        targetHash: hashSliceWalletAccountTarget(target)
      })
    ).toEqual({ floor: 0n, holdsTarget: false, version: 0n })
    // The device's two uninstall calls, four approval burns and two markers.
    expect(built.operations).toHaveLength(1)
    expect(calls).toHaveLength(8)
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
      resolveSliceWalletAccountTargetAction({
        acting: { credential: main },
        creationRoot: main,
        idOrigin,
        row,
        state: signedFor
      })
    ).toEqual({ apply: true, marked: false })
  })

  test("tells the chains the row's one signed operation serves from those it does not", () => {
    // A chain in the state the change was signed for.
    expect(storedOperationServes(signedFor)).toBe("serves")
    // One that never held the tablet needs other calls: the stored ones
    // would revert there, and spend the operation's nonce for nothing.
    expect(storedOperationServes(stateOf())).toBe("other_calls")
    // One where the signer's key already moved on.
    const moved = stateOf({ devices: [tablet] })
    expect(
      storedOperationServes({
        ...moved,
        nonces: new Map([...moved.nonces].map(([key]) => [key, 1n]))
      })
    ).toBe("another_nonce")
    // One that answers to another root, and one already at the target.
    expect(
      storedOperationServes(stateOf({ devices: [tablet], root: tablet }))
    ).toBe("signer_without_authority")
    expect(storedOperationServes(stateOf({ version: 1n }))).toBe(
      "not_above_version"
    )
  })

  test("keeps the removed list bounded from what the chains' states still hold", () => {
    // A chain that took the removal: the tablet is gone and its approval
    // is spent, whatever version the chain is marked with.
    const applied = {
      ...stateOf(),
      installNonces: new Map(
        [...stateOf().installNonces].map(([key, sequence]) => [
          key,
          key === sliceWalletAccountTargetVersionKey ? sequence : 1n
        ])
      )
    }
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
        chains: [
          { chainId, state: stateOf({ devices: [tablet], version: 9n }) }
        ],
        removed: target.removed
      })
    ).toEqual({ removed: target.removed })
  })
})
