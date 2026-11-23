import { describe, expect, test } from "bun:test"
import { timelockPolicyAbi } from "@slicekit/abi/wallet"
import {
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  type Hex,
  keccak256,
  pad,
  zeroAddress,
  zeroHash
} from "viem"
import { encodeKernelCalls } from "../kernel/execution"
import { encodeSliceWalletRootValidatorData } from "../protocol/accountPrediction"
import {
  sliceWalletCurrentDeploymentProfileId,
  sliceWalletKernelAddresses
} from "../protocol/constants"
import {
  getKernelPermissionValidationId,
  splitKernelNonce
} from "../protocol/kernel"
import { getSliceWalletP256SignerId } from "../protocol/p256Server"
import {
  sliceWalletChainRotationNonceKey,
  sliceWalletReplayableRotationNonceKey
} from "../protocol/rotationNonce"
import {
  buildRecoveryCancelCall,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey
} from "../recovery"
import { getSliceWalletAccountChangeNonce } from "./accountChanges"
import { getSliceWalletRegistryAccountCreation } from "./creation"
import { SliceWalletUnreadableInstallError } from "./installs"
import {
  encodeSliceWalletChangeCallData,
  prepareSliceWalletReplayableOperation
} from "./operation"
import {
  getSliceWalletAccountChangeScope,
  readSliceWalletAccountState,
  SliceWalletAccountStateError
} from "./state"
import { signGuardianAccountChange } from "./test/accountChain"
import {
  account,
  addOwnerCall,
  type AccountChain as Chain,
  createChains,
  creation,
  creationInstallHash,
  everyChain,
  first,
  gas,
  guardian,
  include,
  ownerOf,
  passkey,
  recovery,
  recoveryGuardians,
  removeOwnerCall,
  signChange
} from "./test/accountChangeFixtures"

/** The recovery request these tests run: a nonce key of its own. */
const recoveryRequest = {
  permissionId: recovery.permissionId,
  requestKey: 0x51c3n
}
const recoveryRequestKey = getSliceWalletRecoveryNonceKey(recoveryRequest)
/** A stop's two burns of the request's key. */
const burnRecoveryRequest = buildRecoveryRequestBurnCalls(recoveryRequest)

/**
 * A recovery, as its guardians sign it once for every chain: the proposal
 * to make `next` the root's only owner at the start of the request's own key,
 * its execution at the nonce after, and the owner's call that stops it.
 */
const recoveryOf = (
  next: ReturnType<typeof passkey>,
  request = recoveryRequest
) => {
  const nonce = getSliceWalletRecoveryNonceKey(request) << 64n
  const proposal = {
    callData: encodeKernelCalls(
      buildRecoveryRotationCalls({
        credential: next,
        salt: `0x${"5a".repeat(32)}`
      })
    ),
    nonce: nonce + 1n,
    permissionId: recovery.permissionId
  }
  // A recovery's operations charge the account nothing: one fits every chain.
  const sign = (operation: { callData: Hex; nonce: bigint }) => {
    const { hash, userOperation } = prepareSliceWalletReplayableOperation({
      account,
      ...operation,
      chainIds: everyChain,
      gas: gas(1n)
    })
    return {
      ...operation,
      userOperation: {
        ...userOperation,
        signature: signGuardianAccountChange(hash, recovery.permissionId)
      }
    }
  }
  return {
    creation: sign({
      callData: encodeKernelCalls([
        {
          data: encodeFunctionData({
            abi: timelockPolicyAbi,
            args: [
              pad(recovery.permissionId, { dir: "right", size: 32 }),
              proposal.callData,
              proposal.nonce
            ],
            functionName: "createProposal"
          }),
          to: sliceWalletKernelAddresses.timelockPolicy,
          value: 0n
        }
      ]),
      nonce
    }),
    execution: sign(proposal),
    proposal,
    stop: buildRecoveryCancelCall({ account, ...proposal })
  }
}
describe("an account's state, in one read", () => {
  test("takes one call per chain and tells chains in the same state apart from none", async () => {
    const chains = createChains([1, 10])
    const scope = getSliceWalletAccountChangeScope({ account, creation })
    const [ethereum, optimism, base] = await Promise.all(
      chains.map(({ chainId, client }) =>
        readSliceWalletAccountState({ account, chainId, client, scope })
      )
    )
    for (const chain of chains) expect(chain.methods()).toEqual(["eth_call"])
    expect(ethereum?.deployed).toBe(true)
    expect(base?.deployed).toBe(false)
    // The same creation, the same state: the digest tells nothing apart.
    expect(ethereum?.digest).toBe(optimism?.digest as Hex)
    expect(base?.digest).not.toBe(ethereum?.digest as Hex)
    // The creation's root: its passkey alone, under the creation salt, its
    // state and its install hash the same until an owner changes.
    const installed = keccak256(encodeSliceWalletRootValidatorData(first))
    expect(installed).toBe(creationInstallHash)
    expect(ethereum?.root).toEqual({
      configuration: installed,
      installHash: installed,
      owners: [getAddress(getSliceWalletP256SignerId(first.publicKey))],
      removed: [],
      threshold: 1,
      totalWeight: 1,
      validationId: ethereum?.root.validationId ?? null
    })
    expect(ethereum?.root.validationId).not.toBeNull()
    expect(base?.root).toEqual({
      configuration: zeroHash,
      installHash: zeroHash,
      owners: [],
      removed: [],
      threshold: 0,
      totalWeight: 0,
      validationId: null
    })
    // Both rotation keys, the creation's validator key and its recovery's.
    expect(ethereum?.nonces.size).toBe(4)
    expect(ethereum?.nonces.get(sliceWalletChainRotationNonceKey)).toBe(0n)
    expect(ethereum?.nonces.get(sliceWalletReplayableRotationNonceKey)).toBe(0n)
    expect([...(ethereum?.nonces.values() ?? [])]).toEqual([0n, 0n, 0n, 0n])
    const guardians = ethereum?.permissions.get(
      recovery.permissionId.toLowerCase()
    )
    expect(guardians?.installed).toBe(true)
    expect(guardians?.signer.toLowerCase()).toBe(
      sliceWalletKernelAddresses.weightedSigner.toLowerCase()
    )
  })

  test("reads what the known changes touch: owners, keys, permissions, guardians and proposals", async () => {
    const phone = passkey(0x22)
    const proposal = {
      callData: "0x1234" as Hex,
      nonce: (recoveryRequestKey << 64n) | 1n,
      permissionId: recovery.permissionId
    }
    const entries = [
      signChange({ calls: [addOwnerCall(phone)], sequence: 0n, signer: first }),
      signChange({
        calls: [
          buildRecoveryCancelCall({ account, ...proposal }),
          ...burnRecoveryRequest
        ],
        sequence: 1n,
        signer: first
      })
    ]
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      entries
    })
    // The creation's owner and the one a change adds, by owner id.
    expect(scope.owners).toEqual(
      [ownerOf(first), ownerOf(phone)]
        .map((owner) => owner.toLowerCase() as Hex)
        .sort()
    )
    // Both rotation keys, the request's own key, and the recovery
    // permission's replayable key besides.
    expect(scope.keys).toContain(sliceWalletChainRotationNonceKey)
    expect(scope.keys).toContain(sliceWalletReplayableRotationNonceKey)
    expect(scope.keys).toContain(recoveryRequestKey)
    // A cancel alone names the request's key too: its proposal counts only
    // while EntryPoint hasn't moved past its nonce.
    expect(
      getSliceWalletAccountChangeScope({
        account,
        creation,
        entries: [
          signChange({
            calls: [buildRecoveryCancelCall({ account, ...proposal })],
            sequence: 0n,
            signer: first
          })
        ]
      }).keys
    ).toContain(recoveryRequestKey)
    expect(scope.permissionIds).toEqual([
      recovery.permissionId.toLowerCase() as Hex
    ])
    expect(scope.guardians).toEqual([
      {
        guardian,
        permissionId: recovery.permissionId.toLowerCase() as Hex
      }
    ])
    expect(scope.proposals).toEqual([
      { ...proposal, permissionId: recovery.permissionId.toLowerCase() as Hex }
    ])
    // The order known changes come in changes nothing of what is read.
    expect(
      getSliceWalletAccountChangeScope({
        account,
        creation,
        entries: [...entries].reverse()
      })
    ).toEqual(scope)
    // A removal names its owner, and so does a recovery's install.
    const watch = passkey(0x33)
    expect(
      getSliceWalletAccountChangeScope({
        account,
        entries: [
          signChange({
            calls: [removeOwnerCall(watch)],
            sequence: 0n,
            signer: first
          }),
          {
            callData: encodeKernelCalls(
              buildRecoveryRotationCalls({
                credential: phone,
                salt: `0x${"5a".repeat(32)}`
              })
            ),
            nonce: recoveryRequestKey << 64n
          }
        ]
      }).owners
    ).toEqual(
      [ownerOf(phone), ownerOf(watch)]
        .map((owner) => owner.toLowerCase() as Hex)
        .sort()
    )
  })

  test("follows owner changes: the install hash stays, the configuration hash moves, a removal is marked", async () => {
    const [chain] = createChains()
    if (chain === undefined) throw new Error("missing chain")
    const phone = passkey(0x22)
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      owners: [ownerOf(phone)]
    })
    const read = () =>
      readSliceWalletAccountState({
        account,
        chainId: chain.chainId,
        client: chain.client,
        scope
      })
    const before = await read()
    expect(
      include(
        chain,
        signChange({
          calls: [addOwnerCall(phone)],
          sequence: 0n,
          signer: first
        })
      ).success
    ).toBe(true)
    const added = await read()
    expect(added.root.installHash).toBe(creationInstallHash)
    expect(added.root.configuration).toBe(
      keccak256(
        encodeAbiParameters(
          [{ type: "bytes32" }, { type: "bytes32" }],
          [creationInstallHash, keccak256(addOwnerCall(phone).data)]
        )
      )
    )
    expect(added.root.owners).toEqual(
      [ownerOf(first), ownerOf(phone)].sort((left, right) =>
        left.toLowerCase() < right.toLowerCase() ? -1 : 1
      )
    )
    expect(added.root.totalWeight).toBe(2)
    expect(added.digest).not.toBe(before.digest)
    // The added passkey signs alone, under the same install hash, and
    // removes the first.
    expect(
      include(
        chain,
        signChange({
          calls: [removeOwnerCall(first)],
          sequence: 1n,
          signer: phone
        })
      ).success
    ).toBe(true)
    const removed = await read()
    expect(removed.root.owners).toEqual([ownerOf(phone)])
    expect(removed.root.removed).toEqual([ownerOf(first)])
    expect(removed.root.installHash).toBe(creationInstallHash)
    expect(removed.root.totalWeight).toBe(1)
    // The removed passkey's approval counts no more.
    expect(() =>
      include(
        chain,
        signChange({
          calls: [addOwnerCall(passkey(0x44))],
          sequence: 2n,
          signer: first
        })
      )
    ).toThrow("AA24")
  })

  test("refuses a change the strict parser can't read", () => {
    const nonce = sliceWalletReplayableRotationNonceKey << 64n
    expect(() =>
      getSliceWalletAccountChangeScope({
        account,
        creation,
        entries: [
          {
            // The account calling an unknown function of its own.
            callData: encodeSliceWalletChangeCallData([
              { data: "0xdeadbeef", to: account, value: 0n }
            ]),
            nonce
          }
        ]
      })
    ).toThrow(SliceWalletUnreadableInstallError)
  })

  /** One chain and a read of it that covers a recovery's proposal. */
  const withProposal = async () => {
    const [chain] = createChains()
    if (chain === undefined) throw new Error("missing chain")
    const { creation: proposed, proposal, stop } = recoveryOf(passkey(0x99))
    // The owner's change that stops it names it: that is how it is read.
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      entries: [signChange({ calls: [stop], sequence: 0n, signer: first })]
    })
    const digest = async () =>
      (
        await readSliceWalletAccountState({
          account,
          chainId: chain.chainId,
          client: chain.client,
          scope
        })
      ).digest
    return { chain, digest, proposal, proposed, stop }
  }

  test("leaves a proposal's own clock out of the digest", async () => {
    const { chain, digest, proposed } = await withProposal()
    include(chain, proposed)
    // The chain answers other timestamps each time; the digest is the same.
    expect(await digest()).toBe(await digest())
  })

  test("counts a proposal only by whether it can still run", async () => {
    const { chain, digest, proposal, proposed, stop } = await withProposal()
    const recoveryKey = recoveryRequestKey
    const without = await digest()
    include(chain, proposed)
    const waiting = await digest()
    expect(waiting).not.toBe(without)
    const saved = chain.model.snapshot()
    const rewind = () => {
      chain.model.restore(saved)
      // A copy: what a case changes stays out of the saved state.
      chain.model.restore(chain.model.snapshot())
    }
    // Each way it ends reads like a chain that never had it, at the
    // sequence the proposal itself left.
    const ended: Record<string, () => void> = {
      // The timelock was installed again since: its epoch moved on.
      "made under an earlier installation": () =>
        chain.model.mutate(({ setProposal }) =>
          setProposal(proposal, { epoch: 0n, status: 1 })
        ),
      cancelled: () => expect(chain.execute([stop])).toBe(true),
      executed: () =>
        chain.model.mutate(({ setProposal }) =>
          setProposal(proposal, { epoch: 1n, status: 2 })
        ),
      "never proposed": () =>
        chain.model.mutate(({ setProposal }) => setProposal(proposal, null))
    }
    const digests: string[] = []
    for (const end of Object.values(ended)) {
      rewind()
      end()
      digests.push(await digest())
    }
    expect(new Set(digests).size).toBe(1)
    expect(digests[0]).not.toBe(waiting)
    // A burn of its key retires it too: still pending, and it can't run.
    rewind()
    chain.model.mutate(({ nonces }) => nonces.set(recoveryKey, 2n))
    const burned = await digest()
    chain.model.mutate(({ setProposal }) => setProposal(proposal, null))
    expect(burned).toBe(await digest())
  })

  test("leaves out of the digest what a module still keeps for a permission Kernel no longer holds", async () => {
    const chains = createChains().slice(0, 2)
    const [orphaned, clean] = chains
    if (orphaned === undefined || clean === undefined)
      throw new Error("missing chain")
    const { creation: proposed, proposal } = recoveryOf(passkey(0x99))
    const id = recovery.permissionId.toLowerCase() as Hex
    for (const chain of chains) {
      include(chain, proposed)
      const stored = chain.model.snapshot()
      const validation = stored.validations.get(
        getKernelPermissionValidationId(id).toLowerCase()
      )
      if (validation === undefined) throw new Error("missing validation")
      validation.installed = false
      validation.signer = zeroAddress
      validation.policies = []
      if (chain === clean) {
        stored.weighted.delete(id)
        stored.timelocks.delete(id)
        stored.callPolicies.set(id, 0)
        for (const signer of stored.signers.keys())
          if (signer.startsWith(`${id}:`)) stored.signers.delete(signer)
        stored.proposals.clear()
      }
      chain.model.restore(stored)
    }
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      entries: [proposed]
    })
    const states = await Promise.all(
      chains.map(({ chainId, client }) =>
        readSliceWalletAccountState({ account, chainId, client, scope })
      )
    )
    expect(states[0]?.digest).toBe(states[1]?.digest as Hex)
    expect(states[0]?.permissions.get(id)?.installed).toBe(false)
    // The proposal remains in the timelock's storage, with no authority.
    expect(orphaned.model.snapshot().proposals.size).toBe(1)
    expect(clean.model.snapshot().proposals.size).toBe(0)
    expect(scope.proposals).toContainEqual({ ...proposal, permissionId: id })
  })

  test("fails closed when a chain doesn't answer whole", async () => {
    const [chain] = createChains()
    if (chain === undefined) throw new Error("missing chain")
    const scope = getSliceWalletAccountChangeScope({ account, creation })
    chain.faults.offline = true
    expect(
      readSliceWalletAccountState({
        account,
        chainId: chain.chainId,
        client: chain.client,
        scope
      })
    ).rejects.toThrow()
    expect(
      readSliceWalletAccountState({
        account,
        chainId: chain.chainId,
        client: {
          ...chain.client,
          request: async () => "0x"
        } as never,
        scope
      })
    ).rejects.toThrow(SliceWalletAccountStateError)
  })

  test("without knowing how the account was created, covers what the known changes name", () => {
    const phone = passkey(0x22)
    const scope = getSliceWalletAccountChangeScope({
      account,
      entries: [
        signChange({
          calls: [addOwnerCall(phone)],
          sequence: 0n,
          signer: first
        })
      ]
    })
    expect(scope.keys).toEqual(
      [
        sliceWalletChainRotationNonceKey,
        sliceWalletReplayableRotationNonceKey
      ].sort((left, right) => (left < right ? -1 : 1))
    )
    // The creation's owner and recovery are named by nothing here: unread.
    expect(scope.owners).toEqual([ownerOf(phone).toLowerCase() as Hex])
    expect(scope.permissionIds).toEqual([])
    expect(() =>
      getSliceWalletAccountChangeScope({
        account: "0x00000000000000000000000000000000000000b0",
        creation
      })
    ).toThrow("another account")
  })

  test("reads a chain Slice's modules aren't on as one without the account, never past it", async () => {
    const chains = createChains([1])
    const [ethereum, optimism] = chains
    if (ethereum === undefined || optimism === undefined)
      throw new Error("missing chain")
    const scope = getSliceWalletAccountChangeScope({ account, creation })
    const read = ({ chainId, client }: Chain) =>
      readSliceWalletAccountState({ account, chainId, client, scope })
    optimism.faults.noModules = true
    const state = await read(optimism)
    expect(state.deployed).toBe(false)
    expect([...state.nonces.values()]).toEqual([0n, 0n, 0n, 0n])
    // An account with code whose modules don't answer is not a state.
    ethereum.faults.noModules = true
    expect(read(ethereum)).rejects.toThrow(SliceWalletAccountStateError)
  })
})

describe("the account's creation, from the registry's rows", () => {
  test("derives it from the row it was created with, and from no other", async () => {
    const row = {
      accountIndex: 0,
      credentialIdHash: first.credentialIdHash,
      factoryVersion: sliceWalletCurrentDeploymentProfileId,
      publicKey: first.publicKey,
      recoveryGuardians
    }
    const derived = await getSliceWalletRegistryAccountCreation({
      account,
      chainId: 8453,
      // Another passkey's row first: it creates another account.
      credentials: [{ ...row, ...passkey(0x22), recoveryGuardians: null }, row]
    })
    expect(derived).toEqual(creation)
    // A registry that names other guardians, or no row of the creation.
    expect(
      await getSliceWalletRegistryAccountCreation({
        account,
        chainId: 8453,
        credentials: [
          { ...row, recoveryGuardians: null },
          { ...row, accountIndex: 1 }
        ]
      })
    ).toBeNull()
  })
})

describe("a change's own operation on a chain", () => {
  test("is at the chain-bound rotation key where the state read shows it, and none for a read without it", async () => {
    const [chain] = createChains()
    if (chain === undefined) throw new Error("missing chain")
    chain.model.mutate(({ nonces }) =>
      nonces.set(sliceWalletChainRotationNonceKey, 3n)
    )
    const reference = await readSliceWalletAccountState({
      account,
      chainId: chain.chainId,
      client: chain.client,
      scope: getSliceWalletAccountChangeScope({ account, creation })
    })
    expect(
      splitKernelNonce(getSliceWalletAccountChangeNonce({ reference }))
    ).toEqual({ key: sliceWalletChainRotationNonceKey, sequence: 3n })
    expect(() =>
      getSliceWalletAccountChangeNonce({ reference: { nonces: new Map() } })
    ).toThrow("outside the state that was read")
  })
})
