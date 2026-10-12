import { describe, expect, test } from "bun:test"
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionData,
  type Hex,
  pad,
  parseAbi,
  toHex,
  zeroAddress
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { base } from "viem/chains"
import { encodeKernelCalls } from "../kernel/execution"
import {
  sliceWalletCurrentDeploymentProfileId,
  sliceWalletKernelAddresses
} from "../protocol/constants"
import { getSliceWalletDevicePermissionId } from "../protocol/devicePermission"
import {
  getKernelPermissionValidationId,
  splitKernelNonce
} from "../protocol/kernel"
import {
  buildRecoveryCancelCall,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey
} from "../recovery"
import type {
  SliceWalletAccountChangeCandidate,
  SliceWalletRotationEntry
} from "../types/rotation"
import {
  getSliceWalletAccountChangeNonce,
  getSliceWalletAccountChangeSequences,
  resolveSliceWalletAccountChangeReference,
  splitSliceWalletAccountChanges,
  syncSliceWalletAccountChanges
} from "./accountChanges"
import { parseSliceWalletStoredAccountChanges } from "./candidates"
import { prepareSliceWalletAccountChange } from "./change"
import { getSliceWalletRegistryAccountCreation } from "./creation"
import { SliceWalletUnreadableInstallError } from "./installs"
import {
  createSliceWalletRotationEntry,
  encodeSliceWalletChangeCallData,
  getSliceWalletReplayableEntryPointHash,
  getSliceWalletRotationNonceKey,
  getSliceWalletRotationOperation,
  prepareSliceWalletReplayableOperationGroups
} from "./operation"
import {
  createSliceWalletBundlerRotationPayer,
  SliceWalletRotationPayerRefusalError
} from "./payers"
import { sliceWalletAccountChangeReplayAttempts } from "./replay"
import {
  getSliceWalletAccountChangeScope,
  getSliceWalletAccountStateAuthority,
  readSliceWalletAccountState,
  SliceWalletAccountStateError
} from "./state"
import { signGuardianAccountChange } from "./test/accountChain"
import {
  account,
  type AccountChain as Chain,
  createChains,
  createStore,
  creation,
  device,
  everyChain,
  first,
  gas,
  guardian,
  include,
  own,
  passkey,
  recovery,
  recoveryAuthority,
  recoveryGuardians,
  rootAuthority,
  signChange
} from "./test/accountChangeFixtures"

/**
 * One action, as Slice ID runs it: one state read per chain through the
 * scope everything known gives, the reference among the chains the passkey
 * holds, then the sync.
 */
const act = async ({
  candidates = [],
  chains,
  credential = first,
  intendedChainId,
  payers,
  pending = [],
  permissionIds = [],
  scopeEntries = [],
  unavailable
}: {
  candidates?: readonly SliceWalletAccountChangeCandidate[]
  chains: readonly Chain[]
  credential?: ReturnType<typeof passkey>
  /** The fixture's known intended chain; never inferred from counters. */
  intendedChainId?: number
  payers?: (chain: Chain) => Chain["payer"] | null
  pending?: readonly SliceWalletRotationEntry[]
  permissionIds?: readonly Hex[]
  scopeEntries?: readonly SliceWalletRotationEntry[]
  unavailable?: string
}) => {
  const scope = getSliceWalletAccountChangeScope({
    account,
    creation,
    entries: [...candidates, ...pending, ...scopeEntries],
    permissionIds: [
      getSliceWalletDevicePermissionId(credential.credentialIdHash),
      ...permissionIds
    ]
  })
  const states = await Promise.all(
    chains.map(({ chainId, client }) =>
      readSliceWalletAccountState({ account, chainId, client, scope })
    )
  )
  const reference = resolveSliceWalletAccountChangeReference({
    anchorChainIds: states
      .filter(
        (state) =>
          getSliceWalletAccountStateAuthority({ credential, state }) !== null
      )
      .filter(({ chainId }, index) =>
        intendedChainId === undefined
          ? index === 0
          : chainId === intendedChainId
      )
      .map(({ chainId }) => chainId),
    states
  })
  if (reference === null) throw new Error("The passkey holds no chain.")
  const outcomes = await syncSliceWalletAccountChanges({
    account,
    candidates,
    creation,
    pending,
    reference,
    scope,
    targets: chains.map((chain, index) => {
      const state = states[index]
      if (state === undefined) throw new Error("missing state")
      return {
        chainId: chain.chainId,
        client: chain.client,
        payer: payers === undefined ? chain.payer : payers(chain),
        state
      }
    }),
    ...(unavailable === undefined ? {} : { unavailable })
  })
  return { outcomes, reference, scope, states }
}

const statuses = (outcomes: readonly { status: string }[]) =>
  outcomes.map(({ status }) => status)
const sentCounts = (chains: readonly Chain[]) =>
  chains.map((chain) => chain.sentCount())

/** The recovery request these tests run: a nonce key of its own. */
const recoveryRequest = {
  permissionId: recovery.permissionId,
  requestKey: 0x51c3n
}
const recoveryRequestKey = getSliceWalletRecoveryNonceKey(recoveryRequest)
/** A stop's two burns of the request's key, and one of them alone. */
const burnRecoveryRequest = buildRecoveryRequestBurnCalls(recoveryRequest)
const [burnRecoveryKey] = burnRecoveryRequest as [
  (typeof burnRecoveryRequest)[number],
  ...typeof burnRecoveryRequest
]

/**
 * A recovery, as its guardians sign it once for every chain: the proposal
 * to make `next` the main passkey at the start of the request's own key,
 * its execution at the nonce after, and the owner's call that stops it.
 */
const recoveryOf = (
  next: ReturnType<typeof passkey>,
  request = recoveryRequest
) => {
  const nonce = getSliceWalletRecoveryNonceKey(request) << 64n
  const proposal = {
    callData: encodeKernelCalls(buildRecoveryRotationCalls(next)),
    nonce: nonce + 1n,
    permissionId: recovery.permissionId
  }
  // A recovery's operations charge the account nothing: one fits every chain.
  const sign = (operation: { callData: Hex; nonce: bigint }) => {
    const groups = prepareSliceWalletReplayableOperationGroups({
      account,
      ...operation,
      chainGas: everyChain.map((chainId) => ({
        chainId,
        gas: { ...gas(1n), maxFeePerGas: 0n, maxPriorityFeePerGas: 0n }
      })),
      groupOf: () => "all"
    })
    return createSliceWalletRotationEntry({
      groups,
      signatures: new Map(
        groups.map(({ group, hash }) => [
          group,
          signGuardianAccountChange(hash, recovery.permissionId)
        ])
      )
    })
  }
  return {
    creation: sign({
      callData: encodeKernelCalls([
        {
          data: encodeFunctionData({
            abi: parseAbi([
              "function createProposal(bytes32 id, bytes proposalCallData, uint256 proposalNonce)"
            ]),
            args: [
              pad(recovery.permissionId, { dir: "right", size: 32 }),
              proposal.callData,
              proposal.nonce
            ]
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
  test("refuses to infer intended configuration from larger counters or a chain majority", async () => {
    const chains = createChains()
    const [ethereum] = chains
    if (ethereum === undefined) throw new Error("missing chain")
    const added = await signChange({
      calls: device(0x71).install,
      sequence: 0n,
      signer: first
    })
    include(ethereum, added)
    const rootKey = getSliceWalletRotationNonceKey(rootAuthority)
    for (const chain of chains.slice(1))
      chain.model.mutate(({ nonces }) => nonces.set(rootKey, 100n))
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      entries: [added]
    })
    const states = await Promise.all(
      chains.map(({ chainId, client }) =>
        readSliceWalletAccountState({ account, chainId, client, scope })
      )
    )
    const anchorChainIds = chains.map(({ chainId }) => chainId)
    expect(
      resolveSliceWalletAccountChangeReference({ anchorChainIds, states })
    ).toBeNull()
    expect(
      resolveSliceWalletAccountChangeReference({
        anchorChainIds,
        states: states.toReversed()
      })
    ).toBeNull()
    // Explicit intended-chain provenance may choose it despite smaller counters.
    expect(
      resolveSliceWalletAccountChangeReference({
        anchorChainIds: [ethereum.chainId],
        states
      })?.chainId
    ).toBe(ethereum.chainId)
  })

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
    expect(ethereum?.root.publicKey).toEqual({ x: first.x, y: first.y })
    expect(base?.root).toEqual({ publicKey: null, validationId: null })
    // The root's key, the creation's validator key and its recovery's.
    expect(ethereum?.nonces.size).toBe(3)
    expect([...(ethereum?.nonces.values() ?? [])]).toEqual([0n, 0n, 0n])
    const guardians = ethereum?.permissions.get(
      recovery.permissionId.toLowerCase()
    )
    expect(guardians?.installed).toBe(true)
    expect(guardians?.signer.toLowerCase()).toBe(
      sliceWalletKernelAddresses.weightedEcdsaSigner.toLowerCase()
    )
  })

  test("reads what the known changes touch: keys, permissions, guardians and proposals", async () => {
    const phone = device(0x22)
    const proposal = {
      callData: "0x1234" as Hex,
      nonce: (recoveryRequestKey << 64n) | 1n,
      permissionId: recovery.permissionId
    }
    const entries = [
      await signChange({ calls: phone.install, sequence: 0n, signer: first }),
      await signChange({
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
    expect(scope.keys).toContain(
      getSliceWalletRotationNonceKey(phone.authority)
    )
    // The request's own key, and the permission's change key besides.
    expect(scope.keys).toContain(recoveryRequestKey)
    expect(scope.keys).toContain(
      getSliceWalletRotationNonceKey(recoveryAuthority)
    )
    // A cancel alone names the request's key too: its proposal counts only
    // while EntryPoint hasn't moved past its nonce.
    expect(
      getSliceWalletAccountChangeScope({
        account,
        creation,
        entries: [
          await signChange({
            calls: [buildRecoveryCancelCall({ account, ...proposal })],
            sequence: 0n,
            signer: first
          })
        ]
      }).keys
    ).toContain(recoveryRequestKey)
    expect(scope.devicePermissionIds).toEqual([
      phone.permissionId.toLowerCase() as Hex
    ])
    expect(scope.recoveryPermissionIds).toEqual([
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
  })

  test("refuses a change the strict parser can't read", () => {
    const nonce = getSliceWalletRotationNonceKey(rootAuthority) << 64n
    expect(() =>
      getSliceWalletAccountChangeScope({
        account,
        creation,
        entries: [
          {
            // The account calling an unknown function of its own.
            callData: encodeSliceWalletChangeCallData({
              calls: [{ data: "0xdeadbeef", to: account, value: 0n }],
              nonce
            }),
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
      entries: [
        await signChange({ calls: [stop], sequence: 0n, signer: first })
      ]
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
    const phone = device(0x77)
    const added = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const { creation: proposed, proposal } = recoveryOf(passkey(0x99))
    const ids = [phone.permissionId, recovery.permissionId].map(
      (id) => id.toLowerCase() as Hex
    )
    for (const chain of chains) {
      include(chain, added)
      include(chain, proposed)
      const stored = chain.model.snapshot()
      for (const id of ids) {
        const validation = stored.validations.get(
          getKernelPermissionValidationId(id).toLowerCase()
        )
        if (validation === undefined) throw new Error("missing validation")
        validation.installed = false
        validation.signer = zeroAddress
        validation.policies = []
      }
      if (chain === clean) {
        for (const id of ids) {
          stored.deviceKeys.delete(id)
          stored.weighted.delete(id)
          stored.timelocks.delete(id)
          stored.callPolicies.set(id, 0)
          for (const guardian of stored.guardians.keys())
            if (guardian.startsWith(`${id}:`)) stored.guardians.delete(guardian)
        }
        stored.proposals.clear()
      }
      chain.model.restore(stored)
    }
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      entries: [added, proposed]
    })
    const states = await Promise.all(
      chains.map(({ chainId, client }) =>
        readSliceWalletAccountState({ account, chainId, client, scope })
      )
    )
    expect(states[0]?.digest).toBe(states[1]?.digest)
    const key = phone.permissionId.toLowerCase()
    expect(states[0]?.permissions.get(key)?.installed).toBe(false)
    expect(states[0]?.permissions.get(key)?.publicKey).not.toBeNull()
    expect(states[1]?.permissions.get(key)?.publicKey).toBeNull()
    const { outcomes } = await act({ chains, scopeEntries: [added, proposed] })
    expect(statuses(outcomes)).toEqual(["synced", "synced"])
    for (const chain of chains) {
      expect(chain.sentCount()).toBe(0)
      expect(chain.methods()).not.toContain("eth_simulateV1")
    }
    // The proposal remains in the timelock's storage, with no authority.
    expect(orphaned.model.snapshot().proposals.size).toBe(1)
    expect(scope.proposals).toContainEqual({
      ...proposal,
      permissionId: recovery.permissionId.toLowerCase() as Hex
    })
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

  test("without knowing how the account was created, covers what the kept changes and the passkey name", async () => {
    const chains = createChains([1, 10])
    const phone = device(0x22)
    const install = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const scope = getSliceWalletAccountChangeScope({
      account,
      entries: [install]
    })
    expect(scope.keys).toContain(getSliceWalletRotationNonceKey(rootAuthority))
    expect(scope.keys).toContain(
      getSliceWalletRotationNonceKey(phone.authority)
    )
    // The recovery it was created with is named by nothing here: unread.
    expect(scope.recoveryPermissionIds).toEqual([])
    expect(scope.keys).not.toContain(
      getSliceWalletRotationNonceKey(recoveryAuthority)
    )
    const states = await Promise.all(
      chains.map(({ chainId, client }) =>
        readSliceWalletAccountState({ account, chainId, client, scope })
      )
    )
    const [reference] = states
    if (reference === undefined) throw new Error("missing state")
    expect(
      getSliceWalletAccountStateAuthority({
        credential: first,
        state: reference
      })
    ).toBe("root")
    // The change goes wherever the account is. Where it isn't, nothing
    // tells how to create it: left alone, even by a payer that could.
    const outcomes = await syncSliceWalletAccountChanges({
      account,
      pending: [install],
      reference,
      scope,
      targets: chains.map((chain, index) => ({
        chainId: chain.chainId,
        client: chain.client,
        payer: chain.payerWithDeployment,
        state: states[index] as typeof reference
      }))
    })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "undeployed"])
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
    expect([...state.nonces.values()]).toEqual([0n, 0n, 0n])
    // An account with code whose modules don't answer is not a state.
    ethereum.faults.noModules = true
    expect(read(ethereum)).rejects.toThrow(SliceWalletAccountStateError)
  })

  test("tells how a passkey holds the account from the same read", async () => {
    const [chain] = createChains()
    if (chain === undefined) throw new Error("missing chain")
    const phone = device(0x22)
    const install = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      entries: [install]
    })
    const read = () =>
      readSliceWalletAccountState({
        account,
        chainId: chain.chainId,
        client: chain.client,
        scope
      })
    const authority = async (credential: ReturnType<typeof passkey>) =>
      getSliceWalletAccountStateAuthority({ credential, state: await read() })
    expect(await authority(first)).toBe("root")
    expect(await authority(phone.credential)).toBeNull()
    include(chain, install)
    expect(await authority(phone.credential)).toBe("device")
    expect(await authority(passkey(0x33))).toBeNull()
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
      // A device's row first: it creates another account.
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

describe("chains in sync", () => {
  test("take one request each and nothing is sent", async () => {
    const chains = createChains()
    const { outcomes } = await act({ chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    for (const chain of chains) expect(chain.methods()).toEqual(["eth_call"])
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })

  test("stay in sync after a change every chain ran, whoever sent it", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const install = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    for (const chain of chains) include(chain, install)
    const store = createStore()
    store.write(install)
    const { outcomes, reference } = await act({
      candidates: store.read(),
      chains
    })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(
      reference.nonces.get(getSliceWalletRotationNonceKey(rootAuthority))
    ).toBe(1n)
    for (const chain of chains) expect(chain.methods()).toEqual(["eth_call"])
  })

  test("an account deployed on some chains only has nothing to catch up", async () => {
    const chains = createChains([1])
    const { outcomes } = await act({ chains })
    // Nothing ran anywhere: a chain without the account misses nothing.
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })
})

describe("a chain behind", () => {
  const setup = async () => {
    const chains = createChains()
    const [ethereum, optimism, base] = chains
    if (ethereum === undefined || optimism === undefined || base === undefined)
      throw new Error("missing chain")
    const phone = device(0x22)
    const install = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    return { base, chains, ethereum, install, optimism, phone }
  }

  test("catches up from this device's own entries, checked first", async () => {
    const { base, chains, ethereum, install, optimism } = await setup()
    include(ethereum, install)
    include(optimism, install)
    const { outcomes } = await act({ candidates: own([install]), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([0, 0, 1])
    // The read, the check, then the same read once more after the receipt.
    expect(ethereum.methods()).toEqual(["eth_call"])
    expect(base.methods()).toEqual(["eth_call", "eth_simulateV1", "eth_call"])
    // The last read is pinned at the receipt's block, never a cached head.
    expect(base.requests.at(-1)?.params).toMatchObject([{}, "0x2"])
    expect(outcomes[2]?.state.digest).toBe(outcomes[0]?.state.digest as Hex)
  })

  test("catches up from the registry's entries alone: another device signed them", async () => {
    const { base, chains, ethereum, install, optimism } = await setup()
    include(ethereum, install)
    include(optimism, install)
    const store = createStore()
    store.write(install)
    const { outcomes } = await act({ candidates: store.read(), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([0, 0, 1])
    expect(base.methods()).toEqual(["eth_call", "eth_simulateV1", "eth_call"])
  })

  test("runs several missed changes in the order they were recorded, across keys", async () => {
    const { base, chains, ethereum, install, optimism, phone } = await setup()
    // The device, once added, removes itself... no: adds another one.
    const tablet = device(0x33)
    const second = await signChange({
      authority: phone.authority,
      calls: tablet.install,
      sequence: 0n,
      signer: phone.credential
    })
    const store = createStore()
    for (const entry of [install, second]) {
      store.write(entry)
      include(ethereum, entry)
      include(optimism, entry)
    }
    const { outcomes } = await act({ candidates: store.read(), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([0, 0, 2])
    expect(base.methods()).toEqual(["eth_call", "eth_simulateV1", "eth_call"])
  })

  test("does not replay a reverted change whose current state already matches", async () => {
    const { base, chains, ethereum, optimism, phone } = await setup()
    // Removing a passkey that was never added: mined, and its calls reverted.
    const removal = await signChange({
      calls: phone.uninstall,
      sequence: 0n,
      signer: first
    })
    expect(include(ethereum, removal).success).toBe(false)
    include(optimism, removal)
    const { outcomes } = await act({ candidates: own([removal]), chains })
    // A reverted call changed only the counters, so Base already matches.
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(outcomes[2]?.reverted).toBeUndefined()
    expect(base.sentCount()).toBe(0)
    expect(base.methods()).toEqual(["eth_call"])
  })

  test("that another device brought up meanwhile, with its own copy, reads synced", async () => {
    const { base, chains, ethereum, install, optimism, phone } = await setup()
    include(ethereum, install)
    include(optimism, install)
    // The same change at other fees: other bytes, another hash.
    const copy = await signChange({
      calls: phone.install,
      fees: 2n,
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({
      candidates: own([install]),
      chains,
      payers: (chain) =>
        chain === base
          ? {
              ...chain.payer,
              submit: async (operation) => {
                include(base, copy)
                return chain.payer.submit(operation)
              }
            }
          : chain.payer
    })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
  })

  test("is sent nothing when the registry couldn't be read", async () => {
    const { base, chains, ethereum, install, optimism } = await setup()
    include(ethereum, install)
    include(optimism, install)
    const { outcomes } = await act({
      chains,
      permissionIds: [device(0x22).permissionId],
      unavailable: "Slice ID couldn't read the account's stored changes."
    })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "pending"])
    expect(outcomes[2]?.error).toContain(
      "Slice ID couldn't read the account's stored changes."
    )
    expect(sentCounts(chains)).toEqual([0, 0, 0])
    // Not even a simulation: there is nothing to check.
    expect(base.methods()).toEqual(["eth_call"])
  })

  test("stays behind, unsent, when its account can't pay", async () => {
    const { base, chains, ethereum, install, optimism } = await setup()
    include(ethereum, install)
    include(optimism, install)
    base.setFunded(false)
    const { outcomes } = await act({ candidates: own([install]), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "unfunded"])
    expect(sentCounts(chains)).toEqual([0, 0, 0])
    // What the account still needs there, as its payer told it: a host says
    // how much to add. No other outcome carries one.
    expect(outcomes.map(({ shortfall }) => shortfall)).toEqual([
      undefined,
      undefined,
      1n
    ])
  })

  test("without the account stays undeployed: a bundler can't create it", async () => {
    const chains = createChains([1, 10])
    const [ethereum, optimism, base] = chains
    if (ethereum === undefined || optimism === undefined || base === undefined)
      throw new Error("missing chain")
    const install = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    include(ethereum, install)
    include(optimism, install)
    const { outcomes } = await act({ candidates: own([install]), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "undeployed"])
    expect(base.methods()).toEqual(["eth_call"])
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })

  test("without the account is deployed, then caught up, by a payer that can", async () => {
    const chains = createChains([1, 10])
    const [ethereum, optimism, base] = chains
    if (ethereum === undefined || optimism === undefined || base === undefined)
      throw new Error("missing chain")
    const install = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    const store = createStore()
    store.write(install)
    include(ethereum, install)
    include(optimism, install)
    const { outcomes } = await act({
      candidates: store.read(),
      chains,
      payers: (chain) => chain.payerWithDeployment
    })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(base.model.deployed).toBe(true)
    expect(outcomes[2]?.state.digest).toBe(outcomes[0]?.state.digest as Hex)
    // The creation and the change, checked together before either is sent.
    const simulation = base.requests.find(
      ({ method }) => method === "eth_simulateV1"
    )?.params as [{ blockStateCalls: [{ calls: unknown[] }] }]
    expect(simulation[0].blockStateCalls[0].calls).toHaveLength(3)
  })

  test("is replayed at most 16 changes in one sync", async () => {
    const chains = createChains()
    const [ethereum, , base] = chains
    if (ethereum === undefined || base === undefined)
      throw new Error("missing chain")
    const store = createStore()
    // Seventeen rotations of the root, each signed by the passkey before it.
    for (let index = 0; index < 17; index += 1) {
      const rotation = await signChange({
        calls: buildRecoveryRotationCalls(passkey(0x40 + index + 1)),
        sequence: BigInt(index),
        signer: index === 0 ? first : passkey(0x40 + index)
      })
      store.write(rotation)
      include(ethereum, rotation)
      if (index < 16) include(base, rotation)
    }
    const holder = passkey(0x40 + 17)
    const one = await act({
      candidates: store.read(),
      chains: [ethereum, base],
      credential: holder
    })
    // One behind: within the cap.
    expect(statuses(one.outcomes)).toEqual(["synced", "synced"])
    const { outcomes } = await act({
      candidates: store.read(),
      chains,
      credential: holder
    })
    // Optimism misses all seventeen.
    expect(statuses(outcomes)).toEqual(["synced", "pending", "synced"])
    expect(outcomes[1]?.error).toContain("8 simulations")
    expect(chains[1]?.sentCount()).toBe(0)
    const simulations = chains[1]?.requests.filter(
      ({ method }) => method === "eth_simulateV1"
    )
    expect(simulations).toHaveLength(sliceWalletAccountChangeReplayAttempts)
    const parameters = simulations?.[0]?.params as [
      { blockStateCalls: [{ calls: { data: Hex }[] }] }
    ]
    const calls = parameters[0].blockStateCalls[0].calls
    expect(calls).toHaveLength(17)
    for (const [index, call] of calls.slice(0, 16).entries()) {
      const decoded = decodeFunctionData({
        abi: entryPoint09Abi,
        data: call.data
      })
      if (decoded.functionName !== "handleOps")
        throw new Error("missing operation")
      expect(decoded.args[0][0]?.nonce).toBe(
        (getSliceWalletRotationNonceKey(rootAuthority) << 64n) | BigInt(index)
      )
    }
  })
})

describe("a chain behind, with changes kept that never ran", () => {
  /**
   * The owner added a phone, which ran everywhere. Then the phone signed a
   * change of its own (a watch) that was kept and sent nowhere, and the
   * owner added a tablet, which ran on Ethereum and Optimism. Base misses
   * the tablet alone.
   */
  const setup = async () => {
    const chains = createChains()
    const [ethereum, optimism, base] = chains
    if (ethereum === undefined || optimism === undefined || base === undefined)
      throw new Error("missing chain")
    const phone = device(0x22)
    const tablet = device(0x33)
    const watch = device(0x44)
    const added = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    for (const chain of chains) include(chain, added)
    const neverRan = await signChange({
      authority: phone.authority,
      calls: watch.install,
      sequence: 0n,
      signer: phone.credential
    })
    const ran = await signChange({
      calls: tablet.install,
      sequence: 1n,
      signer: first
    })
    include(ethereum, ran)
    include(optimism, ran)
    return { added, base, chains, neverRan, phone, ran, tablet, watch }
  }
  const simulations = (chain: Chain) =>
    chain.methods().filter((method) => method === "eth_simulateV1").length

  test("skips one kept before the change it misses: lagging, never another history", async () => {
    const { added, base, chains, neverRan, ran, tablet, watch } = await setup()
    const store = createStore()
    // The one that never ran was kept first.
    for (const entry of [added, neverRan, ran]) store.write(entry)
    const { outcomes } = await act({ candidates: store.read(), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    // Only the tablet's change was sent: what the up-to-date chains ran.
    expect(sentCounts(chains)).toEqual([0, 0, 1])
    const state = outcomes[2]?.state
    expect(
      state?.permissions.get(tablet.permissionId.toLowerCase())?.installed
    ).toBe(true)
    expect(
      state?.permissions.get(watch.permissionId.toLowerCase())?.installed
    ).toBe(false)
    // What the reference is already past is tried first: one simulation.
    expect(simulations(base)).toBe(1)
  })

  test("skips one that validates nowhere, kept before the change it misses", async () => {
    const { added, base, chains, ran } = await setup()
    // Signed by a passkey the account never had, on the phone's key.
    const forged = await signChange({
      authority: device(0x22).authority,
      calls: device(0x55).install,
      sequence: 0n,
      signer: passkey(0x77)
    })
    const store = createStore()
    for (const entry of [added, forged, ran]) store.write(entry)
    const { outcomes } = await act({ candidates: store.read(), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([0, 0, 1])
    expect(simulations(base)).toBe(1)
  })

  test("leaves out a slot the reference's counters can't tell apart: whatever it takes to end in its state", async () => {
    const { added, base, chains, neverRan, phone, ran } = await setup()
    // Every other chain moved the phone's key without running its change
    // (a burn), so the counters say the reference is past both slots.
    const phoneKey = getSliceWalletRotationNonceKey(phone.authority)
    for (const chain of chains.slice(0, 2))
      chain.model.mutate(({ nonces }) => nonces.set(phoneKey, 1n))
    const store = createStore()
    for (const entry of [added, neverRan, ran]) store.write(entry)
    const { outcomes } = await act({ candidates: store.read(), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    // Both ran in the first simulation and led elsewhere; then one alone.
    expect(sentCounts(chains)).toEqual([0, 0, 1])
    expect(simulations(base)).toBeLessThanOrEqual(3)
    expect(outcomes[2]?.state.digest).toBe(outcomes[0]?.state.digest as Hex)
  })

  test("takes the valid operation kept for a nonce beside ones that validate nowhere, in one simulation", async () => {
    const { added, base, chains, ran } = await setup()
    const store = createStore()
    store.write(added)
    store.write(ran)
    // Kept after it, for the same nonce: signed by passkeys the account
    // never had.
    for (let index = 0; index < 6; index += 1)
      store.write(
        await signChange({
          calls: device(0x60 + index).install,
          sequence: 1n,
          signer: passkey(0x80 + index)
        })
      )
    const { outcomes } = await act({ candidates: store.read(), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([0, 0, 1])
    // EntryPoint refuses each of them and takes the one that validates.
    expect(simulations(base)).toBe(1)
  })
})

describe("what the registry holds besides what ran", () => {
  /**
   * The account signed nonce 0 twice: to add a phone (never sent: its owner
   * thought better of it), then to add a tablet, which ran on Ethereum.
   */
  const setup = async () => {
    const chains = createChains()
    const [ethereum, optimism, base] = chains
    if (ethereum === undefined || optimism === undefined || base === undefined)
      throw new Error("missing chain")
    const phone = device(0x22)
    const tablet = device(0x33)
    const abandoned = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const ran = await signChange({
      calls: tablet.install,
      sequence: 0n,
      signer: first
    })
    include(ethereum, ran)
    return { abandoned, base, chains, ethereum, optimism, phone, ran, tablet }
  }

  test("sends the one that ran, never the abandoned one, whatever order they are kept in", async () => {
    for (const order of ["abandoned first", "abandoned last"] as const) {
      const { abandoned, chains, optimism, phone, ran, tablet } = await setup()
      const store = createStore()
      for (const entry of order === "abandoned first"
        ? [abandoned, ran]
        : [ran, abandoned])
        store.write(entry)
      const { outcomes } = await act({ candidates: store.read(), chains })
      expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
      expect(sentCounts(chains)).toEqual([0, 1, 1])
      const state = outcomes[1]?.state
      expect(
        state?.permissions.get(tablet.permissionId.toLowerCase())?.installed
      ).toBe(true)
      expect(
        state?.permissions.get(phone.permissionId.toLowerCase())?.installed
      ).toBe(false)
      // At most one simulation per operation kept for the nonce.
      expect(
        optimism.methods().filter((method) => method === "eth_simulateV1")
          .length
      ).toBeLessThanOrEqual(2)
    }
  })

  test("sends nothing when only the abandoned one is kept: it runs, and leads elsewhere", async () => {
    const { abandoned, chains, tablet } = await setup()
    const store = createStore()
    store.write(abandoned)
    const { outcomes } = await act({
      candidates: store.read(),
      chains,
      permissionIds: [tablet.permissionId]
    })
    // Behind, and waiting for the change that ran: nothing says these
    // chains went another way.
    expect(statuses(outcomes)).toEqual(["synced", "pending", "pending"])
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })

  test("takes either of two operations for the same change: they end in the same state", async () => {
    const { chains, ran, tablet } = await setup()
    // The same change signed again at other fees: other bytes, same outcome.
    const again = await signChange({
      calls: tablet.install,
      fees: 2n,
      sequence: 0n,
      signer: first
    })
    expect(again.callData).toBe(ran.callData)
    const store = createStore()
    store.write(again)
    const { outcomes } = await act({ candidates: store.read(), chains })
    // Neither chain behind ran the bytes Ethereum did, and both agree with it.
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(outcomes[1]?.state.digest).toBe(outcomes[0]?.state.digest as Hex)
  })

  test("after the wrong one kept for a nonce, tries again the change that came after it", async () => {
    const chains = createChains()
    const [ethereum, optimism, base] = chains
    if (ethereum === undefined || optimism === undefined || base === undefined)
      throw new Error("missing chain")
    const phone = device(0x22)
    const watch = device(0x44)
    // The phone was added, and then signed a change of its own. The nonce
    // that added it was signed again for a tablet, kept later, never run.
    const added = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const abandoned = await signChange({
      calls: device(0x33).install,
      sequence: 0n,
      signer: first
    })
    const byPhone = await signChange({
      authority: phone.authority,
      calls: watch.install,
      sequence: 0n,
      signer: phone.credential
    })
    const store = createStore()
    for (const entry of [added, abandoned, byPhone]) store.write(entry)
    for (const chain of [ethereum, optimism]) {
      include(chain, added)
      include(chain, byPhone)
    }
    const { outcomes } = await act({ candidates: store.read(), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([0, 0, 2])
    expect(outcomes[2]?.state.digest).toBe(outcomes[0]?.state.digest as Hex)
    // With the tablet's change first, the phone's own can't validate: no
    // phone signs there. It is tried again once the phone's is the one
    // taken for the nonce.
    expect(
      base.methods().filter((method) => method === "eth_simulateV1")
    ).toHaveLength(2)
  })

  test("stops after a bounded number of simulations", async () => {
    const { chains, optimism, tablet } = await setup()
    const store = createStore()
    // Many operations kept for the nonce, none of them the one that ran.
    for (
      let index = 0;
      index < sliceWalletAccountChangeReplayAttempts + 4;
      index += 1
    )
      store.write(
        await signChange({
          calls: device(0x50 + index).install,
          sequence: 0n,
          signer: first
        })
      )
    const { outcomes } = await act({
      candidates: store.read(),
      chains: [chains[0] as Chain, optimism],
      permissionIds: [tablet.permissionId]
    })
    expect(statuses(outcomes)).toEqual(["synced", "pending"])
    expect(
      optimism.methods().filter((method) => method === "eth_simulateV1").length
    ).toBe(sliceWalletAccountChangeReplayAttempts)
    expect(optimism.sentCount()).toBe(0)
  })
})

describe("a registry that answers anything", () => {
  const setup = async () => {
    const chains = createChains()
    const [ethereum, optimism, base] = chains
    if (ethereum === undefined || optimism === undefined || base === undefined)
      throw new Error("missing chain")
    const tablet = device(0x33)
    const ran = await signChange({
      calls: tablet.install,
      sequence: 0n,
      signer: first
    })
    include(ethereum, ran)
    include(optimism, ran)
    const store = createStore()
    store.write(ran)
    return { base, chains, ran, store, tablet }
  }
  type Stored = ReturnType<typeof createStore>["items"][number]
  const poisons: Record<string, (item: Stored) => Stored> = {
    "a signature that doesn't validate": (item) => ({
      ...item,
      userOperation: {
        ...item.userOperation,
        signature: `0x${"ab".repeat(32)}`
      }
    }),
    "altered callData": (item) => ({
      ...item,
      userOperation: {
        ...item.userOperation,
        // Another device than the one the account signed for.
        callData: encodeSliceWalletChangeCallData({
          calls: device(0x66).install,
          nonce: BigInt(item.userOperation.nonce as Hex)
        })
      }
    }),
    "another account's operation": (item) => ({
      ...item,
      userOperation: {
        ...item.userOperation,
        sender: "0x00000000000000000000000000000000000000b2"
      }
    }),
    "another nonce": (item) => ({
      ...item,
      userOperation: {
        ...item.userOperation,
        nonce: toHex(BigInt(item.userOperation.nonce as Hex) + 1n)
      }
    }),
    "gas past the chain's envelope": (item) => ({
      ...item,
      userOperation: {
        ...item.userOperation,
        callGasLimit: toHex(2n ** 100n)
      }
    })
  }

  for (const [name, poison] of Object.entries(poisons)) {
    test(`sends nothing for ${name}`, async () => {
      const { base, chains, store, tablet } = await setup()
      store.items.splice(0, store.items.length, ...store.items.map(poison))
      const { outcomes } = await act({
        candidates: store.read(),
        chains,
        permissionIds: [tablet.permissionId]
      })
      expect(statuses(outcomes)).toEqual(["synced", "synced", "pending"])
      expect(sentCounts(chains)).toEqual([0, 0, 0])
      expect(base.methods()).not.toContain("eth_getLogs")
    })

    test(`still sends the account's own operation beside ${name}`, async () => {
      const { chains, store } = await setup()
      store.items.push(
        ...store.items.map((item, index) => ({
          ...poison(item),
          ordinal: store.items.length + index
        }))
      )
      const { outcomes } = await act({ candidates: store.read(), chains })
      expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
      expect(sentCounts(chains)).toEqual([0, 0, 1])
    })
  }

  test("refuses an answer that isn't the registry's shape, whole", () => {
    for (const answer of [
      null,
      {},
      [{ group: "l1", ordinal: 0 }],
      [{ group: "mainnet", ordinal: 0, userOperation: {} }],
      [{ group: "l1", ordinal: -1, userOperation: {} }],
      [{ group: "l1", ordinal: 0, userOperation: { callData: "0x" } }]
    ])
      expect(() => parseSliceWalletStoredAccountChanges(answer)).toThrow()
  })
})

describe("a chain that stands elsewhere", () => {
  test("at the same sequences in another state is sent nothing", async () => {
    const chains = createChains()
    const [, optimism] = chains
    if (optimism === undefined) throw new Error("missing chain")
    // Another root key, with no operation any key here counts.
    optimism.model.mutate(({ setRootKey }) => setRootKey(passkey(0x77)))
    const pending = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({ chains, pending: [pending] })
    expect(statuses(outcomes)).toEqual(["synced", "pending", "synced"])
    expect(outcomes[1]?.error).toContain("isn't kept at its current nonce")
    expect(sentCounts(chains)).toEqual([1, 0, 1])
  })

  test("past the passkey's own chains is sent nothing", async () => {
    const chains = createChains()
    const [ethereum, optimism] = chains
    if (ethereum === undefined || optimism === undefined)
      throw new Error("missing chain")
    const phone = device(0x22)
    const install = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    for (const chain of chains) include(chain, install)
    // The phone made itself the main passkey on Optimism alone.
    const promotion = await signChange({
      authority: phone.authority,
      calls: buildRecoveryRotationCalls(phone.credential),
      sequence: 0n,
      signer: phone.credential
    })
    include(optimism, promotion)
    const store = createStore()
    store.write(install)
    store.write(promotion)
    const pending = await signChange({
      calls: device(0x33).install,
      sequence: 1n,
      signer: first
    })
    const { outcomes } = await act({
      candidates: store.read(),
      chains,
      pending: [pending]
    })
    expect(statuses(outcomes)).toEqual(["synced", "pending", "synced"])
    expect(sentCounts(chains)).toEqual([1, 0, 1])
  })

  test("mixed counters and different configurations stay unresolved without matching authorization", async () => {
    const chains = createChains()
    const [ethereum, optimism] = chains
    if (ethereum === undefined || optimism === undefined)
      throw new Error("missing chain")
    const phone = device(0x22)
    const install = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    for (const chain of chains) include(chain, install)
    include(
      ethereum,
      await signChange({
        calls: device(0x33).install,
        sequence: 1n,
        signer: first
      })
    )
    const other = await signChange({
      authority: phone.authority,
      calls: device(0x44).install,
      sequence: 0n,
      signer: phone.credential
    })
    include(optimism, other)
    const { outcomes } = await act({
      candidates: own([install, other]),
      chains,
      permissionIds: [device(0x33).permissionId]
    })
    expect(statuses(outcomes)).toEqual(["synced", "pending", "pending"])
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })

  test("behind by a guardians' operation is blocked: only they hold it", async () => {
    const chains = createChains()
    const [ethereum] = chains
    if (ethereum === undefined) throw new Error("missing chain")
    // The guardians proposed a recovery, and it ran on Ethereum alone.
    const { creation: proposal } = recoveryOf(passkey(0x99))
    expect(include(ethereum, proposal).success).toBe(true)
    const { outcomes } = await act({ chains, scopeEntries: [proposal] })
    expect(statuses(outcomes)).toEqual(["synced", "blocked", "blocked"])
    expect(sentCounts(chains)).toEqual([0, 0, 0])
    // Stopping it on Ethereum leaves the others where they were: the
    // proposal has to run there before the change that stops it.
    const stop = await signChange({
      calls: burnRecoveryRequest,
      sequence: 0n,
      signer: first
    })
    const stopped = await act({
      chains,
      pending: [stop],
      scopeEntries: [proposal]
    })
    expect(statuses(stopped.outcomes)).toEqual(["synced", "blocked", "blocked"])
    expect(sentCounts(chains)).toEqual([1, 0, 0])
  })

  test("behind by a guardians' operation someone kept is still blocked: a bundler can't send it", async () => {
    const chains = createChains()
    const [ethereum, optimism] = chains
    if (ethereum === undefined || optimism === undefined)
      throw new Error("missing chain")
    const { creation: proposal } = recoveryOf(passkey(0x99))
    include(ethereum, proposal)
    const store = createStore()
    store.write(proposal)
    const { outcomes } = await act({ candidates: store.read(), chains })
    // Checked, and it is the one Ethereum ran; it charges nothing, so only
    // a payer that sends handleOps itself can include it.
    expect(statuses(outcomes)).toEqual(["synced", "blocked", "blocked"])
    expect(optimism.methods()).toEqual(["eth_call", "eth_simulateV1"])
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })
})

describe("a recovery's own life is never another history", () => {
  const setup = () => {
    const chains = createChains()
    const [ethereum, optimism, base] = chains
    if (ethereum === undefined || optimism === undefined || base === undefined)
      throw new Error("missing chain")
    const next = passkey(0x99)
    return { base, chains, ethereum, next, optimism, ...recoveryOf(next) }
  }
  const stopping = (stop: ReturnType<typeof recoveryOf>["stop"]) =>
    signChange({ calls: [stop, burnRecoveryKey], sequence: 0n, signer: first })
  const digests = (outcomes: readonly { state: { digest: Hex } }[]) =>
    new Set(outcomes.map(({ state }) => state.digest)).size

  test("stopped on the one chain that ran it, unknown to the others, at the same sequences: in sync", async () => {
    const { chains, creation: proposed, ethereum, stop } = setup()
    const stopped = await stopping(stop)
    const key = recoveryRequestKey
    // Ethereum ran the proposal, then the change that stops it.
    include(ethereum, proposed)
    expect(include(ethereum, stopped).success).toBe(true)
    // The others never saw the proposal. The same change reverts whole
    // there (nothing is pending to stop), so its burn didn't run: they
    // burned the key on their own, up to where Ethereum stands. No flow
    // sends those burns today; where a chain stands is what is read.
    for (const chain of chains.slice(1)) {
      expect(include(chain, stopped).success).toBe(false)
      expect(chain.execute([burnRecoveryKey])).toBe(true)
      expect(chain.execute([burnRecoveryKey])).toBe(true)
    }
    const store = createStore()
    store.write(stopped)
    const { outcomes, scope } = await act({ candidates: store.read(), chains })
    // The proposal is in the read: the kept change names it.
    expect(scope.proposals).toHaveLength(1)
    expect(outcomes.map(({ state }) => state.nonces.get(key))).toEqual([
      2n,
      2n,
      2n
    ])
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(digests(outcomes)).toBe(1)
    expect(sentCounts(chains)).toEqual([0, 0, 0])
    // And the next change goes everywhere.
    const added = await act({
      candidates: store.read(),
      chains,
      pending: [
        await signChange({
          calls: device(0x22).install,
          sequence: 1n,
          signer: first
        })
      ]
    })
    expect(statuses(added.outcomes)).toEqual(["synced", "synced", "synced"])
  })

  test("landed on one chain and stopped there: known proposals follow, untouched chains already align", async () => {
    const { chains, creation: proposed, ethereum, optimism, stop } = setup()
    include(ethereum, proposed)
    const stopped = await stopping(stop)
    const first = await act({ chains, pending: [stopped] })
    // In flight: the others miss an operation only the guardians hold.
    expect(statuses(first.outcomes)).toEqual(["synced", "blocked", "blocked"])
    expect(sentCounts(chains)).toEqual([1, 0, 0])
    // The signed proposal reaches Optimism later: it can start there still.
    expect(include(optimism, proposed).success).toBe(true)
    const later = await act({ candidates: own([stopped]), chains })
    // The kept change stops it there too; Base already has no active proposal.
    expect(statuses(later.outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([1, 1, 0])
    expect(later.outcomes[1]?.state.digest).toBe(
      later.outcomes[0]?.state.digest as Hex
    )
  })

  test("stopped by its key's two burns, wherever its proposal landed: neither signed operation validates on any chain again", async () => {
    const {
      base,
      chains,
      creation: proposed,
      ethereum,
      execution,
      optimism,
      stop
    } = setup()
    // The proposal reached Ethereum alone: its key stands at 1 there, at 0
    // on the others.
    include(ethereum, proposed)
    // Not pending everywhere, so the one change is the two burns alone,
    // the same calls on every chain.
    const burned = await signChange({
      calls: burnRecoveryRequest,
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({ chains, pending: [burned] })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(digests(outcomes)).toBe(1)
    // Past the execution's sequence on every chain, wherever each stood.
    expect(
      outcomes.map(({ state }) => state.nonces.get(recoveryRequestKey))
    ).toEqual([3n, 2n, 2n])
    // The signed proposal can't start on a chain it never reached, and the
    // pre-signed execution can't run anywhere: on Ethereum its proposal is
    // still recorded, and EntryPoint refuses its nonce all the same.
    for (const chain of [optimism, base]) {
      expect(() => include(chain, proposed)).toThrow("AA25")
      expect(() => include(chain, execution)).toThrow("AA25")
    }
    expect(() => include(ethereum, execution)).toThrow("AA25")
    // Its chain-bound cancel clears Ethereum's record, moving no key.
    expect(ethereum.execute([stop])).toBe(true)
    const after = await act({ candidates: own([burned]), chains })
    expect(statuses(after.outcomes)).toEqual(["synced", "synced", "synced"])
    expect(
      after.outcomes.map(({ state }) => state.nonces.get(recoveryRequestKey))
    ).toEqual([3n, 2n, 2n])
  })

  test("a single burn would leave the execution at its own nonce where the proposal never landed", async () => {
    const { chains, creation: proposed, execution, optimism } = setup()
    const once = await signChange({
      calls: [burnRecoveryKey],
      sequence: 0n,
      signer: first
    })
    await act({ chains, pending: [once] })
    // The proposal is dead there, but the execution's nonce is the next:
    // only the timelock's missing proposal refuses it. Two burns leave
    // nothing for a recorded proposal to revive.
    expect(() => include(optimism, proposed)).toThrow("AA25")
    expect(() => include(optimism, execution)).not.toThrow("AA25")
    expect(() => include(optimism, execution)).toThrow()
  })

  test("two requests wait at once, each on its own key: stopping one leaves the other able to run", async () => {
    const { chains, creation: proposed, execution, next } = setup()
    // A second request by the same guardians, for the same passkey, on
    // another key: its operations share no nonce with the first's.
    const otherRequest = {
      permissionId: recovery.permissionId,
      requestKey: 0x51c4n
    }
    const other = recoveryOf(next, otherRequest)
    for (const chain of chains) {
      expect(include(chain, proposed).success).toBe(true)
      expect(include(chain, other.creation).success).toBe(true)
    }
    // The owner stops the first: its cancel and its key's burns.
    const stopped = await signChange({
      calls: [recoveryOf(next).stop, ...burnRecoveryRequest],
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({ chains, pending: [stopped] })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    for (const chain of chains) {
      expect(() => include(chain, execution)).toThrow("AA25")
      // The other request never shared its sequence: it still runs.
      expect(include(chain, other.execution).success).toBe(true)
    }
  })

  test("stopped by a burn everywhere and a cancel of its own on one chain: in sync", async () => {
    const { chains, creation: proposed, ethereum, stop } = setup()
    for (const chain of chains) include(chain, proposed)
    // The change every chain ran is the burn alone (the chain it was read
    // on showed no proposal); the one chain that did got a chain-bound
    // cancel, which moves no key.
    const burn = await signChange({
      calls: [burnRecoveryKey],
      sequence: 0n,
      signer: first
    })
    for (const chain of chains) include(chain, burn)
    expect(ethereum.execute([stop])).toBe(true)
    const store = createStore()
    // The guardians' proposal is kept too, so the read covers it.
    store.write(proposed)
    store.write(burn)
    const { outcomes, scope } = await act({ candidates: store.read(), chains })
    expect(scope.proposals).toHaveLength(1)
    // Cancelled on Ethereum; still pending elsewhere, with its nonce burned.
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(digests(outcomes)).toBe(1)
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })

  test("executed on every chain, each in its own time: in sync", async () => {
    const { chains, creation: proposed, execution, next } = setup()
    for (const chain of chains) {
      include(chain, proposed)
      expect(include(chain, execution).success).toBe(true)
    }
    const store = createStore()
    store.write(proposed)
    const { outcomes, scope } = await act({
      candidates: store.read(),
      chains,
      credential: next
    })
    expect(scope.proposals).toHaveLength(1)
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(digests(outcomes)).toBe(1)
  })

  test("waiting on every chain, each window opened in its own time: in sync", async () => {
    const { chains, creation: proposed } = setup()
    // One chain's window may have run out while another's is open: that is
    // each chain's clock, and no state an operation changes.
    for (const chain of chains) include(chain, proposed)
    const store = createStore()
    store.write(proposed)
    const { outcomes } = await act({ candidates: store.read(), chains })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(digests(outcomes)).toBe(1)
  })

  test("executed on one chain, waiting on another, unknown to a third: never sent, blocked for whoever knows the request", async () => {
    const {
      chains,
      creation: proposed,
      ethereum,
      execution,
      next,
      optimism
    } = setup()
    include(ethereum, proposed)
    include(ethereum, execution)
    include(optimism, proposed)
    // The new main passkey holds Ethereum: the others miss the guardians'
    // operations. Nothing it holds names the request, whose key is its
    // own, so no read tells that key moved: the chains wait, unsent.
    const recovered = await act({ chains, credential: next })
    expect(statuses(recovered.outcomes)).toEqual([
      "synced",
      "pending",
      "pending"
    ])
    // With the request named, they are told apart: only its guardians
    // hold what those chains miss.
    const named = await act({
      chains,
      credential: next,
      scopeEntries: [proposed]
    })
    expect(statuses(named.outcomes)).toEqual(["synced", "blocked", "blocked"])
    // The earlier passkey still holds the other two. Ethereum ran more of
    // the recovery than they did: under way, not another history.
    const earlier = await act({
      chains,
      intendedChainId: optimism.chainId,
      scopeEntries: [proposed]
    })
    expect(earlier.reference.chainId).toBe(optimism.chainId)
    expect(statuses(earlier.outcomes)).toEqual(["blocked", "synced", "blocked"])
    expect(earlier.outcomes[0]?.error).toContain("only its guardians hold it")
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })

  test("a known pending proposal leaves its chain unresolved while the others continue", async () => {
    const { chains, creation: proposed, ethereum } = setup()
    const install = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    // Ethereum missed the owner's change, and is the one chain the
    // guardians' proposal reached.
    for (const chain of chains.slice(1)) include(chain, install)
    include(ethereum, proposed)
    const pending = await signChange({
      calls: device(0x33).install,
      sequence: 1n,
      signer: first
    })
    const { outcomes, reference } = await act({
      candidates: own([install]),
      chains,
      intendedChainId: 10,
      pending: [pending],
      scopeEntries: [proposed]
    })
    // Measured against the chain that ran the most of the owner's changes.
    expect(reference.chainId).toBe(10)
    expect(statuses(outcomes)).toEqual(["pending", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([0, 1, 1])
  })

  test("a proposal that can run on one chain and not on another is still another state", async () => {
    const { chains, creation: proposed, ethereum } = setup()
    // The guardians signed two proposals for one nonce: Ethereum ran one,
    // the others the other. Every sequence is the same.
    const other = recoveryOf(passkey(0x98))
    include(ethereum, proposed)
    for (const chain of chains.slice(1)) include(chain, other.creation)
    const store = createStore()
    store.write(proposed)
    store.write(other.creation)
    const { outcomes, scope } = await act({ candidates: store.read(), chains })
    expect(scope.proposals).toHaveLength(2)
    expect(statuses(outcomes)).toEqual(["synced", "pending", "pending"])
    expect(outcomes[1]?.error).toContain("isn't kept at its current nonce")
  })
})

describe("this device's own pending changes", () => {
  test("go to every chain at the reference and are read back once", async () => {
    const chains = createChains()
    const phone = device(0x22)
    const pending = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({ chains, pending: [pending] })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    expect(outcomes.map(({ applied }) => applied)).toEqual([1, 1, 1])
    for (const chain of chains)
      expect(chain.methods()).toEqual(["eth_call", "eth_call"])
    expect(
      outcomes[0]?.state.permissions.get(phone.permissionId.toLowerCase())
        ?.installed
    ).toBe(true)
  })

  test("are done only where the account could pay", async () => {
    const chains = createChains()
    chains[1]?.setFunded(false)
    const pending = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({ chains, pending: [pending] })
    expect(statuses(outcomes)).toEqual(["synced", "unfunded", "synced"])
    // Once it can, the same signed bytes catch it up: no new signature.
    chains[1]?.setFunded(true)
    const again = await act({ candidates: own([pending]), chains })
    expect(statuses(again.outcomes)).toEqual(["synced", "synced", "synced"])
    expect(sentCounts(chains)).toEqual([1, 1, 1])
  })

  test("burn a recovery request's key on every chain, twice", async () => {
    const chains = createChains()
    const key = recoveryRequestKey
    const cancel = await signChange({
      calls: burnRecoveryRequest,
      sequence: 0n,
      signer: first
    })
    const { outcomes, reference } = await act({ chains, pending: [cancel] })
    expect(
      getSliceWalletAccountChangeSequences({
        pending: [cancel],
        reference
      }).get(key)
    ).toBe(2n)
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    for (const { state } of outcomes) expect(state.nonces.get(key)).toBe(2n)
  })

  test("that burn a key outside what was read still count as done by what was read", async () => {
    const chains = createChains()
    // A recovery permission nothing kept for the account names.
    const unknown = { permissionId: "0x0badf00d", requestKey: 0x51c3n } as const
    const cancel = await signChange({
      calls: buildRecoveryRequestBurnCalls(unknown),
      sequence: 0n,
      signer: first
    })
    const scope = getSliceWalletAccountChangeScope({ account, creation })
    expect(scope.keys).not.toContain(getSliceWalletRecoveryNonceKey(unknown))
    const states = await Promise.all(
      chains.map(({ chainId, client }) =>
        readSliceWalletAccountState({ account, chainId, client, scope })
      )
    )
    const [reference] = states
    if (reference === undefined) throw new Error("missing state")
    const outcomes = await syncSliceWalletAccountChanges({
      account,
      creation,
      pending: [cancel],
      reference,
      scope,
      targets: chains.map((chain, index) => ({
        chainId: chain.chainId,
        client: chain.client,
        payer: chain.payer,
        state: states[index] as typeof reference
      }))
    })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
  })

  test("are never done where their calls reverted", async () => {
    const chains = createChains()
    const [, optimism] = chains
    if (optimism === undefined) throw new Error("missing chain")
    const phone = device(0x22)
    // Removing a passkey that was never added there reverts.
    const removal = await signChange({
      calls: phone.uninstall,
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({ chains, pending: [removal] })
    expect(statuses(outcomes)).toEqual(["failed", "failed", "failed"])
    expect(outcomes[0]?.reverted).toEqual([0])
    expect(outcomes[0]?.error).toContain("reverted")
  })

  test("that lost their confirmation are found by their hash, with no log read", async () => {
    const chains = createChains()
    const [, optimism] = chains
    if (optimism === undefined) throw new Error("missing chain")
    optimism.faults.loseConfirmation = true
    const pending = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({ chains, pending: [pending] })
    expect(statuses(outcomes)).toEqual(["synced", "synced", "synced"])
    for (const chain of chains)
      expect(chain.methods()).not.toContain("eth_getLogs")
  })

  test("whose nonce another operation took leave the chain diverged", async () => {
    const chains = createChains()
    const [, optimism] = chains
    if (optimism === undefined) throw new Error("missing chain")
    const pending = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    // Between the read and the send, another change took the nonce there.
    const other = await signChange({
      calls: device(0x33).install,
      sequence: 0n,
      signer: first
    })
    const { outcomes } = await act({
      chains,
      payers: (chain) =>
        chain === optimism
          ? {
              ...chain.payer,
              submit: async (operation) => {
                include(optimism, other)
                return chain.payer.submit(operation)
              }
            }
          : chain.payer,
      pending: [pending]
    })
    expect(statuses(outcomes)).toEqual(["synced", "diverged", "synced"])
    expect(outcomes[1]?.error).toContain("consumed by another operation")
  })

  test("must continue the reference", async () => {
    const chains = createChains()
    const skipped = await signChange({
      calls: device(0x22).install,
      sequence: 1n,
      signer: first
    })
    expect(act({ chains, pending: [skipped] })).rejects.toThrow(
      "A pending change is at sequence 1"
    )
    expect(sentCounts(chains)).toEqual([0, 0, 0])
  })
})

describe("a bundler's record of an operation", () => {
  const setup = async () => {
    const install = await signChange({
      calls: device(0x22).install,
      sequence: 0n,
      signer: first
    })
    const operation = getSliceWalletRotationOperation({
      chainId: 8453,
      entry: install
    })
    if (operation === null) throw new Error("missing operation")
    const asked: { method: string; params: unknown }[] = []
    let receipt: unknown = null
    const payer = createSliceWalletBundlerRotationPayer({
      account,
      chainId: 8453,
      client: createPublicClient({
        chain: base,
        transport: custom({
          request: async ({ method }) => {
            throw new Error(`The payer reached the node: ${method}.`)
          }
        })
      }),
      transport: custom({
        request: async ({ method, params }) => {
          asked.push({ method, params })
          return receipt
        }
      })
    })
    return {
      answer: (value: unknown) => {
        receipt = value
      },
      asked,
      operation,
      payer
    }
  }

  test("finds a lost confirmation by the operation's hash: one request, no log", async () => {
    const { answer, asked, operation, payer } = await setup()
    expect(await payer.find?.(operation)).toBeNull()
    answer({
      receipt: {
        blockNumber: "0x2a",
        transactionHash: `0x${"ab".repeat(32)}`
      },
      success: true
    })
    expect(await payer.find?.(operation)).toEqual({
      blockNumber: 42n,
      success: true,
      transactionHash: `0x${"ab".repeat(32)}`
    })
    expect(asked).toEqual([
      {
        method: "eth_getUserOperationReceipt",
        params: [
          getSliceWalletReplayableEntryPointHash({
            chainId: 8453,
            userOperation: operation
          })
        ]
      },
      {
        method: "eth_getUserOperationReceipt",
        params: [
          getSliceWalletReplayableEntryPointHash({
            chainId: 8453,
            userOperation: operation
          })
        ]
      }
    ])
  })

  test("is never asked about another account's operation", async () => {
    const { asked, operation, payer } = await setup()
    expect(
      payer.find?.({
        ...operation,
        sender: "0x2222222222222222222222222222222222222222"
      })
    ).rejects.toThrow(SliceWalletRotationPayerRefusalError)
    expect(payer.find?.({ ...operation, nonce: 0n })).rejects.toThrow(
      SliceWalletRotationPayerRefusalError
    )
    expect(asked).toEqual([])
  })
})

describe("a change's operations", () => {
  test("are never prepared for development and production chains together", () => {
    expect(
      prepareSliceWalletAccountChange({
        account,
        calls: device(0x22).install,
        chainIds: [31_337, 8453],
        estimateGas: async () => gas(1n),
        nonce: getSliceWalletRotationNonceKey(rootAuthority) << 64n
      })
    ).rejects.toThrow(/development and production/)
  })
})

describe("this device's entries against a reference", () => {
  test("splits what the reference is past from what continues it, and stops at a gap", async () => {
    const [chain] = createChains()
    if (chain === undefined) throw new Error("missing chain")
    const entries = await Promise.all(
      [0n, 1n, 2n, 4n].map((sequence) =>
        signChange({
          calls: device(0x20 + Number(sequence)).install,
          sequence,
          signer: first
        })
      )
    )
    const [ran] = entries
    if (ran === undefined) throw new Error("missing entry")
    include(chain, ran)
    const scope = getSliceWalletAccountChangeScope({
      account,
      creation,
      entries
    })
    const reference = await readSliceWalletAccountState({
      account,
      chainId: chain.chainId,
      client: chain.client,
      scope
    })
    const { before, pending } = splitSliceWalletAccountChanges({
      entries,
      reference
    })
    expect(before).toEqual([ran])
    expect(pending).toEqual(entries.slice(1, 3))
    expect(
      splitKernelNonce(
        getSliceWalletAccountChangeNonce({
          authority: rootAuthority,
          pending,
          reference
        })
      ).sequence
    ).toBe(3n)
  })
})
