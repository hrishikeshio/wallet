import { describe, expect, test } from "bun:test"
import {
  createPublicClient,
  custom,
  encodeFunctionData,
  getAddress,
  type Hex,
  keccak256,
  pad,
  parseAbi,
  zeroAddress,
  zeroHash
} from "viem"
import { base } from "viem/chains"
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
  buildRecoveryCancelCall,
  buildRecoveryRequestBurnCalls,
  buildRecoveryRotationCalls,
  getSliceWalletRecoveryNonceKey
} from "../recovery"
import { getSliceWalletAccountChangeNonce } from "./accountChanges"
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
import {
  getSliceWalletAccountChangeScope,
  readSliceWalletAccountState,
  SliceWalletAccountStateError
} from "./state"
import { signGuardianAccountChange } from "./test/accountChain"
import {
  account,
  type AccountChain as Chain,
  createChains,
  creation,
  device,
  everyChain,
  first,
  gas,
  guardian,
  include,
  passkey,
  recovery,
  recoveryAuthority,
  recoveryGuardians,
  rootAuthority,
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
 * to make `next` the main passkey at the start of the request's own key,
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
    // The creation's root: its passkey alone, under the creation salt.
    expect(ethereum?.root.owner).toBe(
      getAddress(getSliceWalletP256SignerId(first.publicKey))
    )
    expect(ethereum?.root.configuration).toBe(
      keccak256(encodeSliceWalletRootValidatorData(first))
    )
    expect(base?.root).toEqual({
      configuration: zeroHash,
      owner: null,
      validationId: null
    })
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

  test("without knowing how the account was created, covers what the known changes name", async () => {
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

describe("the acting key's next nonce", () => {
  test("is where the state read shows the key, and none for a key it didn't read", async () => {
    const [chain] = createChains()
    if (chain === undefined) throw new Error("missing chain")
    const phone = device(0x22)
    const install = await signChange({
      calls: phone.install,
      sequence: 0n,
      signer: first
    })
    include(chain, install)
    const read = (entries: readonly (typeof install)[]) =>
      readSliceWalletAccountState({
        account,
        chainId: chain.chainId,
        client: chain.client,
        scope: getSliceWalletAccountChangeScope({ account, creation, entries })
      })
    const reference = await read([install])
    expect(
      splitKernelNonce(
        getSliceWalletAccountChangeNonce({
          authority: rootAuthority,
          reference
        })
      )
    ).toEqual({
      key: getSliceWalletRotationNonceKey(rootAuthority),
      sequence: 1n
    })
    expect(
      splitKernelNonce(
        getSliceWalletAccountChangeNonce({
          authority: phone.authority,
          reference
        })
      ).sequence
    ).toBe(0n)
    // A read that didn't cover the device's key tells nothing of it.
    const narrow = await read([])
    expect(() =>
      getSliceWalletAccountChangeNonce({
        authority: phone.authority,
        reference: narrow
      })
    ).toThrow("outside the state that was read")
  })
})
