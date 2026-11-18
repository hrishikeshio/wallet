import { describe, expect, test } from "bun:test"
import { encodeKernelCalls } from "../kernel/execution"
import { encodeSliceWalletRootValidatorData } from "../protocol/accountPrediction"
import {
  encodeKernelInstallPackagesCall,
  encodeKernelPermissionUninstallCalls
} from "../protocol/kernel"
import { createRecoveryPermission } from "../protocol/recovery"
import {
  encodeSliceWalletRootInstallData,
  sliceWalletRootCreationSalt
} from "../protocol/weightedRoot"
import { getSliceWalletRotationNonceKey } from "./operation"
import {
  encodeSliceWalletAccountStateRead,
  getSliceWalletAccountChangeScope,
  isSameSliceWalletAccountState
} from "./state"
import {
  account,
  createChains,
  creation,
  first,
  passkey,
  recovery,
  recoveryAuthority,
  recoveryGuardians
} from "./test/accountChangeFixtures"

const permission = createRecoveryPermission({
  chainId: 8453,
  recoveryGuardians
})

/** Restore the same configuration through the actual managed uninstall/install calls. */
const restoredChains = () => {
  const [original, restored] = createChains()
  if (original === undefined || restored === undefined)
    throw new Error("Missing chain fixture.")
  expect(
    restored.execute([
      ...encodeKernelPermissionUninstallCalls(account, permission),
      {
        data: encodeKernelInstallPackagesCall(recovery.initConfig),
        to: account,
        value: 0n
      }
    ])
  ).toBe(true)
  return { original, restored }
}

describe("current security configuration", () => {
  test("aligns a restored permission despite different module epochs and selector generations", () => {
    const { original, restored } = restoredChains()
    const read = encodeSliceWalletAccountStateRead({
      account,
      scope: getSliceWalletAccountChangeScope({ account, creation })
    })
    const left = read.decode({
      chainId: original.chainId,
      returnData: original.model.read(read.data)
    })
    const right = read.decode({
      chainId: restored.chainId,
      returnData: restored.model.read(read.data)
    })
    // Actual contract-relevant fixture values changed, not merely metadata labels.
    const id = recovery.permissionId.toLowerCase()
    // The guardians' signer holds the same install data, and so the same
    // configuration hash; the timelock counts the reinstall.
    expect(restored.model.snapshot().weighted.get(id)?.data).toBe(
      original.model.snapshot().weighted.get(id)?.data as never
    )
    expect(original.model.snapshot().timelockEpochs.get(id)).toBe(1n)
    expect(restored.model.snapshot().timelockEpochs.get(id)).toBe(2n)
    expect(right.digest).toBe(left.digest)
    expect(isSameSliceWalletAccountState(left, right)).toBe(true)
    restored.model.mutate(({ nonces }) => {
      nonces.set(getSliceWalletRotationNonceKey(recoveryAuthority), 1n)
    })
    const advanced = read.decode({
      chainId: restored.chainId,
      returnData: restored.model.read(read.data)
    })
    expect(advanced.digest).toBe(left.digest)
    // Exact stored-operation replay still distinguishes actual EntryPoint sequences.
    expect(isSameSliceWalletAccountState(left, advanced)).toBe(false)
  })

  test("compares pending proposal validity against each chain's own timelock epoch", () => {
    const { original, restored } = restoredChains()
    const proposal = {
      callData: encodeKernelCalls([{ data: "0x1234", to: account, value: 0n }]),
      nonce: getSliceWalletRotationNonceKey(recoveryAuthority) << 64n,
      permissionId: recovery.permissionId
    }
    const read = encodeSliceWalletAccountStateRead({
      account,
      scope: {
        ...getSliceWalletAccountChangeScope({ account, creation }),
        proposals: [proposal]
      }
    })
    const digest = (chain: typeof original) =>
      read.decode({
        chainId: chain.chainId,
        returnData: chain.model.read(read.data)
      }).digest
    original.model.mutate(({ setProposal }) =>
      setProposal(proposal, { epoch: 1n, status: 1 })
    )
    restored.model.mutate(({ setProposal }) =>
      setProposal(proposal, { epoch: 2n, status: 1 })
    )
    expect(digest(restored)).toBe(digest(original))
    restored.model.mutate(({ setProposal }) =>
      setProposal(proposal, { epoch: 1n, status: 1 })
    )
    expect(digest(restored)).not.toBe(digest(original))
    // A stale proposal and no proposal confer the same current execution authority.
    original.model.mutate(({ setProposal }) => setProposal(proposal, null))
    expect(digest(restored)).toBe(digest(original))
  })

  test("keeps actual owner keys and installed permissions in the comparison", () => {
    const { original, restored } = restoredChains()
    const read = encodeSliceWalletAccountStateRead({
      account,
      scope: getSliceWalletAccountChangeScope({ account, creation })
    })
    const digest = (chain: typeof original) =>
      read.decode({
        chainId: chain.chainId,
        returnData: chain.model.read(read.data)
      }).digest
    // Another owner, then the creation's passkey under another salt: either
    // is another configuration.
    restored.model.mutate(({ setRootData }) =>
      setRootData(
        encodeSliceWalletRootInstallData({
          publicKey: passkey(0x12).publicKey,
          salt: sliceWalletRootCreationSalt
        })
      )
    )
    expect(digest(restored)).not.toBe(digest(original))
    restored.model.mutate(({ setRootData }) =>
      setRootData(
        encodeSliceWalletRootInstallData({
          publicKey: first.publicKey,
          salt: `0x${"5a".repeat(32)}`
        })
      )
    )
    expect(digest(restored)).not.toBe(digest(original))
    restored.model.mutate(({ setRootData }) =>
      setRootData(encodeSliceWalletRootValidatorData(first))
    )
    expect(digest(restored)).toBe(digest(original))
    expect(
      restored.execute(
        encodeKernelPermissionUninstallCalls(account, permission)
      )
    ).toBe(true)
    expect(digest(restored)).not.toBe(digest(original))
  })
})
