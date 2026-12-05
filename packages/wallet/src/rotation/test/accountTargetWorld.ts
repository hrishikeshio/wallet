import { weightedValidatorAbi } from "@slicekit/abi/wallet"
import {
  type Address,
  decodeFunctionData,
  type Hex,
  isAddressEqual,
  pad,
  toHex
} from "viem"
import { entryPoint09Abi, entryPoint09Address } from "viem/account-abstraction"
import { getSliceWalletAccountTargetScope } from "../../accountTarget"
import { readSliceWalletInstallNonceKey } from "../../protocol/accountTargetMarkers"
import { sliceWalletKernelAddresses } from "../../protocol/constants"
import {
  kernelValidationManagementAbi,
  kernelValidatorLifecycleAbi
} from "../../protocol/kernel"
import {
  buildRecoveryPermissionInitConfig,
  createRecoveryPermission
} from "../../protocol/recovery"
import { sliceWalletChainRotationNonceKey } from "../../protocol/rotationNonce"
import type { SliceWalletRegisteredRootCredential } from "../../protocol/types/account"
import type {
  SliceWalletAccountTarget,
  SliceWalletAccountTargetCall,
  SliceWalletAccountTargetRecovery
} from "../../protocol/types/accountTarget"
import type { SliceWalletRecoveryGuardians } from "../../protocol/types/recovery"
import {
  getSliceWalletRootInstallHash,
  sliceWalletRootCreationSalt
} from "../../protocol/weightedRoot"
import { createTestOwner } from "../../test/testOwner"
import type { SliceWalletAccountChangeScope } from "../../types/rotation"
import { getSliceWalletAccountCreation } from "../creation"
import { readSliceWalletAccountState } from "../state"
import { createAccountChain } from "./accountChain"
import { addOwnerCall } from "./accountChangeFixtures"

export const idOrigin = "https://id.slice.so"
export const chainId = 8453

/**
 * An owner with its passkey's private key, as a browser holds it: its key is
 * its passkey's, then a leanSPHINCS key.
 */
export type Passkey = SliceWalletRegisteredRootCredential & {
  key: CryptoKey
  owner: Awaited<ReturnType<typeof createTestOwner>>
}
const newPasskey = async (marker: number): Promise<Passkey> => {
  const owner = await createTestOwner(`owner ${marker}`)
  return {
    credentialIdHash: pad(toHex(marker), { size: 32 }),
    key: owner.key,
    owner,
    publicKey: owner.publicKey
  }
}
export const credentialOf = ({
  credentialIdHash,
  publicKey
}: Passkey): SliceWalletRegisteredRootCredential => ({
  credentialIdHash,
  publicKey
})
/** The passkey the account is created with, and those it adds later. */
export const first = await newPasskey(0xa1)
export const phone = await newPasskey(0xd1)
export const tablet = await newPasskey(0xd2)
export const watch = await newPasskey(0xd3)

const guardiansOf = (address: Address): SliceWalletRecoveryGuardians => ({
  guardians: [{ address, weight: 1 }],
  threshold: 1
})
export const methodOf = (
  address: Address
): SliceWalletAccountTargetRecovery => ({
  permissionId: createRecoveryPermission({
    chainId,
    recoveryGuardians: guardiansOf(address)
  }).id,
  recoveryGuardians: guardiansOf(address)
})
/** The recovery the account is created with, and the one it changes to. */
export const firstRecovery = methodOf(
  "0x00000000000000000000000000000000000000A1"
)
export const nextRecovery = methodOf(
  "0x00000000000000000000000000000000000000b2"
)

export const creationCall = getSliceWalletAccountCreation({
  chainId,
  credential: credentialOf(first),
  index: 0n,
  initConfig: (
    await buildRecoveryPermissionInitConfig({
      chainId,
      recoveryGuardians: firstRecovery.recoveryGuardians
    })
  ).initConfig
})
export const { account } = creationCall
/** What the account is created with: its first passkey, and its recovery. */
export const creation = {
  owners: [credentialOf(first)],
  recovery: firstRecovery
}
/** The install hash every approval binds until a recovery installs another. */
export const installHash = getSliceWalletRootInstallHash({
  owners: [first],
  salt: sliceWalletRootCreationSalt
})

/** A chain holding the account, with these passkeys added as owners. */
export const chainWith = (
  owners: readonly { publicKey: Hex }[] = [],
  deployed = true,
  on = chainId
) => {
  const chain = createAccountChain({
    account,
    chainId: on,
    creation: creationCall
  })
  if (deployed) {
    chain.deploy()
    if (owners.length > 0 && !chain.execute(owners.map(addOwnerCall)))
      throw new Error("The owners were not added.")
  }
  return chain
}
export type Chain = ReturnType<typeof chainWith>

export const target = (
  overrides: Partial<SliceWalletAccountTarget> = {}
): SliceWalletAccountTarget => ({
  account,
  owners: [credentialOf(first)],
  recovery: firstRecovery,
  removed: [],
  version: 1,
  ...overrides
})

export const read = (chain: Chain, scope: SliceWalletAccountChangeScope) =>
  readSliceWalletAccountState({
    account,
    chainId: chain.chainId,
    client: chain.client,
    scope
  })

/** The scope and state a passkey reads before it applies `of` to a chain. */
export const stateFor = async (
  chain: Chain,
  of: SliceWalletAccountTarget,
  given: Partial<Parameters<typeof getSliceWalletAccountTargetScope>[0]> = {}
) => {
  const scope = getSliceWalletAccountTargetScope({
    passkeys: [credentialOf(first)],
    recoveryMethods: [firstRecovery, nextRecovery],
    target: of,
    ...given
  })
  return { scope, state: await read(chain, scope) }
}

/** What a call does, for reading an operation's order. */
export const nameOf = (call: SliceWalletAccountTargetCall) => {
  if (isAddressEqual(call.to, account)) {
    const decoded = decodeFunctionData({
      abi: kernelValidationManagementAbi,
      data: call.data
    })
    if (decoded.functionName === "setNonce")
      return `setNonce:${readSliceWalletInstallNonceKey(decoded.args[0])?.kind}`
    if (decoded.functionName === "uninstallModule") {
      const [, module] = decoded.args
      const name = Object.entries(sliceWalletKernelAddresses).find(
        ([, address]) => isAddressEqual(address, module)
      )?.[0]
      return `uninstall:${name}`
    }
    return decoded.functionName
  }
  if (isAddressEqual(call.to, sliceWalletKernelAddresses.weightedValidator)) {
    try {
      const owned = decodeFunctionData({
        abi: weightedValidatorAbi,
        data: call.data
      })
      if (
        owned.functionName === "addOwner" ||
        owned.functionName === "removeOwner"
      )
        return `${owned.functionName}:${owned.args[0].toLowerCase()}`
    } catch {
      // The root's lifecycle.
    }
    return decodeFunctionData({
      abi: kernelValidatorLifecycleAbi,
      data: call.data
    }).functionName
  }
  if (isAddressEqual(call.to, entryPoint09Address)) {
    const decoded = decodeFunctionData({
      abi: entryPoint09Abi,
      data: call.data
    })
    return decoded.functionName === "incrementNonce" &&
      decoded.args[0] === sliceWalletChainRotationNonceKey
      ? "incrementNonce:rotation"
      : decoded.functionName
  }
  return isAddressEqual(call.to, sliceWalletKernelAddresses.timelockPolicy)
    ? "cancelProposal"
    : "other"
}
export const recoveryUninstall = [
  "uninstall:timelockPolicy",
  "uninstall:scopedCallPolicy",
  "uninstall:weightedSigner"
]
export const markerNames = ["setNonce:targetVersion", "setNonce:target"]
