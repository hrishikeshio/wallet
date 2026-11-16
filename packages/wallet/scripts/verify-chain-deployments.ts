#!/usr/bin/env bun

import {
  type Address,
  concatHex,
  createPublicClient,
  getAddress,
  getContractAddress,
  type Hex,
  http,
  isAddressEqual,
  keccak256,
  padHex,
  stringToHex,
  zeroAddress
} from "viem"
import { entryPoint09Abi } from "viem/account-abstraction"
import { getAlchemyRpcUrl } from "../../../scripts/lib/alchemyRpc"
import deployments from "../../contracts/wallet/deployments/addresses.json"
import policy from "../config/chains.policy.json"
import { encodeSliceWalletRootValidatorData } from "../src/protocol/accountPrediction"
import {
  buildRecoveryPermissionInitConfig,
  createSliceWalletRecoveryKeyGuardians,
  predictSliceWalletKernelAccountAddress
} from "../src/protocol/index"
import {
  kernelFactoryAbi,
  kernelModuleType,
  kernelStakerAbi
} from "../src/protocol/kernel"
import {
  hasAdmittedSliceStaker,
  minimumSliceStakerUnstakeDelaySec
} from "./lib/chainAdmission"
import { installSanitizedScriptFailureHandlers } from "./lib/scriptFailure"

installSanitizedScriptFailureHandlers()

const entryPointNonceAbi = [
  {
    inputs: [
      { name: "sender", type: "address" },
      { name: "key", type: "uint192" }
    ],
    name: "getNonce",
    outputs: [{ name: "nonce", type: "uint256" }],
    stateMutability: "view",
    type: "function"
  }
] as const

const rip7212Precompile = "0x0000000000000000000000000000000000000100" as const
const successfulP256Result = padHex("0x1", { size: 32 })

// Solady's Wycheproof-derived valid vector. Both fallback verifier contracts and
// the RIP-7212 precompile accept the same raw 160-byte input.
const p256CanaryInput = concatHex([
  "0x532eaabd9574880dbf76b9b8cc00832c20a6ec113d682299550d7a6e0f345e25",
  padHex("0x5", { size: 32 }),
  padHex("0x1", { size: 32 }),
  "0x4a03ef9f92eb268cafa601072489a56380fa0dc43171d7712813b3a19a1eb5e5",
  "0x3e213e28a608ce9a2f4a17fd830c6654018a79b3e0263d91a8ba90622df6f2f0"
])
const invalidP256CanaryInput = concatHex([
  p256CanaryInput.slice(0, -2) as Hex,
  p256CanaryInput.endsWith("00") ? "0x01" : "0x00"
])

const requestedChainId = Number(process.argv[2] ?? 8453)
if (!Number.isSafeInteger(requestedChainId) || requestedChainId <= 0) {
  throw new Error("Pass a positive integer wallet chain id.")
}

const chainKey = String(requestedChainId) as keyof typeof deployments.chains
const deployment = deployments.chains[chainKey]
if (deployment === undefined || deployment.chainId !== requestedChainId) {
  throw new Error(
    `No Slice Wallet deployment facts exist for ${requestedChainId}.`
  )
}
const chainPolicy = policy.chains[chainKey]
if (chainPolicy === undefined) {
  throw new Error(
    `No Slice Wallet security policy exists for ${requestedChainId}.`
  )
}

if (
  !deployments.supportedChainIds.includes(
    requestedChainId as (typeof deployments.supportedChainIds)[number]
  )
) {
  throw new Error(`No verification RPC is configured for ${requestedChainId}.`)
}
const alchemyId = process.env.SLICEGLOBAL_INTERNAL_ALCHEMY_ID
if (alchemyId === undefined || alchemyId.length === 0) {
  throw new Error("SLICEGLOBAL_INTERNAL_ALCHEMY_ID is required.")
}
const rpcUrl = getAlchemyRpcUrl(requestedChainId, alchemyId)

const client = createPublicClient({ transport: http(rpcUrl) })
const failures: string[] = []
const assert = (condition: boolean, message: string) => {
  if (!condition) failures.push(message)
}

const liveChainId = await client.getChainId()
assert(
  liveChainId === requestedChainId,
  `RPC returned chain ${liveChainId}, expected ${requestedChainId}.`
)
const verifiedAtBlock = await client.getBlockNumber()

const observedRuntimeCodeHashes: Record<string, Hex | null> = {}
for (const [name, contract] of Object.entries(deployments.contracts)) {
  const code =
    contract.address === null
      ? undefined
      : await client.getCode({ address: getAddress(contract.address) })
  const observedHash =
    code === undefined || code === "0x" ? null : keccak256(code)
  observedRuntimeCodeHashes[name] = observedHash
  const recordedHash: string | null | undefined =
    deployment.runtimeCodeHashes[
      name as keyof typeof deployment.runtimeCodeHashes
    ]
  assert(
    recordedHash !== undefined,
    `${name} has no runtime entry in chain ${requestedChainId}'s facts.`
  )
  // A contract the facts record no runtime for grants nothing on this chain,
  // whatever anyone deploys at its address (CREATE2 is permissionless): only
  // recorded runtimes must match the chain.
  assert(
    recordedHash === null || observedHash === recordedHash,
    `${name} runtime hash is ${observedHash ?? "missing"}; the chain facts record ${recordedHash}.`
  )
}

assert(
  deployments.contracts.entryPoint.version === "0.9",
  "The admitted EntryPoint version must be 0.9."
)
await client.readContract({
  abi: entryPointNonceAbi,
  address: getAddress(deployments.contracts.entryPoint.address),
  args: [zeroAddress, 0n],
  functionName: "getNonce"
})

const predictionCredential = {
  credentialIdHash:
    "0x0102030400000000000000000000000000000000000000000000000000000000" as const,
  publicKey: `0x04${"01".repeat(32)}${"02".repeat(32)}` as const
}
const predictionRecoveryGuardians = createSliceWalletRecoveryKeyGuardians(
  "0x1111111111111111111111111111111111111111"
)
const predictionNonce = 0n
const predictionRecovery = await buildRecoveryPermissionInitConfig({
  recoveryGuardians: predictionRecoveryGuardians
})
const predictionPackages = [
  {
    internalData: "0x" as const,
    module: getAddress(deployments.contracts.webAuthnRootValidator.address),
    moduleData: encodeSliceWalletRootValidatorData(predictionCredential),
    moduleType: kernelModuleType.validator
  },
  ...predictionRecovery.initConfig
]
const predictedAccount = await predictSliceWalletKernelAccountAddress({
  chainId: requestedChainId,
  credential: predictionCredential,
  index: predictionNonce,
  recoveryGuardians: predictionRecoveryGuardians
})
if (observedRuntimeCodeHashes.kernelFactory !== null) {
  const factoryAccount = await client.readContract({
    abi: kernelFactoryAbi,
    address: getAddress(deployments.contracts.kernelFactory.address),
    args: [predictionPackages, predictionNonce],
    functionName: "getAddress"
  })
  assert(
    isAddressEqual(factoryAccount, predictedAccount),
    `KernelFactory predicted ${factoryAccount}, but the SDK predicted ${predictedAccount}.`
  )
}

// Slice's Staker: Kernel's Staker (vendored in the contracts project, whose
// forge tests pin the recorded init-code hash to its build and this owner) at
// the CREATE2 address that hash and the salt fix, owned by Slice's multisig,
// with KernelFactory approved and a stake bundlers accept.
const stakerFacts = deployments.contracts.sliceStaker
const stakerRequirement = {
  ...chainPolicy.sliceStaker,
  owner: stakerFacts.owner
}
const observedSliceStaker = {
  kernelFactoryApproved: false,
  owner: null as Address | null,
  stakeWei: "0",
  unstakeDelaySec: 0
}
assert(
  stakerFacts.salt === keccak256(stringToHex("slice.kernel.staker.v1")),
  'The Slice Staker salt is not keccak256("slice.kernel.staker.v1").'
)
if (stakerFacts.owner === null) {
  failures.push(
    "No Slice Staker owner is recorded: deploy Slice's multisig, then its Staker."
  )
} else if (stakerFacts.initCodeHash === null) {
  failures.push("No Slice Staker init-code hash is recorded.")
} else {
  const staker = getContractAddress({
    bytecodeHash: stakerFacts.initCodeHash as Hex,
    from: getAddress(deployments.kernelRelease.create2Factory),
    opcode: "CREATE2",
    salt: stakerFacts.salt as Hex
  })
  assert(
    stakerFacts.address !== null &&
      isAddressEqual(getAddress(stakerFacts.address), staker),
    `The Slice Staker facts do not derive ${staker} from its init-code hash and salt.`
  )
  if (observedRuntimeCodeHashes.sliceStaker !== null) {
    const [owner, kernelFactoryApproved, depositInfo] = await Promise.all([
      client.readContract({
        abi: kernelStakerAbi,
        address: staker,
        functionName: "owner"
      }),
      client.readContract({
        abi: kernelStakerAbi,
        address: staker,
        args: [getAddress(deployments.contracts.kernelFactory.address)],
        functionName: "approved"
      }),
      client.readContract({
        abi: entryPoint09Abi,
        address: getAddress(deployments.contracts.entryPoint.address),
        args: [staker],
        functionName: "getDepositInfo"
      })
    ])
    Object.assign(observedSliceStaker, {
      kernelFactoryApproved,
      owner,
      stakeWei: depositInfo.stake.toString(),
      unstakeDelaySec: depositInfo.unstakeDelaySec
    })
    assert(
      depositInfo.staked && depositInfo.withdrawTime === 0,
      "The Slice Staker's stake is unlocked or withdrawn."
    )
  }
  assert(
    hasAdmittedSliceStaker(
      { ...deployment, sliceStaker: observedSliceStaker },
      stakerRequirement
    ),
    `The Slice Staker must be owned by ${stakerFacts.owner}, approve KernelFactory and stake at least ${stakerRequirement.minimumStakeWei} wei for at least ${Math.max(stakerRequirement.minimumUnstakeDelaySec, minimumSliceStakerUnstakeDelaySec)}s.`
  )
  assert(
    JSON.stringify(observedSliceStaker) ===
      JSON.stringify({
        kernelFactoryApproved: deployment.sliceStaker.kernelFactoryApproved,
        owner:
          deployment.sliceStaker.owner === null
            ? null
            : getAddress(deployment.sliceStaker.owner),
        stakeWei: deployment.sliceStaker.stakeWei,
        unstakeDelaySec: deployment.sliceStaker.unstakeDelaySec
      }),
    "The Slice Staker facts do not match its live owner, approval and stake."
  )
}

const callP256Verifier = async (
  address: Address,
  input: Hex = p256CanaryInput
) => (await client.call({ data: input, to: address })).data

const isSuccessfulP256Result = (result: Hex | undefined) =>
  result === successfulP256Result

const isRejectedP256Result = (result: Hex | undefined) =>
  result === undefined || /^0x0*$/.test(result)

const rip7212Available =
  isSuccessfulP256Result(await callP256Verifier(rip7212Precompile)) &&
  isRejectedP256Result(
    await callP256Verifier(rip7212Precompile, invalidP256CanaryInput)
  )
const daimoVerifierPassed =
  isSuccessfulP256Result(
    await callP256Verifier(
      getAddress(deployments.contracts.p256Verifier.address)
    )
  ) &&
  isRejectedP256Result(
    await callP256Verifier(
      getAddress(deployments.contracts.p256Verifier.address),
      invalidP256CanaryInput
    )
  )
const soladyVerifierPassed =
  isSuccessfulP256Result(
    await callP256Verifier(
      getAddress(deployments.contracts.soladyP256Verifier.address)
    )
  ) &&
  isRejectedP256Result(
    await callP256Verifier(
      getAddress(deployments.contracts.soladyP256Verifier.address),
      invalidP256CanaryInput
    )
  )
const p256CanaryPassed =
  daimoVerifierPassed &&
  soladyVerifierPassed &&
  (!deployment.verification.rip7212Available || rip7212Available)

assert(
  deployment.verification.rip7212Available === rip7212Available,
  "RIP-7212 deployment facts do not match the empirical precompile probe."
)
assert(
  p256CanaryPassed,
  "A required P-256 verification path rejected the canary."
)
assert(
  deployment.verification.p256CanaryPassed === p256CanaryPassed,
  "P-256 canary deployment facts do not match live verification."
)

const recordedBlock = deployment.verification.verifiedAtBlock as number | null
assert(
  recordedBlock !== null,
  "verifiedAtBlock must be recorded before admission."
)
assert(
  recordedBlock === null ||
    (Number.isSafeInteger(recordedBlock) &&
      recordedBlock > 0 &&
      BigInt(recordedBlock) <= verifiedAtBlock),
  "verifiedAtBlock is invalid or ahead of the verification RPC."
)
assert(
  (deployment.status as string) === "admitted",
  "The deployment status must be admitted before the SDK exposes this chain."
)

console.log(
  JSON.stringify(
    {
      chainId: requestedChainId,
      observedRuntimeCodeHashes,
      sliceStaker: observedSliceStaker,
      verification: {
        kernelReleaseCommit: deployment.verification.kernelReleaseCommit,
        p256CanaryPassed,
        rip7212Available,
        verifiedAtBlock: Number(verifiedAtBlock)
      }
    },
    null,
    2
  )
)

if (failures.length > 0) {
  throw new Error(
    `Slice Wallet chain ${requestedChainId} is not admissible:\n- ${failures.join("\n- ")}`
  )
}

console.log(
  `Slice Wallet chain ${requestedChainId} passed admission verification.`
)
