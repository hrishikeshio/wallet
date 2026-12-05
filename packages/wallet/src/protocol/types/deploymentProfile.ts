import type { Address, Hex } from "viem"
import type { SliceWalletContractDeployments } from "./chains"

export type SliceWalletDeploymentProfileId = "slice-kernel-v4-ep09-r1"

export type SliceWalletDeploymentProfile = {
  /**
   * The addresses an account created under this profile depends on, written
   * out: the contracts its address derives from (factory, implementation,
   * root), the verifiers its owners' ids name (an owner's composite key's,
   * and its members'), and recovery's modules. A
   * released profile's never change, so every account it created can be
   * found and used after later deployments.
   */
  readonly addresses: {
    readonly compositeKeyVerifier: Address
    readonly factory: Address
    readonly implementation: Address
    readonly leanSphincsVerifier: Address
    readonly p256KeyVerifier: Address
    readonly rootValidator: Address
    readonly scopedCallPolicy: Address
    readonly timelockPolicy: Address
    readonly weightedSigner: Address
  }
  readonly contractKeys: {
    readonly erc6492BootstrapFactory: keyof Pick<
      SliceWalletContractDeployments,
      "erc6492BootstrapFactory"
    >
    readonly entryPoint: keyof Pick<
      SliceWalletContractDeployments,
      "entryPoint"
    >
    readonly factory: keyof Pick<
      SliceWalletContractDeployments,
      "kernelFactory"
    >
    readonly implementation: keyof Pick<
      SliceWalletContractDeployments,
      "kernelImplementation"
    >
    readonly rootValidator: keyof Pick<
      SliceWalletContractDeployments,
      "weightedValidator"
    >
    readonly staker: keyof Pick<SliceWalletContractDeployments, "sliceStaker">
  }
  readonly entryPointVersion: "0.9"
  readonly id: SliceWalletDeploymentProfileId
  readonly kernelVersion: "0.4.0"
  readonly proxyRuntimeCodeHash: Hex
}
