// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";
import {Erc6492BootstrapFactory} from "../src/factories/Erc6492BootstrapFactory.sol";
import {AuthorizationRevocationRegistry} from "../src/registries/AuthorizationRevocationRegistry.sol";
import {SlicerRegistryPolicy} from "../src/policies/SlicerRegistryPolicy.sol";
import {TimelockPolicy} from "../src/policies/TimelockPolicy.sol";
import {WeightedP256Signer} from "../src/signers/WeightedP256Signer.sol";
import {DenySignaturePolicy} from "../src/policies/DenySignaturePolicy.sol";
import {DeployDelegationVerifierScript} from "./DeployDelegationVerifier.s.sol";

/// @notice Idempotently deploys the wallet contracts Slice builds from source,
/// selected by `SLICE_WALLET_DEPLOYMENT_MASK` at their canonical CREATE2
/// addresses. The repository deployment command sets the mask to contracts
/// missing on the target chain, then verifies and records the resulting runtime
/// bytecode. The ZeroDev modules the wallets use are ZeroDev's own deployments
/// (`deployments/zerodev-modules.json`), never deployed here.
contract DeploySliceWalletContractsScript is Script {
    uint256 private constant AUTHORIZATION_REGISTRY = 1 << 0;
    uint256 private constant SLICER_REGISTRY_POLICY = 1 << 1;
    uint256 private constant TIMELOCK_POLICY = 1 << 2;
    uint256 private constant WEIGHTED_P256_SIGNER = 1 << 3;
    uint256 private constant ERC6492_BOOTSTRAP_FACTORY = 1 << 4;
    uint256 private constant DELEGATION_VERIFIER = 1 << 5;
    uint256 private constant DENY_SIGNATURE_POLICY = 1 << 6;
    uint256 private constant ALL_CONTRACTS = (1 << 7) - 1;

    bytes32 private constant AUTHORIZATION_REGISTRY_SALT =
        keccak256("slice.kernel.authorization-revocation-registry.v1");
    bytes32 private constant SLICER_REGISTRY_POLICY_SALT = keccak256("slice.kernel.slicer-registry-policy.v1");
    bytes32 private constant TIMELOCK_POLICY_SALT = keccak256("slice.kernel.timelock-policy.v1");
    bytes32 private constant WEIGHTED_P256_SIGNER_SALT = keccak256("slice.kernel.weighted-p256-signer.v1");
    bytes32 private constant ERC6492_BOOTSTRAP_FACTORY_SALT = keccak256("slice.kernel.erc6492-bootstrap-factory.v1");
    bytes32 private constant DENY_SIGNATURE_POLICY_SALT = keccak256("slice.kernel.deny-signature-policy.v1");

    function run() external returns (address[7] memory deployed) {
        uint256 deploymentMask = vm.envOr("SLICE_WALLET_DEPLOYMENT_MASK", ALL_CONTRACTS);
        require(deploymentMask <= ALL_CONTRACTS, "Invalid Slice wallet deployment mask");

        if (deploymentMask & AUTHORIZATION_REGISTRY != 0) deployed[0] = _deployAuthorizationRegistry();
        if (deploymentMask & SLICER_REGISTRY_POLICY != 0) deployed[1] = _deploySlicerRegistryPolicy();
        if (deploymentMask & TIMELOCK_POLICY != 0) deployed[2] = _deployTimelockPolicy();
        if (deploymentMask & WEIGHTED_P256_SIGNER != 0) deployed[3] = _deployWeightedP256Signer();
        if (deploymentMask & ERC6492_BOOTSTRAP_FACTORY != 0) deployed[4] = _deployErc6492BootstrapFactory();
        if (deploymentMask & DELEGATION_VERIFIER != 0) deployed[5] = (new DeployDelegationVerifierScript()).run();
        if (deploymentMask & DENY_SIGNATURE_POLICY != 0) deployed[6] = _deployDenySignaturePolicy();
    }

    function _deployAuthorizationRegistry() private returns (address) {
        return _deployCreate2(
            AUTHORIZATION_REGISTRY_SALT,
            type(AuthorizationRevocationRegistry).creationCode,
            "AuthorizationRevocationRegistry"
        );
    }

    function _deploySlicerRegistryPolicy() private returns (address) {
        return
            _deployCreate2(SLICER_REGISTRY_POLICY_SALT, type(SlicerRegistryPolicy).creationCode, "SlicerRegistryPolicy");
    }

    function _deployTimelockPolicy() private returns (address) {
        return _deployCreate2(TIMELOCK_POLICY_SALT, type(TimelockPolicy).creationCode, "TimelockPolicy");
    }

    function _deployWeightedP256Signer() private returns (address) {
        return _deployCreate2(WEIGHTED_P256_SIGNER_SALT, type(WeightedP256Signer).creationCode, "WeightedP256Signer");
    }

    function _deployErc6492BootstrapFactory() private returns (address) {
        return _deployCreate2(
            ERC6492_BOOTSTRAP_FACTORY_SALT, type(Erc6492BootstrapFactory).creationCode, "Erc6492BootstrapFactory"
        );
    }

    function _deployDenySignaturePolicy() private returns (address) {
        return _deployCreate2(DENY_SIGNATURE_POLICY_SALT, type(DenySignaturePolicy).creationCode, "DenySignaturePolicy");
    }

    /// @dev Sends `salt` and `initCode` to the canonical CREATE2 deployer itself, unless the contract is already
    ///      there. Forge routes a salted `new` through that deployer on most chains but not on every one: on OP Mainnet
    ///      Forge 1.9.0 creates from the sender, which lands elsewhere.
    function _deployCreate2(bytes32 salt, bytes memory initCode, string memory name)
        private
        returns (address deployed)
    {
        deployed = vm.computeCreate2Address(salt, keccak256(initCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(salt, initCode));
        require(success && deployed.code.length > 0, string.concat(name, " CREATE2 deployment failed"));
    }
}
