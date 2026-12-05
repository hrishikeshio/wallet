// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {Erc6492BootstrapFactory} from "../src/factories/Erc6492BootstrapFactory.sol";
import {AuthorizationRevocationRegistry} from "../src/registries/AuthorizationRevocationRegistry.sol";
import {SlicerRegistryHook} from "../src/hooks/SlicerRegistryHook.sol";
import {TimelockPolicy} from "../src/policies/TimelockPolicy.sol";
import {DenySignaturePolicy} from "../src/policies/DenySignaturePolicy.sol";
import {WeightedValidator} from "../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../src/signers/WeightedSigner.sol";
import {DomainSignaturePolicy} from "../src/policies/DomainSignaturePolicy.sol";
import {GrantSignaturePolicy} from "../src/policies/GrantSignaturePolicy.sol";
import {SpendingLimitHook} from "../src/hooks/SpendingLimitHook.sol";
import {ParentExecutor} from "../src/executors/ParentExecutor.sol";
import {ScopedCallPolicy} from "../src/policies/ScopedCallPolicy.sol";
import {GasPolicy} from "../src/policies/GasPolicy.sol";
import {CosignedSessionSigner} from "../src/signers/CosignedSessionSigner.sol";
import {P256KeyVerifier} from "../src/verifiers/P256KeyVerifier.sol";
import {CompositeKeyVerifier} from "../src/verifiers/CompositeKeyVerifier.sol";
import {DeployDelegationVerifierScript} from "./DeployDelegationVerifier.s.sol";
import {DeployLeanSphincsVerifierScript} from "./DeployLeanSphincsVerifier.s.sol";

/// @notice Idempotently deploys the wallet contracts Slice builds from source,
/// selected by `SLICE_WALLET_DEPLOYMENT_MASK` at their canonical CREATE2
/// addresses. The repository deployment command sets the mask to contracts
/// missing on the target chain, then verifies and records the resulting runtime
/// bytecode. The ZeroDev modules the wallets use are ZeroDev's own deployments
/// (`deployments/zerodev-modules.json`), never deployed here.
contract DeploySliceWalletContractsScript is CanonicalCreate2Script {
    uint256 private constant AUTHORIZATION_REGISTRY = 1 << 0;
    uint256 private constant SLICER_REGISTRY_HOOK = 1 << 1;
    uint256 private constant TIMELOCK_POLICY = 1 << 2;
    uint256 private constant ERC6492_BOOTSTRAP_FACTORY = 1 << 3;
    uint256 private constant DELEGATION_VERIFIER = 1 << 4;
    uint256 private constant DENY_SIGNATURE_POLICY = 1 << 5;
    uint256 private constant WEIGHTED_VALIDATOR = 1 << 6;
    uint256 private constant WEIGHTED_SIGNER = 1 << 7;
    uint256 private constant DOMAIN_SIGNATURE_POLICY = 1 << 8;
    uint256 private constant SPENDING_LIMIT_HOOK = 1 << 9;
    uint256 private constant PARENT_EXECUTOR = 1 << 10;
    uint256 private constant SCOPED_CALL_POLICY = 1 << 11;
    uint256 private constant GAS_POLICY = 1 << 12;
    uint256 private constant COSIGNED_SESSION_SIGNER = 1 << 13;
    uint256 private constant GRANT_SIGNATURE_POLICY = 1 << 14;
    uint256 private constant P256_KEY_VERIFIER = 1 << 15;
    uint256 private constant LEAN_SPHINCS_VERIFIER = 1 << 16;
    uint256 private constant COMPOSITE_KEY_VERIFIER = 1 << 17;
    uint256 private constant ALL_CONTRACTS = (1 << 18) - 1;

    bytes32 private constant AUTHORIZATION_REGISTRY_SALT =
        keccak256("slice.kernel.authorization-revocation-registry.v1");
    bytes32 private constant SLICER_REGISTRY_HOOK_SALT = keccak256("slice.kernel.slicer-registry-hook.v1");
    bytes32 private constant TIMELOCK_POLICY_SALT = keccak256("slice.kernel.timelock-policy.v1");
    bytes32 private constant ERC6492_BOOTSTRAP_FACTORY_SALT = keccak256("slice.kernel.erc6492-bootstrap-factory.v1");
    bytes32 private constant DENY_SIGNATURE_POLICY_SALT = keccak256("slice.kernel.deny-signature-policy.v1");
    bytes32 private constant WEIGHTED_VALIDATOR_SALT = keccak256("slice.kernel.weighted-validator.v1");
    bytes32 private constant WEIGHTED_SIGNER_SALT = keccak256("slice.kernel.weighted-signer.v1");
    bytes32 private constant DOMAIN_SIGNATURE_POLICY_SALT = keccak256("slice.kernel.domain-signature-policy.v1");
    bytes32 private constant SPENDING_LIMIT_HOOK_SALT = keccak256("slice.kernel.spending-limit-hook.v1");
    bytes32 private constant PARENT_EXECUTOR_SALT = keccak256("slice.kernel.parent-executor.v1");
    bytes32 private constant SCOPED_CALL_POLICY_SALT = keccak256("slice.kernel.scoped-call-policy.v1");
    bytes32 private constant GAS_POLICY_SALT = keccak256("slice.kernel.gas-policy.v1");
    bytes32 private constant COSIGNED_SESSION_SIGNER_SALT = keccak256("slice.kernel.cosigned-session-signer.v1");
    bytes32 private constant GRANT_SIGNATURE_POLICY_SALT = keccak256("slice.kernel.grant-signature-policy.v1");
    bytes32 private constant P256_KEY_VERIFIER_SALT = keccak256("slice.kernel.p256-key-verifier.v1");
    bytes32 private constant COMPOSITE_KEY_VERIFIER_SALT = keccak256("slice.kernel.composite-key-verifier.v1");

    function run() external returns (address[18] memory deployed) {
        uint256 deploymentMask = vm.envOr("SLICE_WALLET_DEPLOYMENT_MASK", ALL_CONTRACTS);
        require(deploymentMask <= ALL_CONTRACTS, "Invalid Slice wallet deployment mask");

        if (deploymentMask & AUTHORIZATION_REGISTRY != 0) deployed[0] = _deployAuthorizationRegistry();
        if (deploymentMask & SLICER_REGISTRY_HOOK != 0) deployed[1] = _deploySlicerRegistryHook();
        if (deploymentMask & TIMELOCK_POLICY != 0) deployed[2] = _deployTimelockPolicy();
        if (deploymentMask & ERC6492_BOOTSTRAP_FACTORY != 0) deployed[3] = _deployErc6492BootstrapFactory();
        if (deploymentMask & DELEGATION_VERIFIER != 0) deployed[4] = (new DeployDelegationVerifierScript()).run();
        if (deploymentMask & DENY_SIGNATURE_POLICY != 0) deployed[5] = _deployDenySignaturePolicy();
        if (deploymentMask & WEIGHTED_VALIDATOR != 0) {
            deployed[6] =
                _deployCreate2(WEIGHTED_VALIDATOR_SALT, type(WeightedValidator).creationCode, "WeightedValidator");
        }
        if (deploymentMask & WEIGHTED_SIGNER != 0) {
            deployed[7] = _deployCreate2(WEIGHTED_SIGNER_SALT, type(WeightedSigner).creationCode, "WeightedSigner");
        }
        if (deploymentMask & DOMAIN_SIGNATURE_POLICY != 0) {
            deployed[8] = _deployCreate2(
                DOMAIN_SIGNATURE_POLICY_SALT, type(DomainSignaturePolicy).creationCode, "DomainSignaturePolicy"
            );
        }
        if (deploymentMask & SPENDING_LIMIT_HOOK != 0) {
            deployed[9] =
                _deployCreate2(SPENDING_LIMIT_HOOK_SALT, type(SpendingLimitHook).creationCode, "SpendingLimitHook");
        }
        if (deploymentMask & PARENT_EXECUTOR != 0) {
            deployed[10] = _deployCreate2(PARENT_EXECUTOR_SALT, type(ParentExecutor).creationCode, "ParentExecutor");
        }
        if (deploymentMask & SCOPED_CALL_POLICY != 0) {
            deployed[11] =
                _deployCreate2(SCOPED_CALL_POLICY_SALT, type(ScopedCallPolicy).creationCode, "ScopedCallPolicy");
        }
        if (deploymentMask & GAS_POLICY != 0) {
            deployed[12] = _deployCreate2(GAS_POLICY_SALT, type(GasPolicy).creationCode, "GasPolicy");
        }
        if (deploymentMask & COSIGNED_SESSION_SIGNER != 0) {
            deployed[13] = _deployCreate2(
                COSIGNED_SESSION_SIGNER_SALT, type(CosignedSessionSigner).creationCode, "CosignedSessionSigner"
            );
        }
        if (deploymentMask & GRANT_SIGNATURE_POLICY != 0) {
            deployed[14] = _deployCreate2(
                GRANT_SIGNATURE_POLICY_SALT, type(GrantSignaturePolicy).creationCode, "GrantSignaturePolicy"
            );
        }
        if (deploymentMask & P256_KEY_VERIFIER != 0) {
            deployed[15] = _deployCreate2(P256_KEY_VERIFIER_SALT, type(P256KeyVerifier).creationCode, "P256KeyVerifier");
        }
        if (deploymentMask & LEAN_SPHINCS_VERIFIER != 0) deployed[16] = (new DeployLeanSphincsVerifierScript()).run();
        if (deploymentMask & COMPOSITE_KEY_VERIFIER != 0) {
            deployed[17] = _deployCreate2(
                COMPOSITE_KEY_VERIFIER_SALT, type(CompositeKeyVerifier).creationCode, "CompositeKeyVerifier"
            );
        }
    }

    function _deployAuthorizationRegistry() private returns (address) {
        return _deployCreate2(
            AUTHORIZATION_REGISTRY_SALT,
            type(AuthorizationRevocationRegistry).creationCode,
            "AuthorizationRevocationRegistry"
        );
    }

    function _deploySlicerRegistryHook() private returns (address) {
        return _deployCreate2(SLICER_REGISTRY_HOOK_SALT, type(SlicerRegistryHook).creationCode, "SlicerRegistryHook");
    }

    function _deployTimelockPolicy() private returns (address) {
        return _deployCreate2(TIMELOCK_POLICY_SALT, type(TimelockPolicy).creationCode, "TimelockPolicy");
    }

    function _deployErc6492BootstrapFactory() private returns (address) {
        return _deployCreate2(
            ERC6492_BOOTSTRAP_FACTORY_SALT, type(Erc6492BootstrapFactory).creationCode, "Erc6492BootstrapFactory"
        );
    }

    function _deployDenySignaturePolicy() private returns (address) {
        return _deployCreate2(DENY_SIGNATURE_POLICY_SALT, type(DenySignaturePolicy).creationCode, "DenySignaturePolicy");
    }
}
