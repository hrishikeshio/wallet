// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";
import {Erc6492BootstrapFactory} from "../src/factories/Erc6492BootstrapFactory.sol";
import {AccountChangeLog} from "../src/registries/AccountChangeLog.sol";
import {AuthorizationRevocationRegistry} from "../src/registries/AuthorizationRevocationRegistry.sol";
import {SlicerRegistryPolicy} from "../src/policies/SlicerRegistryPolicy.sol";
import {TimelockPolicy} from "../src/policies/TimelockPolicy.sol";
import {WeightedP256Signer} from "../src/signers/WeightedP256Signer.sol";
import {WeightedECDSASigner} from "../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {WebAuthnSigner} from "../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WebAuthnValidator} from "../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {SudoPolicy} from "../src/kernel-7579-plugins/src/policies/SudoPolicy.sol";
import {CallPolicy} from "../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {RateLimitPolicy} from "../src/kernel-7579-plugins-v3/policies/ratelimit/src/RateLimitPolicy.sol";
import {SignaturePolicy} from "../src/kernel-7579-plugins-v3/policies/signature-caller/src/SignaturePolicy.sol";
import {TimestampPolicy} from "../src/kernel-7579-plugins-v3/policies/timestamp/src/TimestampPolicy.sol";
import {DeployDelegationVerifierScript} from "./DeployDelegationVerifier.s.sol";

/// @notice Idempotently deploys the wallet contracts Slice builds from source,
/// its own and the vendored ZeroDev modules, selected by
/// `SLICE_WALLET_DEPLOYMENT_MASK` at their canonical CREATE2 addresses. The
/// repository deployment command sets the mask to contracts missing on the
/// target chain, then verifies and records the resulting runtime bytecode.
contract DeploySliceWalletContractsScript is Script {
    uint256 private constant AUTHORIZATION_REGISTRY = 1 << 0;
    uint256 private constant SLICER_REGISTRY_POLICY = 1 << 1;
    uint256 private constant TIMELOCK_POLICY = 1 << 2;
    uint256 private constant WEIGHTED_P256_SIGNER = 1 << 3;
    uint256 private constant ERC6492_BOOTSTRAP_FACTORY = 1 << 4;
    uint256 private constant DELEGATION_VERIFIER = 1 << 5;
    uint256 private constant WEIGHTED_ECDSA_SIGNER = 1 << 6;
    uint256 private constant WEBAUTHN_VALIDATOR = 1 << 7;
    uint256 private constant WEBAUTHN_SIGNER = 1 << 8;
    uint256 private constant SUDO_POLICY = 1 << 9;
    uint256 private constant CALL_POLICY = 1 << 10;
    uint256 private constant TIMESTAMP_POLICY = 1 << 11;
    uint256 private constant RATE_LIMIT_POLICY = 1 << 12;
    uint256 private constant ACCOUNT_CHANGE_LOG = 1 << 13;
    uint256 private constant SIGNATURE_CALLER_POLICY = 1 << 14;
    uint256 private constant ALL_CONTRACTS = (1 << 15) - 1;

    bytes32 private constant AUTHORIZATION_REGISTRY_SALT =
        keccak256("slice.kernel.authorization-revocation-registry.v1");
    bytes32 private constant SLICER_REGISTRY_POLICY_SALT = keccak256("slice.kernel.slicer-registry-policy.v1");
    bytes32 private constant TIMELOCK_POLICY_SALT = keccak256("slice.kernel.timelock-policy.v1");
    bytes32 private constant WEIGHTED_P256_SIGNER_SALT = keccak256("slice.kernel.weighted-p256-signer.v1");
    bytes32 private constant ERC6492_BOOTSTRAP_FACTORY_SALT = keccak256("slice.kernel.erc6492-bootstrap-factory.v1");
    bytes32 private constant WEIGHTED_ECDSA_SIGNER_SALT = keccak256("slice.kernel.weighted-ecdsa-signer.v1");
    bytes32 private constant WEBAUTHN_VALIDATOR_SALT = keccak256("slice.kernel.webauthn-validator.v1");
    bytes32 private constant WEBAUTHN_SIGNER_SALT = keccak256("slice.kernel.webauthn-signer.v1");
    bytes32 private constant SUDO_POLICY_SALT = keccak256("slice.kernel.sudo-policy.v1");
    bytes32 private constant CALL_POLICY_SALT = keccak256("slice.kernel.call-policy.v1");
    bytes32 private constant TIMESTAMP_POLICY_SALT = keccak256("slice.kernel.timestamp-policy.v1");
    bytes32 private constant RATE_LIMIT_POLICY_SALT = keccak256("slice.kernel.rate-limit-policy.v1");
    bytes32 private constant ACCOUNT_CHANGE_LOG_SALT = keccak256("slice.kernel.account-change-log.v1");
    bytes32 private constant SIGNATURE_CALLER_POLICY_SALT = keccak256("slice.kernel.signature-caller-policy.v1");

    function run() external returns (address[15] memory deployed) {
        uint256 deploymentMask = vm.envOr("SLICE_WALLET_DEPLOYMENT_MASK", ALL_CONTRACTS);
        require(deploymentMask <= ALL_CONTRACTS, "Invalid Slice wallet deployment mask");

        if (deploymentMask & AUTHORIZATION_REGISTRY != 0) deployed[0] = _deployAuthorizationRegistry();
        if (deploymentMask & SLICER_REGISTRY_POLICY != 0) deployed[1] = _deploySlicerRegistryPolicy();
        if (deploymentMask & TIMELOCK_POLICY != 0) deployed[2] = _deployTimelockPolicy();
        if (deploymentMask & WEIGHTED_P256_SIGNER != 0) deployed[3] = _deployWeightedP256Signer();
        if (deploymentMask & ERC6492_BOOTSTRAP_FACTORY != 0) deployed[4] = _deployErc6492BootstrapFactory();
        if (deploymentMask & DELEGATION_VERIFIER != 0) deployed[5] = (new DeployDelegationVerifierScript()).run();
        if (deploymentMask & WEIGHTED_ECDSA_SIGNER != 0) deployed[6] = _deployWeightedEcdsaSigner();
        if (deploymentMask & WEBAUTHN_VALIDATOR != 0) deployed[7] = _deployWebAuthnValidator();
        if (deploymentMask & WEBAUTHN_SIGNER != 0) deployed[8] = _deployWebAuthnSigner();
        if (deploymentMask & SUDO_POLICY != 0) deployed[9] = _deploySudoPolicy();
        if (deploymentMask & CALL_POLICY != 0) deployed[10] = _deployCallPolicy();
        if (deploymentMask & TIMESTAMP_POLICY != 0) deployed[11] = _deployTimestampPolicy();
        if (deploymentMask & RATE_LIMIT_POLICY != 0) deployed[12] = _deployRateLimitPolicy();
        if (deploymentMask & ACCOUNT_CHANGE_LOG != 0) deployed[13] = _deployAccountChangeLog();
        if (deploymentMask & SIGNATURE_CALLER_POLICY != 0) deployed[14] = _deploySignatureCallerPolicy();
    }

    function _deployAuthorizationRegistry() private returns (address deployed) {
        deployed = vm.computeCreate2Address(
            AUTHORIZATION_REGISTRY_SALT, keccak256(type(AuthorizationRevocationRegistry).creationCode)
        );
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new AuthorizationRevocationRegistry{salt: AUTHORIZATION_REGISTRY_SALT}());
        require(created == deployed, "AuthorizationRevocationRegistry deployed to unexpected address");
    }

    function _deploySlicerRegistryPolicy() private returns (address deployed) {
        deployed =
            vm.computeCreate2Address(SLICER_REGISTRY_POLICY_SALT, keccak256(type(SlicerRegistryPolicy).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new SlicerRegistryPolicy{salt: SLICER_REGISTRY_POLICY_SALT}());
        require(created == deployed, "SlicerRegistryPolicy deployed to unexpected address");
    }

    function _deployTimelockPolicy() private returns (address deployed) {
        deployed = vm.computeCreate2Address(TIMELOCK_POLICY_SALT, keccak256(type(TimelockPolicy).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new TimelockPolicy{salt: TIMELOCK_POLICY_SALT}());
        require(created == deployed, "TimelockPolicy deployed to unexpected address");
    }

    function _deployWeightedP256Signer() private returns (address deployed) {
        deployed = vm.computeCreate2Address(WEIGHTED_P256_SIGNER_SALT, keccak256(type(WeightedP256Signer).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new WeightedP256Signer{salt: WEIGHTED_P256_SIGNER_SALT}());
        require(created == deployed, "WeightedP256Signer deployed to unexpected address");
    }

    function _deployErc6492BootstrapFactory() private returns (address deployed) {
        deployed = vm.computeCreate2Address(
            ERC6492_BOOTSTRAP_FACTORY_SALT, keccak256(type(Erc6492BootstrapFactory).creationCode)
        );
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new Erc6492BootstrapFactory{salt: ERC6492_BOOTSTRAP_FACTORY_SALT}());
        require(created == deployed, "Erc6492BootstrapFactory deployed to unexpected address");
    }

    function _deployWeightedEcdsaSigner() private returns (address deployed) {
        deployed =
            vm.computeCreate2Address(WEIGHTED_ECDSA_SIGNER_SALT, keccak256(type(WeightedECDSASigner).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new WeightedECDSASigner{salt: WEIGHTED_ECDSA_SIGNER_SALT}());
        require(created == deployed, "WeightedECDSASigner deployed to unexpected address");
    }

    function _deployWebAuthnValidator() private returns (address deployed) {
        deployed = vm.computeCreate2Address(WEBAUTHN_VALIDATOR_SALT, keccak256(type(WebAuthnValidator).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new WebAuthnValidator{salt: WEBAUTHN_VALIDATOR_SALT}());
        require(created == deployed, "WebAuthnValidator deployed to unexpected address");
    }

    function _deployWebAuthnSigner() private returns (address deployed) {
        deployed = vm.computeCreate2Address(WEBAUTHN_SIGNER_SALT, keccak256(type(WebAuthnSigner).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new WebAuthnSigner{salt: WEBAUTHN_SIGNER_SALT}());
        require(created == deployed, "WebAuthnSigner deployed to unexpected address");
    }

    function _deploySudoPolicy() private returns (address deployed) {
        deployed = vm.computeCreate2Address(SUDO_POLICY_SALT, keccak256(type(SudoPolicy).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new SudoPolicy{salt: SUDO_POLICY_SALT}());
        require(created == deployed, "SudoPolicy deployed to unexpected address");
    }

    function _deployCallPolicy() private returns (address deployed) {
        deployed = vm.computeCreate2Address(CALL_POLICY_SALT, keccak256(type(CallPolicy).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new CallPolicy{salt: CALL_POLICY_SALT}());
        require(created == deployed, "CallPolicy deployed to unexpected address");
    }

    function _deployTimestampPolicy() private returns (address deployed) {
        deployed = vm.computeCreate2Address(TIMESTAMP_POLICY_SALT, keccak256(type(TimestampPolicy).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new TimestampPolicy{salt: TIMESTAMP_POLICY_SALT}());
        require(created == deployed, "TimestampPolicy deployed to unexpected address");
    }

    function _deployRateLimitPolicy() private returns (address deployed) {
        deployed = vm.computeCreate2Address(RATE_LIMIT_POLICY_SALT, keccak256(type(RateLimitPolicy).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new RateLimitPolicy{salt: RATE_LIMIT_POLICY_SALT}());
        require(created == deployed, "RateLimitPolicy deployed to unexpected address");
    }

    function _deployAccountChangeLog() private returns (address deployed) {
        deployed = vm.computeCreate2Address(ACCOUNT_CHANGE_LOG_SALT, keccak256(type(AccountChangeLog).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new AccountChangeLog{salt: ACCOUNT_CHANGE_LOG_SALT}());
        require(created == deployed, "AccountChangeLog deployed to unexpected address");
    }

    function _deploySignatureCallerPolicy() private returns (address deployed) {
        deployed = vm.computeCreate2Address(SIGNATURE_CALLER_POLICY_SALT, keccak256(type(SignaturePolicy).creationCode));
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        address created = address(new SignaturePolicy{salt: SIGNATURE_CALLER_POLICY_SALT}());
        require(created == deployed, "SignaturePolicy deployed to unexpected address");
    }
}
