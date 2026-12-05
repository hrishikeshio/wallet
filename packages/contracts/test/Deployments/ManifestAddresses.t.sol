// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Erc6492BootstrapFactory} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {AuthorizationRevocationRegistry} from "../../src/registries/AuthorizationRevocationRegistry.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {DomainSignaturePolicy} from "../../src/policies/DomainSignaturePolicy.sol";
import {GrantSignaturePolicy} from "../../src/policies/GrantSignaturePolicy.sol";
import {SlicerRegistryHook} from "../../src/hooks/SlicerRegistryHook.sol";
import {SpendingLimitHook} from "../../src/hooks/SpendingLimitHook.sol";
import {ParentExecutor} from "../../src/executors/ParentExecutor.sol";
import {ScopedCallPolicy} from "../../src/policies/ScopedCallPolicy.sol";
import {GasPolicy} from "../../src/policies/GasPolicy.sol";
import {CompositeKeyVerifier} from "../../src/verifiers/CompositeKeyVerifier.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {P256KeyVerifier} from "../../src/verifiers/P256KeyVerifier.sol";
import {COMPOSITE_KEY_VERIFIER_ADDRESS, P256_KEY_VERIFIER_ADDRESS} from "../utils/WeightedRootHarness.sol";
import {CosignedSessionSigner} from "../../src/signers/CosignedSessionSigner.sol";

/// @dev Every contract Slice builds from this project's source sits in `deployments/addresses.json`
///      at the CREATE2 address its compiled init code and salt give under the canonical deployer,
///      the address DeploySliceWalletContracts and the local seed deploy it to. Each ZeroDev module
///      sits at the address ZeroDev deployed it to: its pinned init code
///      (`deployments/zerodev-modules.json`) under the canonical deployer with salt zero.
contract ManifestAddressesTest is Test {
    string private deployments;

    function setUp() public {
        deployments = vm.readFile("deployments/addresses.json");
    }

    function testSliceModulesSitAtTheirManifestAddresses() public view {
        _assertManifest(
            "denySignaturePolicy", "slice.kernel.deny-signature-policy.v1", type(DenySignaturePolicy).creationCode
        );
        _assertManifest(
            "authorizationRevocationRegistry",
            "slice.kernel.authorization-revocation-registry.v1",
            type(AuthorizationRevocationRegistry).creationCode
        );
        _assertManifest(
            "slicerRegistryHook", "slice.kernel.slicer-registry-hook.v1", type(SlicerRegistryHook).creationCode
        );
        _assertManifest("timelockPolicy", "slice.kernel.timelock-policy.v1", type(TimelockPolicy).creationCode);
        _assertManifest(
            "erc6492BootstrapFactory",
            "slice.kernel.erc6492-bootstrap-factory.v1",
            type(Erc6492BootstrapFactory).creationCode
        );
        _assertManifest("weightedValidator", "slice.kernel.weighted-validator.v1", type(WeightedValidator).creationCode);
        _assertManifest("weightedSigner", "slice.kernel.weighted-signer.v1", type(WeightedSigner).creationCode);
        _assertManifest(
            "domainSignaturePolicy", "slice.kernel.domain-signature-policy.v1", type(DomainSignaturePolicy).creationCode
        );
        _assertManifest(
            "spendingLimitHook", "slice.kernel.spending-limit-hook.v1", type(SpendingLimitHook).creationCode
        );
        _assertManifest("parentExecutor", "slice.kernel.parent-executor.v1", type(ParentExecutor).creationCode);
        _assertManifest("scopedCallPolicy", "slice.kernel.scoped-call-policy.v1", type(ScopedCallPolicy).creationCode);
        _assertManifest("gasPolicy", "slice.kernel.gas-policy.v1", type(GasPolicy).creationCode);
        _assertManifest(
            "cosignedSessionSigner", "slice.kernel.cosigned-session-signer.v1", type(CosignedSessionSigner).creationCode
        );
        _assertManifest(
            "grantSignaturePolicy", "slice.kernel.grant-signature-policy.v1", type(GrantSignaturePolicy).creationCode
        );
        _assertManifest("p256KeyVerifier", "slice.kernel.p256-key-verifier.v1", type(P256KeyVerifier).creationCode);
        _assertManifest("leanSphincsVerifier", "leansphincs.verifier", type(LeanSphincsVerifier).creationCode);
        _assertManifest(
            "compositeKeyVerifier", "slice.kernel.composite-key-verifier.v1", type(CompositeKeyVerifier).creationCode
        );
    }

    /// @dev The tests run the verifiers at the addresses the manifest records.
    function testTestsUseTheManifestsVerifiers() public view {
        assertEq(vm.parseJsonAddress(deployments, ".contracts.p256KeyVerifier.address"), P256_KEY_VERIFIER_ADDRESS);
        assertEq(
            vm.parseJsonAddress(deployments, ".contracts.compositeKeyVerifier.address"), COMPOSITE_KEY_VERIFIER_ADDRESS
        );
    }

    function testZeroDevModulesSitWhereTheirPinnedInitCodeLands() public view {
        string memory modules = vm.readFile("deployments/zerodev-modules.json");
        string[3] memory keys = ["webAuthnSigner", "timestampPolicy", "rateLimitPolicy"];
        assertEq(vm.parseJsonBytes32(modules, ".create2.salt"), bytes32(0));
        assertEq(vm.parseJsonAddress(modules, ".create2.factory"), CREATE2_FACTORY);
        for (uint256 i = 0; i < keys.length; i++) {
            string memory entry = string.concat(".contracts[", vm.toString(i), "]");
            assertEq(vm.parseJsonString(modules, string.concat(entry, ".key")), keys[i]);
            address expected = vm.parseJsonAddress(modules, string.concat(entry, ".expected_address"));
            bytes memory initCode = vm.parseJsonBytes(modules, string.concat(entry, ".init_code"));
            assertEq(vm.computeCreate2Address(bytes32(0), keccak256(initCode)), expected, keys[i]);
            assertEq(
                vm.parseJsonAddress(deployments, string.concat(".contracts.", keys[i], ".address")), expected, keys[i]
            );
        }
        assertFalse(vm.keyExistsJson(modules, ".contracts[3]"));
    }

    function _assertManifest(string memory key, string memory saltLabel, bytes memory initCode) private view {
        address expected = vm.computeCreate2Address(keccak256(bytes(saltLabel)), keccak256(initCode));
        assertEq(vm.parseJsonAddress(deployments, string.concat(".contracts.", key, ".address")), expected, key);
    }
}
