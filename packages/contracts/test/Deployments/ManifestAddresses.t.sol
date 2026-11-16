// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Erc6492BootstrapFactory} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {SlicerRegistryPolicy} from "../../src/policies/SlicerRegistryPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {AuthorizationRevocationRegistry} from "../../src/registries/AuthorizationRevocationRegistry.sol";

/// @dev Every contract Slice builds from this project's source sits in `deployments/addresses.json`
///      at the CREATE2 address its compiled init code and salt give under the canonical deployer,
///      the address DeploySliceWalletContracts and the local seed deploy it to. Each ZeroDev module
///      sits at the address ZeroDev deployed it to: its pinned init code
///      (`deployments/zerodev-modules.json`) under the canonical deployer with salt zero. Faster
///      checkout's live signer sits where its pinned init code (`deployments/weighted-p256-signer.json`)
///      lands, until the SDK moves to CosignedCheckoutSigner.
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
            "slicerRegistryPolicy", "slice.kernel.slicer-registry-policy.v1", type(SlicerRegistryPolicy).creationCode
        );
        _assertManifest("timelockPolicy", "slice.kernel.timelock-policy.v1", type(TimelockPolicy).creationCode);
        _assertManifest(
            "weightedP256Signer",
            "slice.kernel.weighted-p256-signer.v1",
            vm.parseJsonBytes(vm.readFile("deployments/weighted-p256-signer.json"), ".initCode")
        );
        _assertManifest(
            "erc6492BootstrapFactory",
            "slice.kernel.erc6492-bootstrap-factory.v1",
            type(Erc6492BootstrapFactory).creationCode
        );
    }

    function testZeroDevModulesSitWhereTheirPinnedInitCodeLands() public view {
        string memory modules = vm.readFile("deployments/zerodev-modules.json");
        string[7] memory keys = [
            "webAuthnRootValidator",
            "webAuthnSigner",
            "sudoPolicy",
            "weightedEcdsaSigner",
            "callPolicy",
            "timestampPolicy",
            "rateLimitPolicy"
        ];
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
        assertFalse(vm.keyExistsJson(modules, ".contracts[7]"));
    }

    function _assertManifest(string memory key, string memory saltLabel, bytes memory initCode) private view {
        address expected = vm.computeCreate2Address(keccak256(bytes(saltLabel)), keccak256(initCode));
        assertEq(vm.parseJsonAddress(deployments, string.concat(".contracts.", key, ".address")), expected, key);
    }
}
