// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {DeployAuthorizationRevocationRegistryScript} from "../../script/DeployAuthorizationRevocationRegistry.s.sol";
import {DeploySlicerRegistryPolicyScript} from "../../script/DeploySlicerRegistryPolicy.s.sol";
import {DeployTimelockPolicyScript} from "../../script/DeployTimelockPolicy.s.sol";
import {AuthorizationRevocationRegistry} from "../../src/registries/AuthorizationRevocationRegistry.sol";
import {SlicerRegistryPolicy} from "../../src/policies/SlicerRegistryPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";

interface IModuleDeploymentScript {
    function run() external returns (address);
    function computeAddress() external view returns (address);
}

/// @dev The single-contract scripts that reuse `CanonicalCreate2Script`. DeploySliceWalletContracts
///      deploys every contract through the same path, at the address its salt and init code give:
///      DeploySliceWalletContracts.t.sol runs each bit of its mask on OP Mainnet, and
///      ManifestAddresses.t.sol ties each manifest address to its salt and init code.
contract CanonicalCreate2ScriptsTest is Test {
    function testModulesUseCanonicalFactoryOnOpMainnetAndAreIdempotent() public {
        vm.chainId(10);
        _assertDeployment(
            address(new DeployAuthorizationRevocationRegistryScript()),
            keccak256("slice.kernel.authorization-revocation-registry.v1"),
            type(AuthorizationRevocationRegistry).creationCode
        );
        _assertDeployment(
            address(new DeploySlicerRegistryPolicyScript()),
            keccak256("slice.kernel.slicer-registry-policy.v1"),
            type(SlicerRegistryPolicy).creationCode
        );
        _assertDeployment(
            address(new DeployTimelockPolicyScript()),
            keccak256("slice.kernel.timelock-policy.v1"),
            type(TimelockPolicy).creationCode
        );
    }

    function testMissingFactoryDoesNotReportDeploymentSuccess() public {
        vm.chainId(10);
        DeployTimelockPolicyScript script = new DeployTimelockPolicyScript();
        vm.etch(CREATE2_FACTORY, "");
        vm.expectRevert(bytes("TimelockPolicy CREATE2 deployment failed"));
        script.run();
        assertEq(script.computeAddress().code.length, 0);
    }

    function testRevertingFactoryDoesNotReportDeploymentSuccess() public {
        vm.chainId(10);
        DeployTimelockPolicyScript script = new DeployTimelockPolicyScript();
        vm.mockCallRevert(CREATE2_FACTORY, bytes(""), bytes("factory failed"));
        vm.expectRevert(bytes("TimelockPolicy CREATE2 deployment failed"));
        script.run();
        assertEq(script.computeAddress().code.length, 0);
    }

    function _assertDeployment(address deployer, bytes32 salt, bytes memory initCode) private {
        IModuleDeploymentScript script = IModuleDeploymentScript(deployer);
        address expected = vm.computeCreate2Address(salt, keccak256(initCode), CREATE2_FACTORY);
        assertEq(script.computeAddress(), expected);
        // Both runs together must call the actual factory exactly once, independent of Forge's CREATE2 routing.
        vm.expectCall(CREATE2_FACTORY, bytes.concat(salt, initCode), 1);
        assertEq(script.run(), expected);
        assertGt(expected.code.length, 0);
        bytes32 runtimeHash = expected.codehash;
        assertEq(script.run(), expected);
        assertEq(expected.codehash, runtimeHash);
    }
}
