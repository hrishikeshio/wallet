// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {DeployKernelReleaseScript} from "../../script/DeployKernelRelease.s.sol";

/// @dev DeployKernelRelease, the script deploy-wallet-contracts.sh broadcasts where the Kernel release is missing:
///      each contract lands at its manifest address and its addresses.json record, and a run over a deployed release
///      sends nothing.
contract DeployKernelReleaseTest is Test {
    function testDeploysEachReleaseContractAtItsManifestAddress() public {
        string memory manifest = vm.readFile("deployments/kernel-v0.4.0.json");
        string memory deployments = vm.readFile("deployments/addresses.json");
        string[3] memory keys = ["kernelImplementation", "kernelImmutableEcdsa", "kernelFactory"];

        address[3] memory deployed = new DeployKernelReleaseScript().run();
        for (uint256 i = 0; i < keys.length; i++) {
            string memory entry = string.concat(".contracts[", vm.toString(i), "]");
            assertEq(deployed[i], vm.parseJsonAddress(manifest, string.concat(entry, ".expected_address")), keys[i]);
            assertEq(deployed[i], vm.parseJsonAddress(deployments, string.concat(".contracts.", keys[i], ".address")));
            assertGt(deployed[i].code.length, 0, keys[i]);
        }

        vm.expectCall(CREATE2_FACTORY, "", 0);
        address[3] memory again = new DeployKernelReleaseScript().run();
        for (uint256 i = 0; i < keys.length; i++) {
            assertEq(again[i], deployed[i], keys[i]);
        }
    }
}
