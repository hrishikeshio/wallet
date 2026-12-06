// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";

/// @notice Idempotently deploys the Kernel v4 release Slice pins: KernelUUPS, KernelImmutableECDSA, then
/// KernelFactory, each by sending salt zero and its init code from `deployments/kernel-v0.4.0.json` to the canonical
/// CREATE2 deployer. packages/contracts/scripts/build-kernel-release.sh builds that manifest from the pinned upstream
/// commit with upstream's settings. A contract already at its address is kept.
contract DeployKernelReleaseScript is CanonicalCreate2Script {
    string private constant MANIFEST_PATH = "deployments/kernel-v0.4.0.json";

    function run() external returns (address[3] memory deployed) {
        string memory manifest = vm.readFile(MANIFEST_PATH);
        require(vm.parseJsonAddress(manifest, ".create2.factory") == CREATE2_FACTORY, "Unexpected CREATE2 deployer");
        bytes32 salt = vm.parseJsonBytes32(manifest, ".create2.salt");
        // In order: KernelFactory's constructor refuses implementations without code.
        string[3] memory names = ["KernelUUPS", "KernelImmutableECDSA", "KernelFactory"];
        for (uint256 i = 0; i < names.length; i++) {
            string memory entry = string.concat(".contracts[", vm.toString(i), "]");
            require(
                keccak256(bytes(vm.parseJsonString(manifest, string.concat(entry, ".name"))))
                    == keccak256(bytes(names[i])),
                "Unexpected Kernel release order"
            );
            deployed[i] =
                _deployCreate2(salt, vm.parseJsonBytes(manifest, string.concat(entry, ".init_code")), names[i]);
            require(
                deployed[i] == vm.parseJsonAddress(manifest, string.concat(entry, ".expected_address")),
                string.concat(names[i], " landed away from its manifest address")
            );
        }
    }
}
