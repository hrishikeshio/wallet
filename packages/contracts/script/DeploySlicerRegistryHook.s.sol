// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {SlicerRegistryHook} from "../src/hooks/SlicerRegistryHook.sol";

contract DeploySlicerRegistryHookScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.slicer-registry-hook.v1");

    function run() external returns (address) {
        return _deployCreate2(SALT, type(SlicerRegistryHook).creationCode, "SlicerRegistryHook");
    }

    function computeAddress() public view returns (address) {
        bytes32 initCodeHash = keccak256(type(SlicerRegistryHook).creationCode);
        return vm.computeCreate2Address(SALT, initCodeHash, CREATE2_FACTORY);
    }
}
