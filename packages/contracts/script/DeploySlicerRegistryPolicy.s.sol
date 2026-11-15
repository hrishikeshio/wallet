// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {SlicerRegistryPolicy} from "../src/policies/SlicerRegistryPolicy.sol";

contract DeploySlicerRegistryPolicyScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.slicer-registry-policy.v1");

    function run() external returns (address) {
        return _deployCreate2(SALT, type(SlicerRegistryPolicy).creationCode, "SlicerRegistryPolicy");
    }

    function computeAddress() public view returns (address) {
        bytes32 initCodeHash = keccak256(type(SlicerRegistryPolicy).creationCode);
        return vm.computeCreate2Address(SALT, initCodeHash, CREATE2_FACTORY);
    }
}
