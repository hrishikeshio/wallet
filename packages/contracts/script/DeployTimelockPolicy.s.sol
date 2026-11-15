// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {TimelockPolicy} from "../src/policies/TimelockPolicy.sol";

contract DeployTimelockPolicyScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.timelock-policy.v1");

    function run() external returns (address) {
        return _deployCreate2(SALT, type(TimelockPolicy).creationCode, "TimelockPolicy");
    }

    function computeAddress() public view returns (address) {
        bytes32 initCodeHash = keccak256(type(TimelockPolicy).creationCode);
        return vm.computeCreate2Address(SALT, initCodeHash, CREATE2_FACTORY);
    }
}
