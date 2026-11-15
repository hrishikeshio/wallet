// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {ScopedCallPolicy} from "../src/policies/ScopedCallPolicy.sol";

contract DeployScopedCallPolicyScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.scoped-call-policy.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(ScopedCallPolicy).creationCode, "ScopedCallPolicy");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(ScopedCallPolicy).creationCode), CREATE2_FACTORY);
    }
}
