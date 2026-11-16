// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {GasPolicy} from "../src/policies/GasPolicy.sol";

contract DeployGasPolicyScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.gas-policy.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(GasPolicy).creationCode, "GasPolicy");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(GasPolicy).creationCode), CREATE2_FACTORY);
    }
}
