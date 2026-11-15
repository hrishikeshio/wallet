// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {WeightedValidator} from "../src/validators/WeightedValidator.sol";

contract DeployWeightedValidatorScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.weighted-validator.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(WeightedValidator).creationCode, "WeightedValidator");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(WeightedValidator).creationCode), CREATE2_FACTORY);
    }
}
