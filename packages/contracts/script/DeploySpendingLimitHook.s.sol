// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {SpendingLimitHook} from "../src/hooks/SpendingLimitHook.sol";

contract DeploySpendingLimitHookScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.spending-limit-hook.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(SpendingLimitHook).creationCode, "SpendingLimitHook");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(SpendingLimitHook).creationCode), CREATE2_FACTORY);
    }
}
