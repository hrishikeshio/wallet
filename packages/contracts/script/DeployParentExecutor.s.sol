// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {ParentExecutor} from "../src/executors/ParentExecutor.sol";

contract DeployParentExecutorScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.parent-executor.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(ParentExecutor).creationCode, "ParentExecutor");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(ParentExecutor).creationCode), CREATE2_FACTORY);
    }
}
