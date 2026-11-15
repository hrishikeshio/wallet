// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {AuthorizationRevocationRegistry} from "../src/registries/AuthorizationRevocationRegistry.sol";

contract DeployAuthorizationRevocationRegistryScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.authorization-revocation-registry.v1");

    function run() external returns (address) {
        return _deployCreate2(SALT, type(AuthorizationRevocationRegistry).creationCode, "AuthorizationRevocationRegistry");
    }

    function computeAddress() public view returns (address) {
        bytes32 initCodeHash = keccak256(type(AuthorizationRevocationRegistry).creationCode);
        return vm.computeCreate2Address(SALT, initCodeHash, CREATE2_FACTORY);
    }
}
