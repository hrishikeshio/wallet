// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";

abstract contract CanonicalCreate2Script is Script {
    /// @dev Sends `salt` and `initCode` to the canonical CREATE2 deployer itself, unless the contract is already
    ///      there. Forge routes a salted `new` through that deployer on most chains but not on every one: on OP Mainnet
    ///      Forge 1.9.0 creates from the sender, which lands elsewhere.
    function _deployCreate2(bytes32 salt, bytes memory initCode, string memory name)
        internal
        returns (address deployed)
    {
        deployed = vm.computeCreate2Address(salt, keccak256(initCode), CREATE2_FACTORY);
        if (deployed.code.length > 0) return deployed;
        vm.broadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(salt, initCode));
        require(success && deployed.code.length > 0, string.concat(name, " CREATE2 deployment failed"));
    }
}
