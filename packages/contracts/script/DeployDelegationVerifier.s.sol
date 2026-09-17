// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";
import {DelegationVerifier} from "../src/verification/DelegationVerifier.sol";

contract DeployDelegationVerifierScript is Script {
    bytes32 internal constant SALT = keccak256("erc8395.delegation-verifier");

    function run() external returns (address deployed) {
        deployed = computeAddress();
        if (deployed.code.length != 0) {
            require(deployed.codehash == keccak256(type(DelegationVerifier).runtimeCode), "Unexpected verifier code");
            return deployed;
        }
        vm.broadcast();
        address created = address(new DelegationVerifier{salt: SALT}());
        require(created == deployed, "Unexpected verifier address");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(DelegationVerifier).creationCode));
    }
}
