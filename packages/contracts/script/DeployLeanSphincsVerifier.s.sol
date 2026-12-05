// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";

/// @notice Deploys LeanSphincsVerifier through the canonical CREATE2 deployer, at the same address on every chain.
contract DeployLeanSphincsVerifierScript is Script {
    bytes32 internal constant SALT = keccak256("leansphincs.verifier");

    function run() external returns (address deployed) {
        deployed = computeAddress();
        if (deployed.code.length != 0) {
            require(deployed.codehash == keccak256(type(LeanSphincsVerifier).runtimeCode), "Unexpected verifier code");
            return deployed;
        }
        // Through the CREATE2 deployer itself: Forge doesn't route a salted `new` through it on every chain.
        vm.broadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(SALT, type(LeanSphincsVerifier).creationCode));
        require(success && deployed.code.length != 0, "LeanSphincsVerifier CREATE2 deployment failed");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(LeanSphincsVerifier).creationCode), CREATE2_FACTORY);
    }
}
