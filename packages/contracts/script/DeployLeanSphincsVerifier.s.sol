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
            require(deployed.codehash == _runtimeCodeHash(), "Unexpected verifier code");
            return deployed;
        }
        // Through the CREATE2 deployer itself: Forge doesn't route a salted `new` through it on every chain.
        vm.broadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(SALT, _creationCode()));
        require(success && deployed.code.length != 0, "LeanSphincsVerifier CREATE2 deployment failed");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(_creationCode()), CREATE2_FACTORY);
    }

    function _creationCode() internal pure virtual returns (bytes memory) {
        return type(LeanSphincsVerifier).creationCode;
    }

    function _runtimeCodeHash() internal pure virtual returns (bytes32) {
        return keccak256(type(LeanSphincsVerifier).runtimeCode);
    }
}
