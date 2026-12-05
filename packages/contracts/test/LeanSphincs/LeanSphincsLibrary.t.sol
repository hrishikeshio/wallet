// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LeanSphincs} from "../../src/verifiers/LeanSphincs.sol";
import {DeployLeanSphincsVerifierScript} from "../../script/DeployLeanSphincsVerifier.s.sol";

/// @notice The library calls the verifier at the address its deploy script and the manifest give it.
contract LeanSphincsLibraryTest is Test {
    string private vectors = vm.readFile("test/fixtures/leanSphincsRandom.json");

    function test_theLibrarysVerifierIsTheDeployedOne() public {
        DeployLeanSphincsVerifierScript deploy = new DeployLeanSphincsVerifierScript();
        assertEq(LeanSphincs.VERIFIER, deploy.computeAddress());
        assertEq(
            LeanSphincs.VERIFIER,
            vm.parseJsonAddress(vm.readFile("deployments/addresses.json"), ".contracts.leanSphincsVerifier.address")
        );
    }

    function test_itVerifiesOnceTheVerifierIsDeployed() public {
        (bytes32 key, bytes32 message, bytes memory signature) = _first();
        assertFalse(LeanSphincs.verify(key, message, signature));
        assertEq(new DeployLeanSphincsVerifierScript().run(), LeanSphincs.VERIFIER);
        assertTrue(LeanSphincs.verify(key, message, signature));
        assertFalse(LeanSphincs.verify(key, message ^ bytes32(uint256(1)), signature));
        assertFalse(LeanSphincs.verify(key, message, new bytes(7739)));
        // The signature with a byte more, or without its last.
        assertFalse(LeanSphincs.verify(key, message, bytes.concat(signature, hex"00")));
        bytes memory cut = bytes.concat(signature);
        assembly ("memory-safe") {
            mstore(cut, sub(mload(cut), 1))
        }
        assertFalse(LeanSphincs.verify(key, message, cut));
    }

    function _first() private view returns (bytes32, bytes32, bytes memory) {
        return (
            vm.parseJsonBytes32(vectors, ".cases[0].publicKey"),
            vm.parseJsonBytes32(vectors, ".cases[0].message"),
            vm.parseJsonBytes(vectors, ".cases[0].signature")
        );
    }
}
