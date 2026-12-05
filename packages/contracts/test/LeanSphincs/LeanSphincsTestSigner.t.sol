// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsTestSigner} from "../utils/LeanSphincsTestSigner.sol";

/// @notice The tests' own signer gives EthLib's known answer, byte for byte.
contract LeanSphincsTestSignerTest is Test {
    function test_givesTheOfficialKnownAnswer() public {
        string memory vectors = vm.readFile("test/fixtures/leanSphincs.json");
        LeanSphincsTestSigner signer = new LeanSphincsTestSigner(vm.parseJsonBytes32(vectors, ".signer.seed"));
        bytes32 key = signer.publicKey();
        assertEq(key, vm.parseJsonBytes32(vectors, ".signer.publicKey"));
        bytes32 message = vm.parseJsonBytes32(vectors, ".signer.message");
        bytes memory signature = signer.sign(message);
        assertEq(signature, vm.parseJsonBytes(vectors, ".signer.signature"));
        assertEq(new LeanSphincsVerifier().verify(abi.encodePacked(key), message, signature), bytes4(0x024ad318));
    }
}
