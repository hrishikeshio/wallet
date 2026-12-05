// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";

/// @notice The verifier against EthLib's own verification vectors, and signatures of leanVM's signer.
contract LeanSphincsVerifierTest is Test {
    LeanSphincsVerifier private verifier = new LeanSphincsVerifier();
    string private vectors = vm.readFile("test/fixtures/leanSphincs.json");
    string private signed = vm.readFile("test/fixtures/leanSphincsRandom.json");

    function test_agreesWithEveryOfficialVector() public view {
        uint256 cases;
        uint256 valid;
        for (string memory path = ".cases[0]"; vm.keyExistsJson(vectors, path); path = _case(cases)) {
            bool expected = vm.parseJsonBool(vectors, string.concat(path, ".valid"));
            bool actual = _verifies(
                vm.parseJsonBytes32(vectors, string.concat(path, ".publicKey")),
                vm.parseJsonBytes32(vectors, string.concat(path, ".message")),
                vm.parseJsonBytes(vectors, string.concat(path, ".signature"))
            );
            assertEq(actual, expected, vm.parseJsonString(vectors, string.concat(path, ".name")));
            if (expected) valid++;
            cases++;
        }
        assertEq(cases, 24);
        assertEq(valid, 3);
    }

    /// @dev Each of leanVM's signatures verifies, and none with its message's last bit flipped.
    function test_acceptsEveryRandomSignatureOfLeanVmsSigner() public view {
        uint256 cases;
        for (string memory path = ".cases[0]"; vm.keyExistsJson(signed, path); path = _case(cases)) {
            bytes32 key = vm.parseJsonBytes32(signed, string.concat(path, ".publicKey"));
            bytes32 message = vm.parseJsonBytes32(signed, string.concat(path, ".message"));
            bytes memory signature = vm.parseJsonBytes(signed, string.concat(path, ".signature"));
            assertTrue(_verifies(key, message, signature), vm.toString(cases));
            assertFalse(_verifies(key, message ^ bytes32(uint256(1)), signature), vm.toString(cases));
            cases++;
        }
        assertEq(cases, 32);
    }

    /// @dev The same answer on every chain.
    function test_itAcceptsOnEveryChain() public {
        (bytes32 key, bytes32 message, bytes memory signature) = _known();
        uint256[5] memory chains = [uint256(31337), 1, 10, 8453, 42161];
        for (uint256 i; i < chains.length; i++) {
            vm.chainId(chains[i]);
            assertTrue(_verifies(key, message, signature));
        }
    }

    function test_everyChangedPartIsRefused() public view {
        (bytes32 key, bytes32 message, bytes memory signature) = _known();
        assertTrue(_verifies(key, message, signature));
        assertFalse(_verifies(key ^ bytes32(uint256(1)), message, signature));
        assertFalse(_verifies(key ^ bytes32(uint256(1) << 255), message, signature));
        assertFalse(_verifies(key, message ^ bytes32(uint256(1)), signature));
    }

    function testFuzz_aChangedByteIsRefused(uint256 index, uint8 bit) public view {
        (bytes32 key, bytes32 message, bytes memory signature) = _known();
        index = bound(index, 0, signature.length - 1);
        signature[index] ^= bytes1(uint8(1) << (bit % 8));
        assertFalse(_verifies(key, message, signature));
    }

    function testFuzz_anyOtherLengthIsRefused(uint16 length) public view {
        vm.assume(length != 7740);
        assertFalse(_verifies(0, 0, new bytes(length)));
    }

    function test_gas() public {
        (bytes32 key, bytes32 message, bytes memory signature) = _known();
        _verifies(key, message, signature);
        // The call's own gas: this test's memory, which holds the vectors, isn't counted.
        uint256 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("leanSPHINCS verifier gas", used);
        assertLt(used, 300_000);
    }

    function testFuzz_anyOtherKeyLengthIsRefused(uint8 length) public view {
        vm.assume(length != 32);
        (, bytes32 message, bytes memory signature) = _known();
        assertEq(verifier.verify(new bytes(length), message, signature), bytes4(0xffffffff));
    }

    function _verifies(bytes32 key, bytes32 message, bytes memory signature) private view returns (bool) {
        bytes4 answer = verifier.verify(abi.encodePacked(key), message, signature);
        assertTrue(answer == bytes4(0x024ad318) || answer == bytes4(0xffffffff));
        return answer == bytes4(0x024ad318);
    }

    function _known() private view returns (bytes32 key, bytes32 message, bytes memory signature) {
        for (uint256 i = 0;; i++) {
            string memory path = _case(i);
            string memory name = vm.parseJsonString(vectors, string.concat(path, ".name"));
            if (keccak256(bytes(name)) != keccak256("verify_valid_known_answer")) continue;
            return (
                vm.parseJsonBytes32(vectors, string.concat(path, ".publicKey")),
                vm.parseJsonBytes32(vectors, string.concat(path, ".message")),
                vm.parseJsonBytes(vectors, string.concat(path, ".signature"))
            );
        }
    }

    function _case(uint256 i) private pure returns (string memory) {
        return string.concat(".cases[", vm.toString(i), "]");
    }
}
