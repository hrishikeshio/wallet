// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";

/// @notice The verifier against EthLib's own verification vectors, and signatures of leanVM's signer.
contract LeanSphincsVerifierTest is Test {
    LeanSphincsVerifier private verifier;

    function setUp() public {
        verifier = _deployVerifier();
    }

    function _deployVerifier() internal virtual returns (LeanSphincsVerifier) {
        return new LeanSphincsVerifier();
    }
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

    /// @dev The known signature cut or run on to any other length, zeros after its end, is refused, and so is the
    ///      whole signature said to be any shorter length, its bytes still in the calldata after that length.
    function testFuzz_anyOtherLengthIsRefused(uint16 length) public view {
        (bytes32 key, bytes32 message, bytes memory signature) = _known();
        vm.assume(length != signature.length);
        assertFalse(_verifies(0, 0, new bytes(length)));
        assertFalse(_verifies(key, message, _resized(signature, length)));
        if (length < signature.length) assertFalse(_verifiesAtLengths(key, message, signature, 32, length));
    }

    /// @dev A valid key or signature with a byte more is refused, not read without it, and said to be a byte shorter,
    ///      its last byte still in the calldata, is refused, not read past the length it is given.
    function test_aByteMoreOrLessIsRefused() public view {
        (bytes32 key, bytes32 message, bytes memory signature) = _known();
        assertTrue(_verifiesAtLengths(key, message, signature, 32, signature.length));
        assertEq(verifier.verify(bytes.concat(abi.encodePacked(key), hex"00"), message, signature), bytes4(0xffffffff));
        assertFalse(_verifiesAtLengths(key, message, signature, 31, signature.length));
        assertEq(verifier.verify(_resized(abi.encodePacked(key), 31), message, signature), bytes4(0xffffffff));
        assertFalse(_verifies(key, message, bytes.concat(signature, hex"00")));
        assertFalse(_verifiesAtLengths(key, message, signature, 32, signature.length - 1));
        assertFalse(_verifies(key, message, _resized(signature, signature.length - 1)));
    }

    function test_gas() public {
        (bytes32 key, bytes32 message, bytes memory signature) = _known();
        _verifies(key, message, signature);
        // The call's own gas: this test's memory, which holds the vectors, isn't counted.
        uint256 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("leanSPHINCS verifier gas", used);
        assertLt(used, 300_000);
    }

    /// @dev The known key cut or run on to any other length, zeros after its end, is refused.
    function testFuzz_anyOtherKeyLengthIsRefused(uint8 length) public view {
        vm.assume(length != 32);
        (bytes32 key, bytes32 message, bytes memory signature) = _known();
        assertEq(verifier.verify(new bytes(length), message, signature), bytes4(0xffffffff));
        assertEq(verifier.verify(_resized(abi.encodePacked(key), length), message, signature), bytes4(0xffffffff));
    }

    function _verifies(bytes32 key, bytes32 message, bytes memory signature) private view returns (bool) {
        bytes4 answer = verifier.verify(abi.encodePacked(key), message, signature);
        assertTrue(answer == bytes4(0x024ad318) || answer == bytes4(0xffffffff));
        return answer == bytes4(0x024ad318);
    }

    /// @dev The whole key and signature sent, their length words saying `keyLength` and `signatureLength` (at most
    ///      their own): a verifier that reads past the length it is given finds the valid key and signature.
    function _verifiesAtLengths(
        bytes32 key,
        bytes32 message,
        bytes memory signature,
        uint256 keyLength,
        uint256 signatureLength
    ) private view returns (bool) {
        bytes memory data = abi.encodeCall(verifier.verify, (abi.encodePacked(key), message, signature));
        uint256 keyOffset;
        uint256 signatureOffset;
        // After the selector: the key's offset, the message and the signature's offset, then the key's length and
        // word, and the signature's length and bytes.
        assembly ("memory-safe") {
            keyOffset := mload(add(data, 36))
            signatureOffset := mload(add(data, 100))
            mstore(add(add(data, 36), keyOffset), keyLength)
            mstore(add(add(data, 36), signatureOffset), signatureLength)
        }
        assertEq(keyOffset, 0x60);
        assertEq(signatureOffset, 0xa0);
        (bool success, bytes memory returned) = address(verifier).staticcall(data);
        assertTrue(success);
        bytes4 answer = abi.decode(returned, (bytes4));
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

    /// @dev `data`'s first `length` bytes, zeros after its end.
    function _resized(bytes memory data, uint256 length) private pure returns (bytes memory result) {
        if (length >= data.length) return bytes.concat(data, new bytes(length - data.length));
        result = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(result, length)
        }
    }
}
