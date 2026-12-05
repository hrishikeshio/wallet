// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "../../src/interfaces/IERC7913SignatureVerifier.sol";
import {P256Validation} from "../../src/kernel-7579-plugins/src/utils/P256Validation.sol";
import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

/// @notice P256KeyVerifier on its own.
contract P256KeyVerifierTest is WeightedOwnersFixture {
    bytes32 private constant HASH = keccak256("approved");
    bytes4 private constant ACCEPTED = 0x024ad318;
    bytes4 private constant REFUSED = 0xffffffff;

    function test_itAcceptsAPasskeysAndABrowserKeysSignatures() public view {
        assertEq(_verify(_p256Key(BOB), HASH, _assertion()), ACCEPTED);
        assertEq(_verify(_p256Key(BOB), HASH, _raw()), ACCEPTED);
    }

    /// @dev One key is one owner, whichever way it signs, so it can't count twice.
    function test_bothFormsAreOneOwners() public pure {
        assertEq(_owner(BOB, 1), _owner(BOB, 2));
        assertEq(_owner(BOB, 1), _keyId(P256_KEY_VERIFIER, _p256Key(BOB)));
    }

    /// @dev Neither form passes for the other: what a passkey signs is never the hash alone.
    function test_neitherFormPassesForTheOther() public view {
        bytes memory assertion = _assertion();
        assertEq(_verify(_p256Key(BOB), HASH, _cut(assertion, 64)), REFUSED);
        assertEq(_verify(_p256Key(BOB), HASH, abi.encodePacked(_raw(), uint16(0))), REFUSED);
        bytes memory rest = _slice(assertion, 64);
        assertEq(_verify(_p256Key(BOB), HASH, bytes.concat(_raw(), rest)), REFUSED);
    }

    function test_anotherHashOrKeyIsRefused() public view {
        assertEq(_verify(_p256Key(BOB), keccak256("other"), _assertion()), REFUSED);
        assertEq(_verify(_p256Key(BOB), keccak256("other"), _raw()), REFUSED);
        assertEq(_verify(_p256Key(CAROL), HASH, _assertion()), REFUSED);
        assertEq(_verify(_p256Key(CAROL), HASH, _raw()), REFUSED);
    }

    function test_aKeyIsAPointOfSixtyFourBytes() public view {
        bytes[4] memory keys = [
            bytes(""),
            bytes.concat(_p256Key(BOB), hex"00"),
            abi.encode(uint256(1), uint256(2)),
            // The point's x, unreduced.
            abi.encodePacked(P256Validation.P, uint256(0))
        ];
        for (uint256 i; i < keys.length; i++) {
            assertEq(_verify(keys[i], HASH, _assertion()), REFUSED);
            assertEq(_verify(keys[i], HASH, _raw()), REFUSED);
        }
    }

    /// @dev The passkey must say it verified the person, not only that someone was there.
    function test_aPasskeyMustVerifyThePerson() public view {
        bytes memory present = abi.encodePacked(sha256("id.slice.so"), bytes1(0x01), bytes4(0));
        assertEq(_verify(_p256Key(BOB), HASH, _passkeySignature(BOB, HASH, present, _clientDataTail())), REFUSED);
        bytes memory verified = abi.encodePacked(sha256("id.slice.so"), bytes1(0x04), bytes4(0));
        assertEq(_verify(_p256Key(BOB), HASH, _passkeySignature(BOB, HASH, verified, _clientDataTail())), REFUSED);
    }

    /// @dev Its challenge is the hash and its type `webauthn.get`: the verifier writes both itself.
    function test_aPasskeyCannotSignAnotherHashsClientData() public view {
        bytes memory other = _passkeySignature(BOB, keccak256("other"), _authenticatorData(), _clientDataTail());
        assertEq(_verify(_p256Key(BOB), HASH, other), REFUSED);
        bytes memory changed = _assertion();
        changed[changed.length - 2] ^= 0x01;
        assertEq(_verify(_p256Key(BOB), HASH, changed), REFUSED);
    }

    function test_aSignatureHasOneForm() public view {
        bytes[2] memory signatures = [_assertion(), _raw()];
        for (uint256 i; i < signatures.length; i++) {
            bytes memory high = signatures[i];
            bytes32 s;
            assembly ("memory-safe") {
                s := mload(add(high, 0x40))
            }
            s = bytes32(P256_N - uint256(s));
            assembly ("memory-safe") {
                mstore(add(high, 0x40), s)
            }
            assertEq(_verify(_p256Key(BOB), HASH, high), REFUSED);
        }
        assertEq(_verify(_p256Key(BOB), HASH, bytes.concat(_raw(), hex"00")), REFUSED);
        assertEq(_verify(_p256Key(BOB), HASH, bytes.concat(_assertion(), hex"00")), REFUSED);
    }

    function testFuzz_truncatedSignaturesAreRefused(uint256 length) public view {
        bytes memory assertion = _assertion();
        assertEq(_verify(_p256Key(BOB), HASH, _cut(assertion, bound(length, 0, assertion.length - 1))), REFUSED);
        assertEq(_verify(_p256Key(BOB), HASH, _cut(_raw(), bound(length, 0, 63))), REFUSED);
    }

    /// @dev Never a revert, whatever is sent.
    function testFuzz_anythingElseIsRefused(bytes calldata key, bytes32 hash, bytes calldata signature) public view {
        assertEq(_verify(key, hash, signature), REFUSED);
        assertEq(_verify(_p256Key(BOB), hash, signature), REFUSED);
    }

    function testFuzz_everyKeyAndHashVerifies(uint256 secret, bytes32 hash) public view {
        secret = bound(secret, 1, P256_N - 1);
        bytes memory assertion = _passkeySignature(secret, hash, _authenticatorData(), _clientDataTail());
        assertEq(_verify(_p256Key(secret), hash, assertion), ACCEPTED);
        bytes memory raw = _p256Signature(secret, sha256(abi.encodePacked(hash)));
        assertEq(_verify(_p256Key(secret), hash, raw), ACCEPTED);
    }

    function _assertion() private pure returns (bytes memory) {
        return _passkeySignature(BOB, HASH, _authenticatorData(), _clientDataTail());
    }

    function _raw() private pure returns (bytes memory) {
        return _p256Signature(BOB, sha256(abi.encodePacked(HASH)));
    }

    function _verify(bytes memory key, bytes32 hash, bytes memory signature) private view returns (bytes4) {
        return IERC7913SignatureVerifier(P256_KEY_VERIFIER).verify(key, hash, signature);
    }

    function _slice(bytes memory data, uint256 start) private pure returns (bytes memory result) {
        result = new bytes(data.length - start);
        for (uint256 i; i < result.length; i++) {
            result[i] = data[start + i];
        }
    }

    function _cut(bytes memory data, uint256 length) private pure returns (bytes memory result) {
        result = new bytes(length);
        for (uint256 i; i < length; i++) {
            result[i] = data[i];
        }
    }
}
