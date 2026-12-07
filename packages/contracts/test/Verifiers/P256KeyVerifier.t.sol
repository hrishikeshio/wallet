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
    /// @dev The RIP-7212 precompile Solady's P256 calls.
    address private constant P256_PRECOMPILE = address(0x100);
    /// @dev A square root of the curve's b modulo p: (0, ROOT_OF_B) is on P-256.
    uint256 private constant ROOT_OF_B = 0x66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4;

    function test_itAcceptsAPasskeysAndABrowserKeysSignatures() public view {
        assertEq(_verify(_p256Key(BOB), HASH, _assertion()), ACCEPTED);
        assertEq(_verify(_p256Key(BOB), HASH, _raw()), ACCEPTED);
    }

    /// @dev One key is one owner, whichever way it signs, so it can't count twice: under a 2-of-3 root, either of
    ///      BOB's forms beside ALICE's approval passes, and BOB's two forms together are one owner's, refused.
    function test_bothFormsAreOneOwners() public {
        assertEq(_owner(BOB, 1), _owner(BOB, 2));
        assertEq(_owner(BOB, 1), _keyId(P256_KEY_VERIFIER, _p256Key(BOB)));
        _owners();
        validator.onInstall(_mixedConfig(2));
        bytes32 message = _rootMessage(HASH, keccak256(_mixedConfig(2)));
        bool aliceFirst = _owner(ALICE, 0) < _keyId(P256_KEY_VERIFIER, _p256Key(BOB));
        for (uint8 kind = 1; kind <= 2; kind++) {
            bytes memory withAlice =
                aliceFirst ? _two(ALICE, 0, BOB, kind, message, message) : _two(BOB, kind, ALICE, 0, message, message);
            assertEq(validator.isValidSignatureWithSender(address(0), HASH, withAlice), MAGIC);
        }
        assertEq(
            validator.isValidSignatureWithSender(address(0), HASH, _two(BOB, 1, BOB, 2, message, message)), INVALID
        );
        assertEq(
            validator.isValidSignatureWithSender(address(0), HASH, _two(BOB, 2, BOB, 1, message, message)), INVALID
        );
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
        bytes[5] memory keys = _malformedKeys();
        for (uint256 i; i < keys.length; i++) {
            assertEq(_verify(keys[i], HASH, _assertion()), REFUSED);
            assertEq(_verify(keys[i], HASH, _raw()), REFUSED);
        }
    }

    /// @dev Each malformed key is refused for its own fault: with P-256's precompile passing every signature, a point
    ///      nobody holds the key of is accepted, and each malformed key still refused.
    function test_aMalformedKeyIsRefusedWhateverItsSignature() public {
        vm.mockCall(P256_PRECOMPILE, bytes(""), abi.encode(uint256(1)));
        bytes memory reduced = abi.encodePacked(uint256(0), ROOT_OF_B);
        assertEq(_verify(reduced, HASH, _assertion()), ACCEPTED);
        assertEq(_verify(reduced, HASH, _raw()), ACCEPTED);
        bytes[5] memory keys = _malformedKeys();
        for (uint256 i; i < keys.length; i++) {
            assertEq(_verify(keys[i], HASH, _assertion()), REFUSED, vm.toString(i));
            assertEq(_verify(keys[i], HASH, _raw()), REFUSED, vm.toString(i));
        }
    }

    /// @dev The passkey must say it verified the person, not only that someone was there.
    function test_aPasskeyMustVerifyThePerson() public view {
        bytes memory present = abi.encodePacked(sha256("id.slice.so"), bytes1(0x01), bytes4(0));
        assertEq(_verify(_p256Key(BOB), HASH, _passkeySignature(BOB, HASH, present, _clientDataTail())), REFUSED);
        bytes memory verified = abi.encodePacked(sha256("id.slice.so"), bytes1(0x04), bytes4(0));
        assertEq(_verify(_p256Key(BOB), HASH, _passkeySignature(BOB, HASH, verified, _clientDataTail())), REFUSED);
    }

    /// @dev It checks the key, the hash and that the person was verified, never the origin or the relying party: a
    ///      passkey signs from an extension, a phone's app, another origin its relying party admits, or another
    ///      relying party, as it does from the site.
    function test_aPasskeySignsFromAnyOriginOrRelyingParty() public view {
        bytes[5] memory tails = [
            bytes('","origin":"chrome-extension://abcdefghijklmnopabcdefghijklmnop","crossOrigin":false}'),
            bytes(
                '","origin":"android:apk-key-hash:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU","androidPackageName":"app.example"}'
            ),
            bytes('","origin":"https://id.slice.so"}'),
            bytes('","origin":"https://slice.so","crossOrigin":false}'),
            bytes('","origin":"https://slice.so","crossOrigin":false}')
        ];
        string[5] memory relyingParties = ["id.slice.so", "id.slice.so", "id.slice.so", "id.slice.so", "slice.so"];
        for (uint256 i; i < tails.length; i++) {
            bytes memory authenticatorData = abi.encodePacked(sha256(bytes(relyingParties[i])), bytes1(0x05), bytes4(0));
            assertEq(
                _verify(_p256Key(BOB), HASH, _passkeySignature(BOB, HASH, authenticatorData, tails[i])),
                ACCEPTED,
                vm.toString(i)
            );
        }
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

    /// @dev Keys of the wrong length, off the curve, with x unreduced, or on it but with x unreduced: (0, ROOT_OF_B)
    ///      with x + p.
    function _malformedKeys() private pure returns (bytes[5] memory) {
        assertEq(mulmod(ROOT_OF_B, ROOT_OF_B, P256Validation.P), P256Validation.B);
        return [
            bytes(""),
            bytes.concat(_p256Key(BOB), hex"00"),
            abi.encode(uint256(1), uint256(2)),
            abi.encodePacked(P256Validation.P, uint256(0)),
            abi.encodePacked(P256Validation.P, ROOT_OF_B)
        ];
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
