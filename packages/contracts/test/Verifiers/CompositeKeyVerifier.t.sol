// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "../../src/interfaces/IERC7913SignatureVerifier.sol";
import {CompositeKeyVerifier} from "../../src/verifiers/CompositeKeyVerifier.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsTestSigner} from "../utils/LeanSphincsTestSigner.sol";
import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

/// @dev A key's signature is the hash of the key and the message: an ERC-7913 member whose signatures cost nothing to
///      make.
contract HashKeyVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external pure returns (bytes4) {
        return keccak256(signature) == keccak256(abi.encode(keccak256(abi.encode(key, hash))))
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}

/// @dev Forge's EIP-712 hashing of a typed-data JSON, as `eth_signTypedData_v4` hashes it.
interface ITypedDataCheatcodes {
    function eip712HashTypedData(string calldata jsonData) external pure returns (bytes32 digest);
}

/// @notice CompositeKeyVerifier on its own: keys made of member keys, a threshold of which sign.
contract CompositeKeyVerifierTest is WeightedOwnersFixture {
    bytes32 private constant HASH = keccak256("approved");
    bytes4 private constant ACCEPTED = 0x024ad318;
    bytes4 private constant REFUSED = 0xffffffff;
    uint256 private constant A = 0xA0;
    uint256 private constant B = 0xB0;
    uint256 private constant C = 0xC0;

    CompositeKeyVerifier private composite;
    HashKeyVerifier private hashKeys;

    function setUp() public {
        composite = new CompositeKeyVerifier();
        hashKeys = new HashKeyVerifier();
    }

    // ==================== what signs ====================

    function test_oneOfOne() public view {
        bytes memory key = _key(1, _members(_wallet(A)));
        assertEq(_verify(key, _entry(0, A)), ACCEPTED);
        key = _key(1, _members(_hashKey("one")));
        assertEq(_verify(key, _hashEntry(0, "one")), ACCEPTED);
    }

    function test_twoOfTwo() public view {
        bytes memory key = _key(2, _members(_wallet(A), _hashKey("b")));
        assertEq(_verify(key, bytes.concat(_entry(0, A), _hashEntry(1, "b"))), ACCEPTED);
        assertEq(_verify(key, _entry(0, A)), REFUSED);
        assertEq(_verify(key, _hashEntry(1, "b")), REFUSED);
    }

    /// @dev Any two of three sign, in the key's order; one, or all three, don't.
    function test_twoOfThreeAnyPair() public view {
        bytes memory key = _key(2, _members(_wallet(A), _wallet(B), _wallet(C)));
        bytes[3] memory entries = [_entry(0, A), _entry(1, B), _entry(2, C)];
        assertEq(_verify(key, bytes.concat(entries[0], entries[1])), ACCEPTED);
        assertEq(_verify(key, bytes.concat(entries[0], entries[2])), ACCEPTED);
        assertEq(_verify(key, bytes.concat(entries[1], entries[2])), ACCEPTED);
        for (uint256 i; i < 3; i++) {
            assertEq(_verify(key, entries[i]), REFUSED);
        }
        assertEq(_verify(key, bytes.concat(entries[0], entries[1], entries[2])), REFUSED);
    }

    /// @dev An address member signs as a wallet, recovered with `ecrecover`, in either signature form; an ERC-7913
    ///      member is checked by its verifier.
    function test_addressAndVerifierMembers() public view {
        bytes memory key = _key(2, _members(_hashKey("first"), _wallet(A)));
        bytes32 digest = _digest();
        (bytes32 r, bytes32 vs) = vm.signCompact(A, digest);
        bytes memory compact = _compositeEntry(1, abi.encodePacked(r, vs));
        assertEq(_verify(key, bytes.concat(_hashEntry(0, "first"), _entry(1, A))), ACCEPTED);
        assertEq(_verify(key, bytes.concat(_hashEntry(0, "first"), compact)), ACCEPTED);
        // Another wallet's signature, and a verifier's signature for another key, are refused.
        assertEq(_verify(key, bytes.concat(_hashEntry(0, "first"), _entry(1, B))), REFUSED);
        assertEq(_verify(key, bytes.concat(_hashEntry(0, "second"), _entry(1, A))), REFUSED);
    }

    /// @dev A device: a passkey and a leanSPHINCS key, 2 of 2, with their own verifiers and real signatures.
    function test_aDeviceSignsWithBothItsKeys() public {
        LeanSphincsVerifier lean = new LeanSphincsVerifier();
        LeanSphincsTestSigner leanKey = _leanSphincsKey(keccak256("device"));
        bytes memory key =
            _key(2, _members(_passkeyMember(BOB), _leanSphincsMember(address(lean), leanKey.publicKey())));
        bytes32 digest = _digest();
        bytes memory passkey =
            _compositeEntry(0, _passkeySignature(BOB, digest, _authenticatorData(), _clientDataTail()));
        bytes memory leanSphincs = _compositeEntry(1, _leanSphincsSignature(leanKey, digest));
        assertEq(_verify(key, bytes.concat(passkey, leanSphincs)), ACCEPTED);
        assertEq(_verify(key, passkey), REFUSED);
        assertEq(_verify(key, leanSphincs), REFUSED);
        // Each key's signature in the other's place.
        assertEq(
            _verify(
                key, bytes.concat(_compositeEntry(0, _slice(leanSphincs, 3)), _compositeEntry(1, _slice(passkey, 3)))
            ),
            REFUSED
        );
    }

    /// @dev A member may itself be a composite key, under this verifier, to any depth.
    function test_nestedKeys() public view {
        // Depth 2: A and one of B or C.
        bytes memory inner = _key(1, _members(_wallet(B), _wallet(C)));
        bytes memory key = _key(2, _members(_wallet(A), _nested(inner)));
        bytes memory innerSignature = _sign(C, _compositeDigest(address(composite), _digest()));
        bytes memory signature = bytes.concat(_entry(0, A), _compositeEntry(1, _compositeEntry(1, innerSignature)));
        assertEq(_verify(key, signature), ACCEPTED);
        // The inner key's signature of the outer key's hash, not its own digest of it, is refused.
        signature = bytes.concat(_entry(0, A), _compositeEntry(1, _compositeEntry(1, _sign(C, _digest()))));
        assertEq(_verify(key, signature), REFUSED);

        // Depth 3: one of (A and (B)).
        bytes memory innermost = _key(1, _members(_wallet(B)));
        bytes memory middle = _key(2, _members(_wallet(A), _nested(innermost)));
        key = _key(1, _members(_nested(middle)));
        bytes32 middleHash = _digest();
        bytes32 middleDigest = _compositeDigest(address(composite), middleHash);
        bytes32 innermostDigest = _compositeDigest(address(composite), middleDigest);
        bytes memory middleSignature = bytes.concat(
            _compositeEntry(0, _sign(A, middleDigest)),
            _compositeEntry(1, _compositeEntry(0, _sign(B, innermostDigest)))
        );
        assertEq(_verify(key, _compositeEntry(0, middleSignature)), ACCEPTED);
        // Without the innermost key's signature, the middle key is short of its threshold.
        assertEq(_verify(key, _compositeEntry(0, _compositeEntry(0, _sign(A, middleDigest)))), REFUSED);
    }

    // ==================== what is signed ====================

    /// @dev Members sign the EIP-712 approval of the hash: a member's signature of the hash itself, of the earlier
    ///      packed digest (`keccak256(0x01 ‖ verifier ‖ hash ‖ keccak256(key))`), of the earlier approval that named the
    ///      key (`CompositeKeyApproval(bytes32 hash,bytes key)`), or of the approval in another verifier's domain, is
    ///      refused.
    function test_membersSignTheBoundDigest() public view {
        bytes memory key = _key(1, _members(_wallet(A)));
        bytes32 packed = keccak256(abi.encodePacked(bytes1(0x01), address(composite), HASH, keccak256(key)));
        bytes32 namingTheKey = _typedDataHash(
            _domain(address(composite)),
            keccak256(abi.encode(keccak256("CompositeKeyApproval(bytes32 hash,bytes key)"), HASH, keccak256(key)))
        );
        bytes32[4] memory wrong = [HASH, packed, namingTheKey, _compositeDigest(address(0xC0DE), HASH)];
        for (uint256 i; i < wrong.length; i++) {
            assertEq(_verify(key, _compositeEntry(0, _sign(A, wrong[i]))), REFUSED, vm.toString(i));
        }
        assertEq(_verify(key, _entry(0, A)), ACCEPTED);
    }

    /// @dev A wallet member signs the approval as typed data: the hash `eth_signTypedData_v4` gives for it, computed
    ///      by Forge from the JSON a wallet is handed, is the one the verifier checks.
    function test_aWalletSignsTheApprovalAsTypedData() public view {
        bytes memory key = _key(1, _members(_wallet(A)));
        string memory typedData = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"verifyingContract","type":"address"}],"CompositeKeyApproval":[{"name":"hash","type":"bytes32"}]},',
            '"primaryType":"CompositeKeyApproval","domain":{"name":"CompositeKeyVerifier",',
            '"version":"1","verifyingContract":"',
            vm.toString(address(composite)),
            '"},"message":{"hash":"',
            vm.toString(HASH),
            '"}}'
        );
        bytes32 digest = ITypedDataCheatcodes(address(vm)).eip712HashTypedData(typedData);
        assertEq(digest, _digest());
        assertEq(_verify(key, _compositeEntry(0, _sign(A, digest))), ACCEPTED);
    }

    /// @dev The salt is part of the key: another salt is another key, with another id. The members' approval names no
    ///      key, so it counts under both.
    function test_theSaltChangesTheKeysId() public view {
        bytes[] memory members = _members(_wallet(A), _wallet(B));
        bytes memory first = _compositeKey(2, members, "");
        bytes memory second = _compositeKey(2, members, abi.encodePacked(bytes32(uint256(1))));
        assertNotEq(_keyId(address(composite), first), _keyId(address(composite), second));
        bytes memory signature = bytes.concat(_entry(0, A), _entry(1, B));
        assertEq(_verify(first, signature), ACCEPTED);
        assertEq(_verify(second, signature), ACCEPTED);
    }

    /// @dev The members' approval of a hash names no key, so a passkey signs before anyone knows which of an account's
    ///      devices it is: it counts under every composite key that holds the same members, at another threshold or
    ///      under another salt.
    function test_anApprovalCountsUnderEveryKeyOfItsMembers() public view {
        bytes[] memory members = _members(_wallet(A), _wallet(B));
        bytes memory approval = _entry(0, A);
        assertEq(_verify(_compositeKey(1, members, ""), approval), ACCEPTED);
        assertEq(_verify(_compositeKey(1, members, "another salt"), approval), ACCEPTED);
        assertEq(_verify(_compositeKey(2, members, ""), bytes.concat(approval, _entry(1, B))), ACCEPTED);
        // At its place: the same member at another index signs another entry.
        bytes[] memory swapped = _members(_wallet(B), _wallet(A));
        assertEq(_verify(_compositeKey(1, swapped, ""), approval), REFUSED);
        assertEq(_verify(_compositeKey(1, swapped, ""), _entry(1, A)), ACCEPTED);
    }

    /// @dev An approval counts under the verifier it was made for alone: the same key and members, under a verifier at
    ///      another address, are refused.
    function test_anApprovalIsBoundToItsVerifier() public {
        CompositeKeyVerifier other = new CompositeKeyVerifier();
        bytes memory key = _key(2, _members(_wallet(A), _hashKey("b")));
        bytes memory signature = bytes.concat(_entry(0, A), _hashEntry(1, "b"));
        assertEq(_verify(key, signature), ACCEPTED);
        assertEq(other.verify(key, HASH, signature), REFUSED);
        bytes32 digest = _compositeDigest(address(other), HASH);
        bytes memory theirs = bytes.concat(
            _compositeEntry(0, _sign(A, digest)),
            _compositeEntry(1, abi.encode(keccak256(abi.encode(_slice(_hashKey("b"), 20), digest))))
        );
        assertEq(other.verify(key, HASH, theirs), ACCEPTED);
        assertEq(_verify(key, theirs), REFUSED);
    }

    function test_anotherHashIsRefused() public view {
        bytes memory key = _key(1, _members(_wallet(A)));
        assertEq(composite.verify(key, keccak256("other"), _entry(0, A)), REFUSED);
    }

    // ==================== keys refused ====================

    function test_aThresholdOfZeroOrAboveTheCountIsRefused() public view {
        bytes[] memory members = _members(_wallet(A));
        bytes memory zero = _compositeKey(0, members, "");
        assertEq(_verify(zero, ""), REFUSED);
        assertEq(_verify(zero, _entry(0, A)), REFUSED);
        bytes memory above = _compositeKey(2, members, "");
        assertEq(_verify(above, _entry(0, A)), REFUSED);
        // No members at all.
        assertEq(_verify(_compositeKey(1, new bytes[](0), ""), ""), REFUSED);
        assertEq(_verify(_compositeKey(0, new bytes[](0), ""), ""), REFUSED);
        assertEq(_verify("", ""), REFUSED);
        assertEq(_verify(hex"01", ""), REFUSED);
    }

    /// @dev A zero address names no wallet: a key that holds it is refused, even with a signature that recovers no
    ///      address, and even where it doesn't sign.
    function test_aZeroAddressMemberIsRefused() public view {
        bytes memory key = _key(1, _members(abi.encodePacked(address(0))));
        // A signature from which recovery fails.
        assertEq(_verify(key, _compositeEntry(0, abi.encodePacked(bytes32(0), bytes32(0), uint8(27)))), REFUSED);
        key = _key(1, _members(_wallet(A), abi.encodePacked(address(0))));
        assertEq(_verify(key, _entry(0, A)), REFUSED);
        key = _key(1, _members(abi.encodePacked(address(0)), _wallet(A)));
        assertEq(_verify(key, _entry(1, A)), REFUSED);
    }

    /// @dev A member shorter than an address is no key: a key that holds one is refused, signing or not.
    function test_aMemberShorterThanAnAddressIsRefused() public view {
        for (uint256 length; length < 20; length++) {
            bytes memory short = new bytes(length);
            for (uint256 i; i < length; i++) {
                short[i] = 0x11;
            }
            bytes memory key = _key(1, _members(short));
            assertEq(_verify(key, _compositeEntry(0, "")), REFUSED);
            key = _key(1, _members(_wallet(A), short));
            assertEq(_verify(key, _entry(0, A)), REFUSED, vm.toString(length));
            key = _key(1, _members(short, _wallet(A)));
            assertEq(_verify(key, _entry(1, A)), REFUSED, vm.toString(length));
        }
    }

    // ==================== signatures refused ====================

    /// @dev Entries go in ascending index order, each member's once, no more than the threshold and nothing after.
    function test_entriesOutOfPlaceAreRefused() public view {
        bytes memory key = _key(2, _members(_wallet(A), _wallet(B), _wallet(C)));
        bytes memory a = _entry(0, A);
        bytes memory b = _entry(1, B);
        bytes memory c = _entry(2, C);
        assertEq(_verify(key, bytes.concat(a, b)), ACCEPTED);
        // Out of order.
        assertEq(_verify(key, bytes.concat(b, a)), REFUSED);
        assertEq(_verify(key, bytes.concat(c, a)), REFUSED);
        // Repeated.
        assertEq(_verify(key, bytes.concat(a, a)), REFUSED);
        // Past the last member: a fourth index.
        assertEq(_verify(key, bytes.concat(a, _compositeEntry(3, _sign(C, _digest())))), REFUSED);
        // More than the threshold, and fewer.
        assertEq(_verify(key, bytes.concat(a, b, c)), REFUSED);
        assertEq(_verify(key, a), REFUSED);
        assertEq(_verify(key, ""), REFUSED);
        // Anything after the last entry.
        assertEq(_verify(key, bytes.concat(a, b, hex"00")), REFUSED);
        assertEq(_verify(key, bytes.concat(a, b, _compositeEntry(2, ""))), REFUSED);
    }

    /// @dev A cut key or signature is refused, never reverted on.
    function testFuzz_aCutKeyOrSignatureIsRefused(uint256 keyLength, uint256 signatureLength) public view {
        bytes memory key = _key(2, _members(_wallet(A), _hashKey("b"), _wallet(C)));
        bytes memory signature = bytes.concat(_entry(0, A), _hashEntry(1, "b"));
        assertEq(_verify(key, signature), ACCEPTED);
        keyLength = bound(keyLength, 0, key.length - 1);
        signatureLength = bound(signatureLength, 0, signature.length - 1);
        // Cutting the salt-less key's last member, or anything before it, leaves no whole key.
        assertEq(_verify(_cut(key, keyLength), signature), REFUSED);
        assertEq(_verify(key, _cut(signature, signatureLength)), REFUSED);
    }

    /// @dev Nothing makes it revert: any key and signature get an answer.
    function testFuzz_anyInputIsAnswered(bytes calldata key, bytes32 hash, bytes calldata signature) public view {
        bytes4 answer = composite.verify(key, hash, signature);
        assertTrue(answer == ACCEPTED || answer == REFUSED);
    }

    /// @dev For any threshold of up to six wallets, exactly a threshold of them, any of them, sign.
    function testFuzz_exactlyAThresholdOfAnyMembersSigns(uint8 count, uint8 threshold, uint8 signers) public view {
        count = uint8(bound(count, 1, 6));
        threshold = uint8(bound(threshold, 0, count + 1));
        bytes[] memory members = new bytes[](count);
        for (uint256 i; i < count; i++) {
            members[i] = _wallet(0x1000 + i);
        }
        bytes memory key = _compositeKey(threshold, members, "salt");
        bytes memory signature;
        uint256 signed;
        for (uint256 i; i < count; i++) {
            if (signers >> i & 1 == 0) continue;
            signature = bytes.concat(signature, _entry(i, 0x1000 + i));
            signed++;
        }
        bool valid = threshold != 0 && threshold <= count && signed == threshold;
        assertEq(_verify(key, signature), valid ? ACCEPTED : REFUSED);
    }

    // ==================== member verifiers ====================

    /// @dev A member verifier with no code, that reverts, writes, or answers anything but the selector in one word, is a
    ///      wrong signature, and so the composite key's.
    function test_aMembersVerifierMustAnswerTheSelector() public {
        bytes memory key = _key(1, _members(_hashKey("b")));
        bytes memory signature = _hashEntry(0, "b");
        bytes[8] memory codes = [
            bytes(""), // no code: the call succeeds with no answer
            hex"60006000fd", // reverts
            hex"600160005260206000f3", // answers 1
            hex"63024ad31860005260206000f3", // the selector, but not at the word's start
            hex"63024ad31860e01b6000526004600060f3", // the selector alone, four bytes
            hex"63024ad31860e01b60005260406000f3", // the right word, and another
            hex"63024ad31860e01b60005260206000fd", // the right word, reverted
            hex"600160005563024ad31860e01b60005260206000f3" // writes, then the right word
        ];
        for (uint256 i = 0; i < codes.length; i++) {
            vm.etch(address(hashKeys), codes[i]);
            assertEq(_verify(key, signature), REFUSED, vm.toString(i));
        }
        vm.etch(address(hashKeys), hex"63024ad31860e01b60005260206000f3");
        assertEq(_verify(key, signature), ACCEPTED);
    }

    /// @dev A member verifier that runs out of gas gives no answer, which reads as a wrong signature: only the caller
    ///      who chose the gas is misled. A long answer isn't copied.
    function test_aMembersVerifierOutOfGasOrAnsweringAtLengthReadsAsWrong() public {
        bytes memory key = _key(1, _members(_hashKey("b")));
        bytes memory signature = _hashEntry(0, "b");
        // JUMPDEST PUSH1 0 JUMP: a loop until no gas is left.
        vm.etch(address(hashKeys), hex"5b600056");
        (bool ok, bytes memory answer) =
            address(composite).staticcall{gas: 500_000}(abi.encodeCall(composite.verify, (key, HASH, signature)));
        assertTrue(ok);
        assertEq(abi.decode(answer, (bytes4)), REFUSED);
        // PUSH3 0x0fffff PUSH1 0 RETURN: about a megabyte.
        vm.etch(address(hashKeys), hex"620fffff6000f3");
        uint256 before = gasleft();
        assertEq(_verify(key, signature), REFUSED);
        // The callee pays for its own memory, about 2.2 million; a copy would double it.
        assertLt(before - gasleft(), 3_000_000);
    }

    /// @dev The first member that fails ends the check: no later member's verifier is called.
    function test_theFirstFailingMemberEndsTheCheck() public {
        bytes memory key = _key(2, _members(_wallet(A), _hashKey("b")));
        vm.expectCall(address(hashKeys), abi.encodeWithSelector(IERC7913SignatureVerifier.verify.selector), 0);
        assertEq(_verify(key, bytes.concat(_entry(0, B), _hashEntry(1, "b"))), REFUSED);
    }

    // ==================== helpers ====================

    function _verify(bytes memory key, bytes memory signature) private view returns (bytes4) {
        return composite.verify(key, HASH, signature);
    }

    /// @dev The composite verifier's EIP-712 domain at `verifier`.
    function _domain(address verifier) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
                keccak256("CompositeKeyVerifier"),
                keccak256("1"),
                verifier
            )
        );
    }

    function _digest() private view returns (bytes32) {
        return _compositeDigest(address(composite), HASH);
    }

    function _key(uint8 threshold, bytes[] memory members) private pure returns (bytes memory) {
        return _compositeKey(threshold, members, "");
    }

    function _wallet(uint256 privateKey) private pure returns (bytes memory) {
        return abi.encodePacked(vm.addr(privateKey));
    }

    function _hashKey(string memory name) private view returns (bytes memory) {
        return abi.encodePacked(address(hashKeys), bytes(name));
    }

    function _nested(bytes memory key) private view returns (bytes memory) {
        return abi.encodePacked(address(composite), key);
    }

    /// @dev Member `index`'s entry, `privateKey`'s wallet signing the approval of `HASH`.
    function _entry(uint256 index, uint256 privateKey) private view returns (bytes memory) {
        return _compositeEntry(index, _sign(privateKey, _digest()));
    }

    /// @dev Member `index`'s entry, the hash key `name` signing the approval of `HASH`.
    function _hashEntry(uint256 index, string memory name) private view returns (bytes memory) {
        return _compositeEntry(index, abi.encode(keccak256(abi.encode(bytes(name), _digest()))));
    }

    function _sign(uint256 privateKey, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _members(bytes memory a) private pure returns (bytes[] memory members) {
        members = new bytes[](1);
        members[0] = a;
    }

    function _members(bytes memory a, bytes memory b) private pure returns (bytes[] memory members) {
        members = new bytes[](2);
        (members[0], members[1]) = (a, b);
    }

    function _members(bytes memory a, bytes memory b, bytes memory c) private pure returns (bytes[] memory members) {
        members = new bytes[](3);
        (members[0], members[1], members[2]) = (a, b, c);
    }

    /// @dev `data` from byte `start` on.
    function _slice(bytes memory data, uint256 start) private pure returns (bytes memory part) {
        part = new bytes(data.length - start);
        for (uint256 i; i < part.length; i++) {
            part[i] = data[start + i];
        }
    }

    /// @dev The first `length` bytes of `data`.
    function _cut(bytes memory data, uint256 length) private pure returns (bytes memory part) {
        part = new bytes(length);
        for (uint256 i; i < length; i++) {
            part[i] = data[i];
        }
    }
}
