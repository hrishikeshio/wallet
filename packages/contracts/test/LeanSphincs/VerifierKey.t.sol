// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {WeightedThresholdBase} from "../../src/base/WeightedThresholdBase.sol";
import {IERC7913SignatureVerifier} from "../../src/interfaces/IERC7913SignatureVerifier.sol";
import {LeanSphincsTestSigner} from "../utils/LeanSphincsTestSigner.sol";

/// @dev WeightedThresholdBase with one configuration, set by the test.
contract WeightedApprovals is WeightedThresholdBase {
    error ZeroWeight();
    error NotSorted();

    mapping(address signer => uint256) public weights;

    function set(address signer, uint256 weight) external {
        weights[signer] = weight;
    }

    function verify(bytes32 hash, bytes calldata approvals, uint256 threshold) external view returns (bool) {
        return _verifySorted(0, address(this), hash, approvals, threshold);
    }

    function verifyOperation(bytes32 proposal, bytes32 hash, bytes calldata approvals, uint256 threshold)
        external
        view
        returns (bool)
    {
        return _verifyUserOp(0, address(this), proposal, hash, approvals, threshold);
    }

    function _weightOf(bytes32, address, address signer) internal view override returns (uint256) {
        return weights[signer];
    }

    function _revertZeroWeightSigner() internal pure override {
        revert ZeroWeight();
    }

    function _revertSignersNotSorted() internal pure override {
        revert NotSorted();
    }
}

/// @dev Accepts any signature of one key.
contract AgreeingVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return IERC7913SignatureVerifier.verify.selector;
    }
}

/// @notice Keys a verifier contract checks (approval kind 1), with real leanSPHINCS signatures.
contract VerifierKeyTest is Test {
    bytes32 private constant HASH = keccak256("approved");

    WeightedApprovals private approvals;
    LeanSphincsVerifier private verifier;
    LeanSphincsTestSigner private signer;
    bytes private signature;

    function setUp() public {
        approvals = new WeightedApprovals();
        verifier = new LeanSphincsVerifier();
        signer = new LeanSphincsTestSigner(keccak256("leanSPHINCS test key"));
        signature = signer.sign(HASH);
        approvals.set(_id(address(verifier), _key()), 1);
    }

    function test_aRightSignatureCounts() public view {
        assertTrue(approvals.verify(HASH, _approval(address(verifier), _key(), signature), 1));
        assertTrue(approvals.verifyOperation(0, HASH, _approval(address(verifier), _key(), signature), 1));
    }

    function test_aWrongSignatureDoesNot() public {
        assertFalse(approvals.verify(keccak256("other"), _approval(address(verifier), _key(), signature), 1));
        bytes memory other = new LeanSphincsTestSigner(keccak256("another key")).sign(HASH);
        assertFalse(approvals.verify(HASH, _approval(address(verifier), _key(), other), 1));
        signature[4000] ^= 0x01;
        assertFalse(approvals.verify(HASH, _approval(address(verifier), _key(), signature), 1));
        assertFalse(approvals.verifyOperation(0, HASH, _approval(address(verifier), _key(), signature), 1));
    }

    /// @dev The owner commits to its verifier: a verifier that accepts anything counts for nobody but an owner that
    ///      names it.
    function test_anotherVerifierIsAnotherOwner() public {
        address agreeing = address(new AgreeingVerifier());
        assertFalse(approvals.verify(HASH, _approval(agreeing, _key(), signature), 1));
        assertFalse(approvals.verifyOperation(0, HASH, _approval(agreeing, _key(), signature), 1));
        approvals.set(_id(agreeing, _key()), 1);
        assertTrue(approvals.verify(HASH, _approval(agreeing, _key(), ""), 1));
        assertFalse(approvals.verify(HASH, _approval(agreeing, abi.encodePacked(keccak256("other")), ""), 1));
    }

    function test_oneKeyCountsOnce() public view {
        bytes memory one = _approval(address(verifier), _key(), signature);
        assertFalse(approvals.verify(HASH, bytes.concat(one, one), 2));
        assertFalse(approvals.verifyOperation(HASH, HASH, bytes.concat(one, one), 2));
    }

    function test_itAddsUpWithAnotherKind() public {
        (address plain, uint256 secret) = makeAddrAndKey("plain");
        approvals.set(plain, 1);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(secret, HASH);
        bytes memory first = _approval(address(verifier), _key(), signature);
        bytes memory second = abi.encodePacked(uint8(0), r, s, v);
        bool sorted = _id(address(verifier), _key()) < plain;
        bytes memory both = sorted ? bytes.concat(first, second) : bytes.concat(second, first);
        assertTrue(approvals.verify(HASH, both, 2));
        assertTrue(approvals.verifyOperation(HASH, HASH, both, 2));
        assertFalse(approvals.verify(HASH, sorted ? bytes.concat(second, first) : bytes.concat(first, second), 2));
    }

    /// @dev One rule for every key: the low 20 bytes of the hash of its ERC-7913 signer, the verifier and then the key.
    function test_itsIdIsTheDocumentedOne() public view {
        bytes memory erc7913Signer = abi.encodePacked(address(verifier), signer.publicKey());
        assertEq(erc7913Signer.length, 52);
        assertEq(_id(address(verifier), _key()), address(uint160(uint256(keccak256(erc7913Signer)))));
        assertEq(approvals.weights(address(uint160(uint256(keccak256(erc7913Signer))))), 1);
    }

    /// @dev A bare address names no key: ERC-7913 reads it as an account, which signs as a wallet here.
    function test_aVerifierAloneIsNoSigner() public {
        address agreeing = address(new AgreeingVerifier());
        approvals.set(_id(agreeing, ""), 1);
        assertFalse(approvals.verify(HASH, _approval(agreeing, "", signature), 1));
        approvals.set(_id(agreeing, hex"00"), 1);
        assertTrue(approvals.verify(HASH, _approval(agreeing, hex"00", signature), 1));
    }

    /// @dev Only two kinds of approval exist.
    function testFuzz_otherKindsAreRefused(uint8 kind) public view {
        vm.assume(kind > 1);
        bytes memory approval = _approval(address(verifier), _key(), signature);
        approval[0] = bytes1(kind);
        assertFalse(approvals.verify(HASH, approval, 1));
        assertFalse(approvals.verifyOperation(0, HASH, approval, 1));
    }

    function test_anAnswerMustBeTheMagicWord() public {
        bytes memory approval = _approval(address(verifier), _key(), signature);
        bytes[7] memory codes = [
            bytes(""), // no code: the call succeeds with no answer
            hex"60006000fd", // reverts
            hex"600160005260206000f3", // answers 1
            hex"63024ad31860005260206000f3", // the selector, but not at the word's start
            hex"63024ad31860e01b6000526004600060f3", // the selector alone, four bytes
            hex"63024ad31860e01b60005260406000f3", // the right word, and another
            hex"63024ad31860e01b60005260206000fd" // the right word, reverted
        ];
        for (uint256 i = 0; i < codes.length; i++) {
            vm.etch(address(verifier), codes[i]);
            assertFalse(approvals.verify(HASH, approval, 1), vm.toString(i));
        }
        vm.etch(address(verifier), hex"63024ad31860e01b60005260206000f3");
        assertTrue(approvals.verify(HASH, approval, 1));
    }

    /// @dev A long answer is not copied, so it can't cost the caller memory.
    function test_aLongAnswerCostsNoMemory() public {
        // PUSH3 0x0fffff PUSH1 0 RETURN: about a megabyte.
        vm.etch(address(verifier), hex"620fffff6000f3");
        bytes memory approval = _approval(address(verifier), _key(), signature);
        uint256 before = gasleft();
        assertFalse(approvals.verify(HASH, approval, 1));
        // The callee pays for its own memory, about 2.2 million; a copy would double it.
        assertLt(before - gasleft(), 3_000_000);
    }

    /// @dev Approvals sent to a verifier that tries to change state are refused: the call is static.
    function test_aVerifierCannotChangeState() public {
        // PUSH1 1 PUSH1 0 SSTORE, then the right answer.
        vm.etch(address(verifier), hex"600160005563024ad31860e01b60005260206000f3");
        assertFalse(approvals.verify(HASH, _approval(address(verifier), _key(), signature), 1));
    }

    function testFuzz_truncatedApprovalsAreRefused(uint256 length) public view {
        bytes memory whole = _approval(address(verifier), _key(), signature);
        length = bound(length, 1, whole.length - 1);
        assembly ("memory-safe") {
            mstore(whole, length)
        }
        assertFalse(approvals.verify(HASH, whole, 1));
        assertFalse(approvals.verifyOperation(0, HASH, whole, 1));
    }

    function testFuzz_trailingBytesAreRefused(bytes calldata extra) public view {
        vm.assume(extra.length > 0);
        bytes memory whole = bytes.concat(_approval(address(verifier), _key(), signature), extra);
        assertFalse(approvals.verify(HASH, whole, 1));
    }

    /// @dev A message's signature ends with the approval that reaches the threshold: one more, even well formed,
    ///      is refused, so the signature has no part that no check reads.
    function test_anApprovalAfterTheThresholdIsRefused() public {
        bytes memory approval = _approval(address(verifier), _key(), signature);
        assertTrue(approvals.verify(HASH, approval, 1));
        (address plain, uint256 secret) = makeAddrAndKey("plain");
        approvals.set(plain, 1);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(secret, HASH);
        bytes memory wallet = abi.encodePacked(uint8(0), r, s, v);
        bool keyFirst = _id(address(verifier), _key()) < plain;
        bytes memory both = keyFirst ? bytes.concat(approval, wallet) : bytes.concat(wallet, approval);
        assertTrue(approvals.verify(HASH, both, 2));
        assertFalse(approvals.verify(HASH, both, 1));
        // Junk that parses: a wallet's approval of nothing, and a key under a verifier with no code.
        bytes memory junk = abi.encodePacked(uint8(0), bytes32(0), bytes32(0), uint8(27));
        assertFalse(approvals.verify(HASH, bytes.concat(approval, junk), 1));
        junk = _approval(address(0xdead), hex"00", "");
        assertFalse(approvals.verify(HASH, bytes.concat(approval, junk), 1));
    }

    /// @dev A verifier is asked only about a signer that holds weight: any other approval fails before any call.
    function test_onlyAnOwnersVerifierIsCalled() public {
        address agreeing = address(new AgreeingVerifier());
        vm.expectCall(agreeing, abi.encodeWithSelector(IERC7913SignatureVerifier.verify.selector), 0);
        assertFalse(approvals.verify(HASH, _approval(agreeing, _key(), signature), 1));
        assertFalse(approvals.verifyOperation(0, HASH, _approval(agreeing, _key(), signature), 1));
    }

    /// @dev A verifier that runs out of gas gives no answer, which reads as a wrong signature: only the caller who
    ///      chose the gas is misled.
    function test_aVerifierOutOfGasReadsAsWrong() public view {
        bytes memory call_ =
            abi.encodeCall(WeightedApprovals.verify, (HASH, _approval(address(verifier), _key(), signature), 1));
        (bool ok, bytes memory answer) = address(approvals).staticcall{gas: 120_000}(call_);
        assertTrue(ok);
        assertFalse(abi.decode(answer, (bool)));
        (ok, answer) = address(approvals).staticcall{gas: 1_000_000}(call_);
        assertTrue(ok && abi.decode(answer, (bool)));
    }

    function testFuzz_malformedApprovalsAreRefused(bytes calldata rest) public view {
        assertFalse(approvals.verify(HASH, bytes.concat(hex"01", rest), 1));
        assertFalse(approvals.verifyOperation(0, HASH, bytes.concat(hex"01", rest), 1));
    }

    function test_theLongestKeyAndSignatureFit() public {
        address agreeing = address(new AgreeingVerifier());
        bytes memory key = new bytes(type(uint16).max - 20);
        approvals.set(_id(agreeing, key), 1);
        assertTrue(approvals.verify(HASH, _approval(agreeing, key, new bytes(type(uint16).max)), 1));
    }

    function _key() private view returns (bytes memory) {
        return abi.encodePacked(signer.publicKey());
    }

    function _approval(address by, bytes memory key, bytes memory signed) private pure returns (bytes memory) {
        return abi.encodePacked(uint8(1), uint16(20 + key.length), by, key, uint16(signed.length), signed);
    }

    function _id(address by, bytes memory key) private pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(by, key)))));
    }
}
