// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IModule} from "../../src/kernel-7579-plugins/src/interfaces/IERC7579Modules.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";

/// @dev WeightedValidator's owner changes and its approval of several operations, called directly
///      by this test contract as the account.
contract WeightedOwnerChangesTest is WeightedOwnersFixture {
    bytes32 private constant HASH = keccak256("operation");
    bytes32 private constant OTHER_HASH = keccak256("another chain's operation");

    function setUp() public {
        _owners();
        validator.onInstall(_config(ALICE, 0));
    }

    function _message(uint256 key, uint8 kind) private view returns (bytes4) {
        bytes memory approval = _one(key, kind, _rootMessage(HASH, validator.installHash(address(this))));
        return validator.isValidSignatureWithSender(address(0), HASH, approval);
    }

    function _approves(uint256 key, uint8 kind) private returns (bool) {
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        op.signature =
            _one(key, kind, _finalDigest(address(validator), false, HASH, 0, validator.installHash(address(this))));
        return validator.validateUserOp(op, HASH) == 0;
    }

    /// @dev Adding an owner keeps the install hash: an approval the first owner signed before still
    ///      counts, and the new owner's counts alone at threshold 1. The state hash moves.
    function testAddingAnOwnerKeepsEveryApproval() public {
        bytes32 installed = validator.installHash(address(this));
        bytes memory before = _one(ALICE, 0, _rootMessage(HASH, installed));
        bytes32 state = validator.configurationHash(address(this));
        validator.addOwner(_owner(BOB, 1), 1);
        assertEq(validator.installHash(address(this)), installed);
        assertTrue(validator.configurationHash(address(this)) != state);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, before), MAGIC);
        assertEq(_message(BOB, 1), MAGIC);
        assertTrue(_approves(BOB, 1));
        assertTrue(_approves(ALICE, 0));
        (uint24 totalWeight, uint24 threshold,,) = validator.weightedStorage(address(this));
        assertEq(totalWeight, 2);
        assertEq(threshold, 1);
    }

    /// @dev The same changes in the same order give the same state hash, as on every chain.
    function testTheSameChangesGiveTheSameState() public {
        validator.addOwner(_owner(BOB, 1), 1);
        validator.removeOwner(_owner(ALICE, 0));
        bytes32 here = validator.configurationHash(address(this));
        vm.startPrank(address(0xBEEF));
        validator.onInstall(_config(ALICE, 0));
        validator.addOwner(_owner(BOB, 1), 1);
        validator.removeOwner(_owner(ALICE, 0));
        vm.stopPrank();
        assertEq(validator.configurationHash(address(0xBEEF)), here);
    }

    /// @dev A removed owner's approvals stop counting at once; the other owner's stand.
    function testRemovingAnOwnerVoidsOnlyItsApprovals() public {
        validator.addOwner(_owner(BOB, 1), 1);
        bytes32 installed = validator.installHash(address(this));
        bytes memory alice = _one(ALICE, 0, _rootMessage(HASH, installed));
        bytes memory bob = _one(BOB, 1, _rootMessage(HASH, installed));
        validator.removeOwner(_owner(BOB, 1));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, bob), INVALID);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, alice), MAGIC);
        assertFalse(_approves(BOB, 1));
        assertTrue(_approves(ALICE, 0));
        (uint24 weight,, bool removed) = validator.owners(_owner(BOB, 1), address(this));
        assertEq(weight, 0);
        assertTrue(removed);
    }

    /// @dev Removing the first owner listed, or one further down, keeps the rest of the list.
    function testRemovalKeepsTheList() public {
        validator.addOwner(_owner(BOB, 1), 1);
        validator.addOwner(_owner(CAROL, 2), 1);
        validator.removeOwner(_owner(BOB, 1));
        validator.removeOwner(_owner(CAROL, 2));
        (uint24 totalWeight,, address first,) = validator.weightedStorage(address(this));
        assertEq(totalWeight, 1);
        assertEq(first, _owner(ALICE, 0));
        (, address next,) = validator.owners(_owner(ALICE, 0), address(this));
        assertEq(next, address(this));
        validator.onUninstall("");
        assertFalse(validator.isInitialized(address(this)));
    }

    /// @dev A removed owner can't come back under the same install, nor under a later one, so its
    ///      earlier approvals can never count again.
    function testARemovedOwnerNeverReturns() public {
        validator.addOwner(_owner(BOB, 1), 1);
        validator.removeOwner(_owner(BOB, 1));
        vm.expectRevert(WeightedValidator.OwnerWasRemoved.selector);
        validator.addOwner(_owner(BOB, 1), 1);
        validator.onUninstall("");
        vm.expectRevert(WeightedValidator.OwnerWasRemoved.selector);
        validator.onInstall(_config(BOB, 1, bytes32(uint256(1))));
    }

    /// @dev An uninstall clears the owners it removes, and a new install voids every approval
    ///      through its new install hash.
    function testANewInstallVoidsEveryApproval() public {
        bytes memory alice = _one(ALICE, 0, _rootMessage(HASH, validator.installHash(address(this))));
        validator.onUninstall("");
        validator.onInstall(_config(ALICE, 0, bytes32(uint256(1))));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, alice), INVALID);
        assertEq(_message(ALICE, 0), MAGIC);
    }

    function testTheLastOwnerCantBeRemoved() public {
        vm.expectRevert(WeightedValidator.EmptyOwners.selector);
        validator.removeOwner(_owner(ALICE, 0));
    }

    function testRemovalKeepsTheThresholdReachable() public {
        validator.addOwner(_owner(BOB, 1), 1);
        validator.setThreshold(2);
        vm.expectRevert(WeightedValidator.ThresholdExceedsTotalWeight.selector);
        validator.removeOwner(_owner(BOB, 1));
        validator.setThreshold(1);
        validator.removeOwner(_owner(BOB, 1));
    }

    function testOnlyOwnersAreRemovedOrReweighted() public {
        vm.expectRevert(WeightedValidator.NotOwner.selector);
        validator.removeOwner(_owner(BOB, 1));
        vm.expectRevert(WeightedValidator.NotOwner.selector);
        validator.setWeight(_owner(BOB, 1), 1);
    }

    function testAddingChecksTheOwner() public {
        vm.expectRevert(WeightedValidator.OwnerAlreadyEnabled.selector);
        validator.addOwner(_owner(ALICE, 0), 1);
        vm.expectRevert(WeightedValidator.ZeroWeight.selector);
        validator.addOwner(_owner(BOB, 1), 0);
        vm.expectRevert(WeightedValidator.ZeroAddressOwner.selector);
        validator.addOwner(address(0), 1);
        vm.expectRevert(WeightedValidator.OwnerCannotBeSelf.selector);
        validator.addOwner(address(this), 1);
    }

    /// @dev Weights and the threshold move within the owners' total.
    function testWeightsAndThresholdStayReachable() public {
        validator.addOwner(_owner(BOB, 1), 1);
        validator.setWeight(_owner(ALICE, 0), 2);
        validator.setThreshold(3);
        assertFalse(_approves(ALICE, 0));
        vm.expectRevert(WeightedValidator.ThresholdExceedsTotalWeight.selector);
        validator.setWeight(_owner(ALICE, 0), 1);
        vm.expectRevert(WeightedValidator.ThresholdExceedsTotalWeight.selector);
        validator.setThreshold(4);
        vm.expectRevert(WeightedValidator.ZeroThreshold.selector);
        validator.setThreshold(0);
        vm.expectRevert(WeightedValidator.ZeroWeight.selector);
        validator.setWeight(_owner(ALICE, 0), 0);
        validator.setThreshold(2);
        assertTrue(_approves(ALICE, 0));
        (uint24 totalWeight, uint24 threshold,,) = validator.weightedStorage(address(this));
        assertEq(totalWeight, 3);
        assertEq(threshold, 2);
    }

    /// @dev Setting the threshold voids every earlier approval: ALICE's, signed while she alone
    ///      held the account, doesn't count as one of two once 2FA is on, even with BOB's
    ///      approval beside it. A fresh pair does.
    function testAThresholdChangeVoidsEarlierApprovals() public {
        bytes32 before = validator.installHash(address(this));
        bytes memory aliceBefore = _one(ALICE, 0, _rootMessage(HASH, before));
        validator.addOwner(_owner(BOB, 1), 1);
        validator.setThreshold(2);
        bytes32 installed = validator.installHash(address(this));
        assertTrue(installed != before);
        bytes memory bobNow = _one(BOB, 1, _rootMessage(HASH, installed));
        bytes memory aliceNow = _one(ALICE, 0, _rootMessage(HASH, installed));
        // Signers go in ascending order.
        bool aliceFirst = _owner(ALICE, 0) < _owner(BOB, 1);
        bytes memory stale = aliceFirst ? bytes.concat(aliceBefore, bobNow) : bytes.concat(bobNow, aliceBefore);
        bytes memory fresh = aliceFirst ? bytes.concat(aliceNow, bobNow) : bytes.concat(bobNow, aliceNow);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, stale), INVALID);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, fresh), MAGIC);
        // Lowering it again voids the pair too: one approval of a threshold-2 time can't count alone.
        validator.setThreshold(1);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, aliceNow), INVALID);
        assertEq(_message(ALICE, 0), MAGIC);
    }

    /// @dev A raised weight voids every earlier approval; a lowered one keeps them.
    function testOnlyARaisedWeightVoidsEarlierApprovals() public {
        validator.addOwner(_owner(BOB, 1), 1);
        validator.setThreshold(2);
        bytes memory alice = _one(ALICE, 0, _rootMessage(HASH, validator.installHash(address(this))));
        validator.setWeight(_owner(ALICE, 0), 2);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, alice), INVALID);
        alice = _one(ALICE, 0, _rootMessage(HASH, validator.installHash(address(this))));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, alice), MAGIC);
        bytes memory bob = _one(BOB, 1, _rootMessage(HASH, validator.installHash(address(this))));
        validator.setWeight(_owner(ALICE, 0), 1);
        // Kept, though no longer enough alone at threshold 2.
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, alice), INVALID);
        bool aliceFirst = _owner(ALICE, 0) < _owner(BOB, 1);
        assertEq(
            validator.isValidSignatureWithSender(
                address(0), HASH, aliceFirst ? bytes.concat(alice, bob) : bytes.concat(bob, alice)
            ),
            MAGIC
        );
    }

    /// @dev At most 256 owners: an install of more is refused, and so is an addition past them,
    ///      until a removal frees a place.
    function testARootHoldsAtMost256Owners() public {
        uint256 max = validator.MAX_OWNERS();
        assertEq(max, 256);
        for (uint256 i = 1; i < max; i++) {
            validator.addOwner(address(uint160(0x10000 + i)), 1);
        }
        (,,, uint16 count) = validator.weightedStorage(address(this));
        assertEq(count, max);
        vm.expectRevert(WeightedValidator.TooManyOwners.selector);
        validator.addOwner(address(0xFEED), 1);
        validator.removeOwner(address(uint160(0x10001)));
        validator.addOwner(address(0xFEED), 1);
        address[] memory many = new address[](max + 1);
        uint24[] memory weights = new uint24[](max + 1);
        for (uint256 i = 0; i <= max; i++) {
            many[i] = address(uint160(0x20000 + i));
            weights[i] = 1;
        }
        vm.prank(address(0xBEEF));
        vm.expectRevert(WeightedValidator.TooManyOwners.selector);
        validator.onInstall(abi.encode(many, weights, uint24(1), bytes32(0)));
    }

    function testChangesNeedAConfiguration() public {
        vm.startPrank(address(0xBEEF));
        vm.expectRevert(abi.encodeWithSelector(IModule.NotInitialized.selector, address(0xBEEF)));
        validator.addOwner(_owner(BOB, 1), 1);
        vm.expectRevert(abi.encodeWithSelector(IModule.NotInitialized.selector, address(0xBEEF)));
        validator.removeOwner(_owner(ALICE, 0));
        vm.expectRevert(abi.encodeWithSelector(IModule.NotInitialized.selector, address(0xBEEF)));
        validator.setWeight(_owner(ALICE, 0), 1);
        vm.expectRevert(abi.encodeWithSelector(IModule.NotInitialized.selector, address(0xBEEF)));
        validator.setThreshold(1);
        vm.stopPrank();
    }

    // ==================== several operations ====================

    function _leaf(bytes32 userOpHash) private view returns (bytes32) {
        return _finalDigest(address(validator), false, userOpHash, 0, validator.installHash(address(this)));
    }

    function _pair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @dev What owners sign for several operations: the root of their final hashes, without a chain.
    function _operationsDigest(bytes32 root) private view returns (bytes32) {
        return _typedDataHash(
            _weightedDomain(address(validator), false, true),
            keccak256(abi.encode(keccak256("WeightedUserOperations(bytes32 root)"), root))
        );
    }

    function _operationsSignature(bytes32 root, bytes32[] memory proof, bytes memory approvals)
        private
        pure
        returns (bytes memory signature)
    {
        signature = abi.encodePacked(bytes1(0xff), root, uint8(proof.length));
        for (uint256 i; i < proof.length; i++) {
            signature = bytes.concat(signature, proof[i]);
        }
        signature = bytes.concat(signature, approvals);
    }

    /// @dev One approval of two operations' root validates each with its own proof, on its own chain.
    function testOneApprovalCoversOperationsOnSeveralChains() public {
        uint256 home = block.chainid;
        bytes32 here = _leaf(HASH);
        vm.chainId(10);
        bytes32 there = _leaf(OTHER_HASH);
        vm.chainId(home);
        bytes32 root = _pair(here, there);
        bytes memory approvals = _one(ALICE, 0, _operationsDigest(root));
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = there;
        op.signature = _operationsSignature(root, proof, approvals);
        assertEq(validator.validateUserOp(op, HASH), 0);
        vm.chainId(10);
        proof[0] = here;
        op.signature = _operationsSignature(root, proof, approvals);
        assertEq(validator.validateUserOp(op, OTHER_HASH), 0);
        // The same proof doesn't fit an operation the root doesn't hold.
        assertEq(validator.validateUserOp(op, keccak256("unlisted")), 1);
    }

    /// @dev A root the approvals didn't sign, a proof that leads elsewhere, a removed owner's
    ///      approval and a truncated prefix all fail without reverting.
    function testOperationsSignaturesSoftFail() public {
        validator.addOwner(_owner(BOB, 1), 1);
        bytes32 other = keccak256("sibling");
        bytes32 root = _pair(_leaf(HASH), other);
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = other;
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        op.signature = _operationsSignature(root, proof, _one(ALICE, 0, _operationsDigest(keccak256("another"))));
        assertEq(validator.validateUserOp(op, HASH), 1);
        proof[0] = keccak256("wrong sibling");
        op.signature = _operationsSignature(root, proof, _one(ALICE, 0, _operationsDigest(root)));
        assertEq(validator.validateUserOp(op, HASH), 1);
        proof[0] = other;
        bytes memory bob = _one(BOB, 1, _operationsDigest(root));
        op.signature = _operationsSignature(root, proof, bob);
        assertEq(validator.validateUserOp(op, HASH), 0);
        validator.removeOwner(_owner(BOB, 1));
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = abi.encodePacked(bytes1(0xff), root);
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = abi.encodePacked(bytes1(0xff), root, uint8(2), other);
        assertEq(validator.validateUserOp(op, HASH), 1);
    }

    /// @dev A single operation's root is its own final hash, with an empty proof.
    function testASingleOperationNeedsNoProof() public {
        bytes32 root = _leaf(HASH);
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        op.signature = _operationsSignature(root, new bytes32[](0), _one(ALICE, 1, _operationsDigest(root)));
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = _operationsSignature(root, new bytes32[](0), _one(ALICE, 0, _operationsDigest(root)));
        assertEq(validator.validateUserOp(op, HASH), 0);
    }
}
