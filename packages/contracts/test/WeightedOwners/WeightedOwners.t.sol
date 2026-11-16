// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";

contract WeightedOwnersTest is WeightedOwnersFixture {
    bytes32 private constant HASH = keccak256("operation");

    function setUp() public {
        _owners();
    }

    function testEachKeyTypeValidatesBothAdaptersAndStatelessSignatures() public {
        for (uint8 kind; kind < 3; kind++) {
            bytes memory config = _config(ALICE, kind);
            validator.onInstall(config);
            signer.onInstall(bytes.concat(ID, config));
            PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
            op.signature = _one(ALICE, kind, _finalDigest(address(validator), false, HASH, 0, 1));
            assertEq(validator.validateUserOp(op, HASH), 0);
            op.signature = _one(ALICE, kind, _finalDigest(address(signer), true, HASH, 0, 1));
            assertEq(signer.checkUserOpSignature(ID, op, HASH), 0);
            bytes memory rootMessage = _one(ALICE, kind, _rootMessage(HASH, 1));
            assertEq(validator.isValidSignatureWithSender(address(0), HASH, rootMessage), MAGIC);
            bytes memory permissionMessage = _one(ALICE, kind, _permissionMessage(ID, HASH, 1));
            assertEq(signer.checkSignature(ID, address(0), HASH, permissionMessage), MAGIC);
            // The stateless paths prove the bare hash against the configuration the caller supplies.
            bytes memory signature = _one(ALICE, kind, HASH);
            assertTrue(signer.validateSignatureWithData(HASH, signature, config));
            assertTrue(signer.validateSignatureWithDataWithSender(address(0), HASH, signature, config));
            validator.onUninstall("");
            signer.onUninstall(bytes.concat(ID));
            // Fresh modules keep the first-install epoch assertion above independent of the loop.
            _owners();
        }
    }

    function testAllMixedPairsReachThresholdOnlyTogether() public {
        validator.onInstall(_mixedConfig(2));
        signer.onInstall(bytes.concat(ID, _mixedConfig(2)));
        uint256[3] memory keys = [ALICE, BOB, CAROL];
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        for (uint8 a; a < 3; a++) {
            op.signature = _one(keys[a], a, _finalDigest(address(validator), false, HASH, 0, 1));
            assertEq(validator.validateUserOp(op, HASH), 1);
            for (uint8 b; b < 3; b++) {
                op.signature = _two(
                    keys[a],
                    a,
                    keys[b],
                    b,
                    _proposal(address(validator), false, op, 0, 1),
                    _finalDigest(address(validator), false, HASH, 0, 1)
                );
                assertEq(validator.validateUserOp(op, HASH), a == b ? 1 : 0);
                op.signature = _two(
                    keys[a],
                    a,
                    keys[b],
                    b,
                    _proposal(address(signer), true, op, ID, 1),
                    _finalDigest(address(signer), true, HASH, 0, 1)
                );
                assertEq(signer.checkUserOpSignature(ID, op, HASH), a == b ? 1 : 0);
            }
        }
    }

    function testP256RepresentationsCannotDoubleCountTheSameKey() public {
        validator.onInstall(_mixedConfig(2));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = _two(
            BOB,
            1,
            BOB,
            2,
            _proposal(address(validator), false, op, 0, 1),
            _finalDigest(address(validator), false, HASH, 0, 1)
        );
        assertEq(validator.validateUserOp(op, HASH), 1);
    }

    function testFinalApprovalIsRequiredEvenWhenProposalsReachThreshold() public {
        validator.onInstall(_mixedConfig(1));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = _two(ALICE, 0, BOB, 1, _proposal(address(validator), false, op, 0, 1), bytes32(0));
        assertEq(validator.validateUserOp(op, HASH), 1);
    }

    function testDuplicateAndUnsortedMessageApprovalsNeverAddWeight() public {
        validator.onInstall(_mixedConfig(2));
        bytes32 message = _rootMessage(HASH, 1);
        bytes memory duplicate = _two(ALICE, 0, ALICE, 0, message, message);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, duplicate), INVALID);
        bytes memory sorted = _owner(ALICE, 0) < _owner(BOB, 1)
            ? _two(ALICE, 0, BOB, 1, message, message)
            : _two(BOB, 1, ALICE, 0, message, message);
        bytes memory reversed = _owner(ALICE, 0) > _owner(BOB, 1)
            ? _two(ALICE, 0, BOB, 1, message, message)
            : _two(BOB, 1, ALICE, 0, message, message);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, sorted), MAGIC);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, reversed), INVALID);
    }

    function testRotationClearsOwnersAndInvalidatesOldOperationEpoch() public {
        validator.onInstall(_config(ALICE, 0));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = _one(ALICE, 0, _finalDigest(address(validator), false, HASH, 0, 1));
        validator.onUninstall("");
        assertFalse(validator.isInitialized(address(this)));
        (uint24 weight, address next) = validator.guardian(_owner(ALICE, 0), address(this));
        assertEq(weight, 0);
        assertEq(next, address(0));
        validator.onInstall(_config(ALICE, 0));
        assertEq(validator.configurationEpoch(address(this)), 2);
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = _one(ALICE, 0, _finalDigest(address(validator), false, HASH, 0, 2));
        assertEq(validator.validateUserOp(op, HASH), 0);
    }

    function testNonGuardianMessageApprovalSoftFailsForBothAdaptersAndStatelessPaths() public {
        bytes memory config = _config(ALICE, 0);
        validator.onInstall(config);
        signer.onInstall(bytes.concat(ID, config));
        // An unknown first signer must fail even when a valid last signer alone meets threshold.
        bytes32 rootMessage = _rootMessage(HASH, 1);
        bytes32 permissionMessage = _permissionMessage(ID, HASH, 1);
        assertEq(
            validator.isValidSignatureWithSender(address(0), HASH, _two(BOB, 0, ALICE, 0, rootMessage, rootMessage)),
            INVALID
        );
        assertEq(
            signer.checkSignature(ID, address(0), HASH, _two(BOB, 0, ALICE, 0, permissionMessage, permissionMessage)),
            INVALID
        );
        bytes memory signature = _two(BOB, 0, ALICE, 0, HASH, HASH);
        assertFalse(signer.validateSignatureWithData(HASH, signature, config));
        assertFalse(signer.validateSignatureWithDataWithSender(address(0), HASH, signature, config));
    }

    function testNonGuardianUserOpProposalStillRevertsForBothAdapters() public {
        validator.onInstall(_config(ALICE, 0));
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = _two(
            BOB,
            0,
            ALICE,
            0,
            _proposal(address(validator), false, op, 0, 1),
            _finalDigest(address(validator), false, HASH, 0, 1)
        );
        vm.expectRevert(WeightedValidator.ZeroWeightSigner.selector);
        validator.validateUserOp(op, HASH);
        op.signature = _two(
            BOB,
            0,
            ALICE,
            0,
            _proposal(address(signer), true, op, ID, 1),
            _finalDigest(address(signer), true, HASH, 0, 1)
        );
        vm.expectRevert(WeightedSigner.ZeroWeightSigner.selector);
        signer.checkUserOpSignature(ID, op, HASH);
    }

    function testPermissionAndAccountStorageAreIsolated() public {
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        bytes memory signature = _one(ALICE, 0, _permissionMessage(ID, HASH, 1));
        assertEq(signer.checkSignature(ID, address(0), HASH, signature), MAGIC);
        assertEq(signer.checkSignature(bytes32(uint256(2)), address(0), HASH, signature), INVALID);
        vm.prank(address(0xBEEF));
        assertEq(signer.checkSignature(ID, address(0), HASH, signature), INVALID);
        signer.onUninstall(bytes.concat(ID));
        assertEq(signer.checkSignature(ID, address(0), HASH, signature), INVALID);
    }

    function testInvalidConfigurationAndDuplicateP256IdRevert() public {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(BOB, 1);
        owners[1] = _owner(BOB, 2);
        weights[0] = 1;
        weights[1] = 1;
        vm.expectRevert(WeightedValidator.GuardianAlreadyEnabled.selector);
        validator.onInstall(abi.encode(owners, weights, uint24(2)));
        assertEq(validator.configurationEpoch(address(this)), 0);
        vm.expectRevert(WeightedSigner.GuardianAlreadyEnabled.selector);
        signer.onInstall(bytes.concat(ID, abi.encode(owners, weights, uint24(2))));
        owners[1] = _owner(ALICE, 0);
        vm.expectRevert(WeightedValidator.ZeroThreshold.selector);
        validator.onInstall(abi.encode(owners, weights, uint24(0)));
        vm.expectRevert(WeightedValidator.ThresholdExceedsTotalWeight.selector);
        validator.onInstall(abi.encode(owners, weights, uint24(3)));
    }

    function testDummyLastApprovalSoftFailsForEveryKeyType() public {
        validator.onInstall(_mixedConfig(1));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        uint256[3] memory keys = [ALICE, BOB, CAROL];
        for (uint8 kind; kind < 3; kind++) {
            op.signature = _one(keys[kind], kind, bytes32(0));
            assertEq(validator.validateUserOp(op, HASH), 1);
        }
    }

    function testUninstalledValidatorAndEmptyApprovalsFail() public {
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        assertEq(validator.validateUserOp(op, HASH), 1);
        validator.onInstall(_mixedConfig(1));
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = "";
        assertEq(validator.validateUserOp(op, HASH), 1);
    }

    /// @dev An empty configuration uninstalls as a no-op on both adapters, and an empty one
    ///      still refuses every approval.
    function testEmptyConfigurationUninstallsAsANoOp() public {
        validator.onUninstall("");
        signer.onUninstall(bytes.concat(ID));
        validator.onInstall(_config(ALICE, 0));
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        validator.onUninstall("");
        validator.onUninstall("");
        signer.onUninstall(bytes.concat(ID));
        signer.onUninstall(bytes.concat(ID));

        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = _one(ALICE, 0, _finalDigest(address(validator), false, HASH, 0, 1));
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = _one(ALICE, 0, _finalDigest(address(signer), true, HASH, 0, 1));
        assertEq(signer.checkUserOpSignature(ID, op, HASH), 1);

        validator.onInstall(_config(BOB, 1));
        signer.onInstall(bytes.concat(ID, _config(BOB, 1)));
        assertEq(validator.configurationEpoch(address(this)), 2);
        assertEq(signer.configurationEpoch(ID, address(this)), 2);
        op.signature = _one(BOB, 1, _finalDigest(address(validator), false, HASH, 0, 2));
        assertEq(validator.validateUserOp(op, HASH), 0);
    }

    /// @dev Each install reports its epoch, threshold and total weight; the signer's events carry
    ///      the permission id.
    function testInstallsReportTheirConfiguration() public {
        vm.expectEmit(address(validator));
        emit WeightedValidator.ConfigurationInstalled(address(this), 1, 2, 3);
        validator.onInstall(_mixedConfig(2));

        vm.expectEmit(address(signer));
        emit WeightedSigner.GuardianAdded(ID, _owner(ALICE, 0), address(this), 1);
        vm.expectEmit(address(signer));
        emit WeightedSigner.ConfigurationInstalled(ID, address(this), 1, 2, 3);
        signer.onInstall(bytes.concat(ID, _mixedConfig(2)));

        vm.expectEmit(address(signer));
        emit WeightedSigner.GuardianRemoved(ID, _owner(CAROL, 2), address(this));
        signer.onUninstall(bytes.concat(ID));
    }

    /// @dev A final approval that recovers no owner address soft-fails, alone or after proposals.
    function testAFinalApprovalOfNoAddressSoftFails() public {
        validator.onInstall(_mixedConfig(2));
        bytes memory nobody = abi.encodePacked(uint8(0), bytes32(0), bytes32(0), uint8(27));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = nobody;
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = bytes.concat(_one(ALICE, 0, _proposal(address(validator), false, op, bytes32(0), 1)), nobody);
        assertEq(validator.validateUserOp(op, HASH), 1);
    }

    function testFuzzOneSignerCannotSatisfyMoreThanItsWeight(uint24 weight, uint24 extra) public {
        weight = uint24(bound(weight, 1, type(uint24).max - 1));
        extra = uint24(bound(extra, 1, type(uint24).max - weight));
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 1);
        weights[0] = weight;
        weights[1] = extra;
        validator.onInstall(abi.encode(owners, weights, weight + extra));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = _two(
            ALICE,
            0,
            ALICE,
            0,
            _proposal(address(validator), false, op, 0, 1),
            _finalDigest(address(validator), false, HASH, 0, 1)
        );
        assertEq(validator.validateUserOp(op, HASH), 1);
    }

    function testCompressedKeysOfBothParitiesVerify() public view {
        bool[2] memory seen;
        for (uint256 key = 1; key < 64 && !(seen[0] && seen[1]); key++) {
            (, uint256 y) = vm.publicKeyP256(key);
            seen[y & 1] = true;
            for (uint8 kind = 1; kind < 3; kind++) {
                assertTrue(signer.validateSignatureWithData(HASH, _one(key, kind, HASH), _config(key, kind)));
            }
        }
        assertTrue(seen[0] && seen[1]);
    }

    function testMalformedPackedApprovalsSoftFail() public {
        validator.onInstall(_config(BOB, 1));
        bytes memory good = _one(BOB, 1, _rootMessage(HASH, 1));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, good), MAGIC);
        bytes[] memory bad = new bytes[](6);
        bad[0] = bytes.concat(good, hex"00");
        bad[1] = _truncated(good, 1);
        bad[2] = _withByte(good, 1, 0x04);
        bad[3] = _withByte(good, 1, good[1] ^ 0x01);
        bad[4] = _withByte(good, 0, 0x03);
        bad[5] = _withByte(good, good.length - 2, good[good.length - 2] ^ 0x01);
        for (uint256 i; i < bad.length; i++) {
            assertEq(validator.isValidSignatureWithSender(address(0), HASH, bad[i]), INVALID);
        }
    }

    /// @dev A lone approval refused at 2-of-2 stays refused after the owners lower the threshold, and
    ///      an approval from a threshold-1 configuration cannot be completed by an owner added later.
    function testOwnerChangeVoidsRootMessageApprovals() public {
        (uint256 low, uint8 lowKind, uint256 high, uint8 highKind) =
            _owner(ALICE, 0) < _owner(BOB, 1) ? (ALICE, 0, BOB, 1) : (BOB, 1, ALICE, 0);
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 1);
        weights[0] = 1;
        weights[1] = 1;
        validator.onInstall(abi.encode(owners, weights, uint24(2)));
        bytes memory stale = _one(ALICE, 0, _rootMessage(HASH, 1));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, stale), INVALID);
        validator.onUninstall("");
        validator.onInstall(abi.encode(owners, weights, uint24(1)));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, stale), INVALID);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, _one(ALICE, 0, _rootMessage(HASH, 2))), MAGIC);

        // Threshold raised: an approval from the threshold-1 epoch plus the new owner's falls short.
        validator.onUninstall("");
        validator.onInstall(_config(low, lowKind));
        bytes memory before = _approval(low, lowKind, _rootMessage(HASH, 3));
        validator.onUninstall("");
        validator.onInstall(abi.encode(owners, weights, uint24(2)));
        bytes memory completed = bytes.concat(before, _approval(high, highKind, _rootMessage(HASH, 4)));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, completed), INVALID);
        bytes32 current = _rootMessage(HASH, 4);
        assertEq(
            validator.isValidSignatureWithSender(
                address(0), HASH, _two(low, lowKind, high, highKind, current, current)
            ),
            MAGIC
        );
    }

    /// @dev A permission's message approvals die with a same-id reinstall and never serve another id.
    function testReinstallVoidsPermissionMessageApprovals() public {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(CAROL, 2);
        weights[0] = 1;
        weights[1] = 1;
        signer.onInstall(bytes.concat(ID, abi.encode(owners, weights, uint24(2))));
        bytes memory stale = _one(ALICE, 0, _permissionMessage(ID, HASH, 1));
        assertEq(signer.checkSignature(ID, address(0), HASH, stale), INVALID);
        signer.onUninstall(bytes.concat(ID));
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        assertEq(signer.checkSignature(ID, address(0), HASH, stale), INVALID);
        bytes memory fresh = _one(ALICE, 0, _permissionMessage(ID, HASH, 2));
        assertEq(signer.checkSignature(ID, address(0), HASH, fresh), MAGIC);
        bytes32 other = bytes32(bytes4(0x00000002));
        signer.onInstall(bytes.concat(other, _config(ALICE, 0)));
        assertEq(signer.checkSignature(other, address(0), HASH, fresh), INVALID);
    }

    /// @dev Kernel passes `bytes32(bytes4 permissionId)`, so an id with low bytes set is refused.
    function testSignerRefusesIdsKernelCannotReach() public {
        bytes32 unreachable = bytes32(uint256(2));
        vm.expectRevert(abi.encodeWithSelector(WeightedSigner.InvalidPermissionId.selector, unreachable));
        signer.onInstall(bytes.concat(unreachable, _config(ALICE, 0)));
        unreachable = bytes32(bytes.concat(bytes4(0x12345678), bytes28(uint224(1))));
        vm.expectRevert(abi.encodeWithSelector(WeightedSigner.InvalidPermissionId.selector, unreachable));
        signer.onInstall(bytes.concat(unreachable, _config(ALICE, 0)));
    }

    function testUninstallEmitsConfigurationRemovedWithTheEpoch() public {
        validator.onInstall(_config(ALICE, 0));
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        vm.expectEmit(address(validator));
        emit WeightedValidator.GuardianRemoved(_owner(ALICE, 0), address(this));
        vm.expectEmit(address(validator));
        emit WeightedValidator.ConfigurationRemoved(address(this), 1);
        validator.onUninstall("");
        vm.expectEmit(address(signer));
        emit WeightedSigner.GuardianRemoved(ID, _owner(ALICE, 0), address(this));
        vm.expectEmit(address(signer));
        emit WeightedSigner.ConfigurationRemoved(ID, address(this), 1);
        signer.onUninstall(bytes.concat(ID));
        vm.recordLogs();
        validator.onUninstall("");
        signer.onUninstall(bytes.concat(ID));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function _truncated(bytes memory data, uint256 cut) private pure returns (bytes memory result) {
        result = new bytes(data.length - cut);
        for (uint256 i; i < result.length; i++) {
            result[i] = data[i];
        }
    }

    function _withByte(bytes memory data, uint256 index, bytes1 value) private pure returns (bytes memory result) {
        result = bytes.concat(data);
        result[index] = value;
    }

    function testFuzzMalformedApprovalsCannotAuthorize(bytes calldata signature) public {
        validator.onInstall(_config(ALICE, 0));
        try validator.isValidSignatureWithSender(address(0), HASH, signature) returns (bytes4 result) {
            assertEq(result, INVALID);
        } catch {}
    }
}
