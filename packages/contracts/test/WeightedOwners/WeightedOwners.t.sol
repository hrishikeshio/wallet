// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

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
            bytes32 configuration = keccak256(config);
            op.signature = _one(ALICE, kind, _finalDigest(address(validator), false, HASH, 0, configuration));
            assertEq(validator.validateUserOp(op, HASH), 0);
            op.signature = _one(ALICE, kind, _finalDigest(address(signer), true, HASH, 0, configuration));
            assertEq(signer.checkUserOpSignature(ID, op, HASH), 0);
            bytes memory rootMessage = _one(ALICE, kind, _rootMessage(HASH, configuration));
            assertEq(validator.isValidSignatureWithSender(address(0), HASH, rootMessage), MAGIC);
            bytes memory permissionMessage = _one(ALICE, kind, _permissionMessage(ID, HASH, configuration));
            assertEq(signer.checkSignature(ID, address(0), HASH, permissionMessage), MAGIC);
            // The stateless paths prove the bare hash against the configuration the caller supplies.
            bytes memory signature = _one(ALICE, kind, HASH);
            assertTrue(signer.validateSignatureWithData(HASH, signature, config));
            assertTrue(signer.validateSignatureWithDataWithSender(address(0), HASH, signature, config));
            validator.onUninstall("");
            signer.onUninstall(bytes.concat(ID));
            _owners();
        }
    }

    function testAllMixedPairsReachThresholdOnlyTogether() public {
        validator.onInstall(_mixedConfig(2));
        signer.onInstall(bytes.concat(ID, _mixedConfig(2)));
        bytes32 configuration = keccak256(_mixedConfig(2));
        uint256[3] memory keys = [ALICE, BOB, CAROL];
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        for (uint8 a; a < 3; a++) {
            op.signature = _one(keys[a], a, _finalDigest(address(validator), false, HASH, 0, configuration));
            assertEq(validator.validateUserOp(op, HASH), 1);
            for (uint8 b; b < 3; b++) {
                op.signature = _two(
                    keys[a],
                    a,
                    keys[b],
                    b,
                    _proposal(address(validator), false, op, 0, configuration),
                    _finalDigest(address(validator), false, HASH, 0, configuration)
                );
                assertEq(validator.validateUserOp(op, HASH), a == b ? 1 : 0);
                op.signature = _two(
                    keys[a],
                    a,
                    keys[b],
                    b,
                    _proposal(address(signer), true, op, ID, configuration),
                    _finalDigest(address(signer), true, HASH, 0, configuration)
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
            _proposal(address(validator), false, op, 0, keccak256(_mixedConfig(2))),
            _finalDigest(address(validator), false, HASH, 0, keccak256(_mixedConfig(2)))
        );
        assertEq(validator.validateUserOp(op, HASH), 1);
    }

    function testFinalApprovalIsRequiredEvenWhenProposalsReachThreshold() public {
        validator.onInstall(_mixedConfig(1));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature =
            _two(ALICE, 0, BOB, 1, _proposal(address(validator), false, op, 0, keccak256(_mixedConfig(1))), bytes32(0));
        assertEq(validator.validateUserOp(op, HASH), 1);
    }

    function testDuplicateAndUnsortedMessageApprovalsNeverAddWeight() public {
        validator.onInstall(_mixedConfig(2));
        bytes32 message = _rootMessage(HASH, keccak256(_mixedConfig(2)));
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

    /// @dev Reinstalling the same owner under a new salt clears the owners and voids every approval
    ///      of the earlier configuration, on both adapters, as upstream's epoch did.
    function testNewSaltVoidsApprovalsOfTheSameOwners() public {
        bytes memory first = _config(ALICE, 0);
        bytes memory second = _config(ALICE, 0, bytes32(uint256(1)));
        validator.onInstall(first);
        signer.onInstall(bytes.concat(ID, first));
        bytes[4] memory stale = _approvalsUnder(keccak256(first));
        _assertApprovals(stale, true);
        validator.onUninstall("");
        signer.onUninstall(bytes.concat(ID));
        assertFalse(validator.isInitialized(address(this)));
        assertEq(validator.configurationHash(address(this)), bytes32(0));
        assertEq(signer.configurationHash(ID, address(this)), bytes32(0));
        (uint24 weight, address next) = validator.guardian(_owner(ALICE, 0), address(this));
        assertEq(weight, 0);
        assertEq(next, address(0));

        validator.onInstall(second);
        signer.onInstall(bytes.concat(ID, second));
        assertEq(validator.configurationHash(address(this)), keccak256(second));
        assertEq(signer.configurationHash(ID, address(this)), keccak256(second));
        _assertApprovals(stale, false);
        _assertApprovals(_approvalsUnder(keccak256(second)), true);
    }

    /// @dev ALICE's operation and message approvals for both adapters under `configuration`.
    function _approvalsUnder(bytes32 configuration) private view returns (bytes[4] memory approvals) {
        approvals[0] = _one(ALICE, 0, _finalDigest(address(validator), false, HASH, 0, configuration));
        approvals[1] = _one(ALICE, 0, _finalDigest(address(signer), true, HASH, 0, configuration));
        approvals[2] = _one(ALICE, 0, _rootMessage(HASH, configuration));
        approvals[3] = _one(ALICE, 0, _permissionMessage(ID, HASH, configuration));
    }

    function _assertApprovals(bytes[4] memory approvals, bool valid) private {
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = approvals[0];
        assertEq(validator.validateUserOp(op, HASH), valid ? 0 : 1);
        op.signature = approvals[1];
        assertEq(signer.checkUserOpSignature(ID, op, HASH), valid ? 0 : 1);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, approvals[2]), valid ? MAGIC : INVALID);
        assertEq(signer.checkSignature(ID, address(0), HASH, approvals[3]), valid ? MAGIC : INVALID);
    }

    /// @dev Only the canonical encoding installs: three-field data without a salt, trailing bytes
    ///      and reordered tails are refused by both modules, and data shorter than four head words
    ///      or with dirty bits reverts in decoding.
    function testOnlyCanonicalInstallDataInstalls() public {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 0);
        weights[0] = 1;
        weights[1] = 1;
        bytes[] memory refused = new bytes[](3);
        refused[0] = abi.encode(owners, weights, uint24(1));
        refused[1] = bytes.concat(abi.encode(owners, weights, uint24(2), bytes32(0)), hex"deadbeef");
        // The weights' tail before the owners'.
        refused[2] = abi.encode(
            uint256(0xe0),
            uint256(0x80),
            uint256(2),
            bytes32(0),
            uint256(2),
            uint256(1),
            uint256(1),
            uint256(2),
            owners[0],
            owners[1]
        );
        for (uint256 i; i < refused.length; i++) {
            vm.expectRevert(WeightedValidator.NonCanonicalConfiguration.selector);
            validator.onInstall(refused[i]);
            vm.expectRevert(WeightedSigner.NonCanonicalConfiguration.selector);
            signer.onInstall(bytes.concat(ID, refused[i]));
        }
        vm.expectRevert();
        validator.onInstall(abi.encode(uint256(0x60), uint256(0x60), uint256(1)));
        vm.expectRevert();
        validator.onInstall(
            abi.encode(
                uint256(0x80), uint256(0xc0), uint256(1), bytes32(0), uint256(1), owners[0], uint256(1), 1 | (1 << 24)
            )
        );
        bytes memory canonical = abi.encode(owners, weights, uint24(2), bytes32(0));
        validator.onInstall(canonical);
        signer.onInstall(bytes.concat(ID, canonical));
        assertEq(validator.configurationHash(address(this)), keccak256(canonical));
        assertEq(signer.configurationHash(ID, address(this)), keccak256(canonical));
    }

    /// @dev Under one salt, every kind of owner change voids ALICE's approvals of all four kinds
    ///      on both modules, though she alone reaches the threshold afterwards: a lowered
    ///      threshold, a raised weight, the same owners in another order, a removed owner.
    function testEveryOwnerChangeVoidsEarlierApprovals() public {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 0);
        weights[0] = 1;
        weights[1] = 1;
        bytes memory twoOfTwo = abi.encode(owners, weights, uint24(2), bytes32(0));
        bytes[] memory changes = new bytes[](4);
        changes[0] = abi.encode(owners, weights, uint24(1), bytes32(0));
        weights[0] = 2;
        changes[1] = abi.encode(owners, weights, uint24(2), bytes32(0));
        weights[0] = 1;
        (owners[0], owners[1]) = (owners[1], owners[0]);
        changes[2] = abi.encode(owners, weights, uint24(1), bytes32(0));
        changes[3] = _config(ALICE, 0);

        validator.onInstall(twoOfTwo);
        signer.onInstall(bytes.concat(ID, twoOfTwo));
        bytes[4] memory earlier = _approvalsUnder(keccak256(twoOfTwo));
        for (uint256 i; i < changes.length; i++) {
            validator.onUninstall("");
            signer.onUninstall(bytes.concat(ID));
            validator.onInstall(changes[i]);
            signer.onInstall(bytes.concat(ID, changes[i]));
            _assertApprovals(earlier, false);
            _assertApprovals(_approvalsUnder(keccak256(changes[i])), true);
        }
    }

    /// @dev After a threshold is raised, a split approval mixing configurations is refused either
    ///      way round (an earlier proposal with a current final approval, or the reverse), on both
    ///      modules and in both domains.
    function testSplitApprovalsCannotMixConfigurations() public {
        bytes memory alone = _config(ALICE, 0);
        bytes memory twoFactor = _aliceAndBobKeys(2, bytes32(uint256(7)));
        validator.onInstall(alone);
        signer.onInstall(bytes.concat(ID, alone));
        validator.onUninstall("");
        signer.onUninstall(bytes.concat(ID));
        validator.onInstall(twoFactor);
        signer.onInstall(bytes.concat(ID, twoFactor));
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        bytes32 earlier = keccak256(alone);
        bytes32 current = keccak256(twoFactor);
        for (uint256 replayable; replayable < 2; replayable++) {
            op.nonce = replayable == 0 ? 0 : uint256(0x40) << 248;
            for (uint256 module; module < 2; module++) {
                assertFalse(_acceptsSplit(module == 1, op, earlier, current));
                assertFalse(_acceptsSplit(module == 1, op, current, earlier));
                assertTrue(_acceptsSplit(module == 1, op, current, current));
            }
        }
    }

    /// @dev Whether a module accepts BOB's proposal under `proposalUnder` with ALICE's final
    ///      approval under `finalUnder`.
    function _acceptsSplit(bool permission, PackedUserOperation memory op, bytes32 proposalUnder, bytes32 finalUnder)
        private
        returns (bool)
    {
        address target = permission ? address(signer) : address(validator);
        op.signature = bytes.concat(
            _approval(BOB, 0, _proposal(target, permission, op, permission ? ID : bytes32(0), proposalUnder)),
            _approval(ALICE, 0, _finalDigest(target, permission, HASH, op.nonce, finalUnder))
        );
        (bool ok, bytes memory result) = permission
            ? target.call(abi.encodeCall(WeightedSigner.checkUserOpSignature, (ID, op, HASH)))
            : target.call(abi.encodeCall(WeightedValidator.validateUserOp, (op, HASH)));
        return ok && abi.decode(result, (uint256)) == 0;
    }

    /// @dev A chain-bound approval never serves a replayable operation, nor the reverse, and a
    ///      replayable one holds on any chain.
    function testChainBoundAndReplayableApprovalsDoNotCross() public {
        bytes memory alone = _config(ALICE, 0);
        validator.onInstall(alone);
        uint256 replayable = uint256(0x40) << 248;
        bytes memory bound = _one(ALICE, 0, _finalDigest(address(validator), false, HASH, 0, keccak256(alone)));
        bytes memory anyChain =
            _one(ALICE, 0, _finalDigest(address(validator), false, HASH, replayable, keccak256(alone)));
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        op.signature = anyChain;
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.nonce = replayable;
        op.signature = bound;
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = anyChain;
        assertEq(validator.validateUserOp(op, HASH), 0);
        vm.chainId(999);
        assertEq(validator.validateUserOp(op, HASH), 0);
    }

    /// @dev Two permission ids holding the same data: a permission's final operation approval
    ///      names no id, as upstream's, and Kernel separates them through the operation hash,
    ///      whose nonce carries the id; message approvals carry the id themselves.
    function testPermissionIdsShareFinalApprovalsOnlyThroughTheOperationHash() public {
        bytes memory alone = _config(ALICE, 0);
        bytes32 other = bytes32(bytes4(0x00000002));
        signer.onInstall(bytes.concat(ID, alone));
        signer.onInstall(bytes.concat(other, alone));
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        op.signature = _one(ALICE, 0, _finalDigest(address(signer), true, HASH, 0, keccak256(alone)));
        assertEq(signer.checkUserOpSignature(ID, op, HASH), 0);
        assertEq(signer.checkUserOpSignature(other, op, HASH), 0);
        bytes memory message = _one(ALICE, 0, _permissionMessage(ID, HASH, keccak256(alone)));
        assertEq(signer.checkSignature(ID, address(0), HASH, message), MAGIC);
        assertEq(signer.checkSignature(other, address(0), HASH, message), INVALID);
    }

    /// @dev ALICE and BOB, both ECDSA keys, at weight 1 each, under `threshold` and `salt`.
    function _aliceAndBobKeys(uint24 threshold, bytes32 salt) private pure returns (bytes memory) {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 0);
        weights[0] = 1;
        weights[1] = 1;
        return abi.encode(owners, weights, threshold, salt);
    }

    /// @dev The configuration hash is the install data's: byte-identical data, here on another
    ///      account as on another chain, accepts the same approvals, and reinstalling it after an
    ///      uninstall brings earlier approvals back. Callers pick a new salt for each change.
    function testIdenticalInstallDataSharesApprovals() public {
        bytes memory config = _config(ALICE, 0);
        validator.onInstall(config);
        bytes memory message = _one(ALICE, 0, _rootMessage(HASH, keccak256(config)));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, message), MAGIC);
        validator.onUninstall("");
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, message), INVALID);
        validator.onInstall(config);
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, message), MAGIC);
        vm.startPrank(address(0xBEEF));
        validator.onInstall(config);
        assertEq(validator.configurationHash(address(0xBEEF)), validator.configurationHash(address(this)));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, message), MAGIC);
        vm.stopPrank();
    }

    function testNonGuardianMessageApprovalSoftFailsForBothAdaptersAndStatelessPaths() public {
        bytes memory config = _config(ALICE, 0);
        validator.onInstall(config);
        signer.onInstall(bytes.concat(ID, config));
        // An unknown first signer must fail even when a valid last signer alone meets threshold.
        bytes32 rootMessage = _rootMessage(HASH, keccak256(config));
        bytes32 permissionMessage = _permissionMessage(ID, HASH, keccak256(config));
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
            _proposal(address(validator), false, op, 0, _configHash(ALICE, 0)),
            _finalDigest(address(validator), false, HASH, 0, _configHash(ALICE, 0))
        );
        vm.expectRevert(WeightedValidator.ZeroWeightSigner.selector);
        validator.validateUserOp(op, HASH);
        op.signature = _two(
            BOB,
            0,
            ALICE,
            0,
            _proposal(address(signer), true, op, ID, _configHash(ALICE, 0)),
            _finalDigest(address(signer), true, HASH, 0, _configHash(ALICE, 0))
        );
        vm.expectRevert(WeightedSigner.ZeroWeightSigner.selector);
        signer.checkUserOpSignature(ID, op, HASH);
    }

    function testPermissionAndAccountStorageAreIsolated() public {
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        bytes memory signature = _one(ALICE, 0, _permissionMessage(ID, HASH, _configHash(ALICE, 0)));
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
        validator.onInstall(abi.encode(owners, weights, uint24(2), bytes32(0)));
        assertEq(validator.configurationHash(address(this)), bytes32(0));
        vm.expectRevert(WeightedSigner.GuardianAlreadyEnabled.selector);
        signer.onInstall(bytes.concat(ID, abi.encode(owners, weights, uint24(2), bytes32(0))));
        owners[1] = _owner(ALICE, 0);
        vm.expectRevert(WeightedValidator.ZeroThreshold.selector);
        validator.onInstall(abi.encode(owners, weights, uint24(0), bytes32(0)));
        vm.expectRevert(WeightedValidator.ThresholdExceedsTotalWeight.selector);
        validator.onInstall(abi.encode(owners, weights, uint24(3), bytes32(0)));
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
        op.signature = _one(ALICE, 0, _finalDigest(address(validator), false, HASH, 0, _configHash(ALICE, 0)));
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = _one(ALICE, 0, _finalDigest(address(signer), true, HASH, 0, _configHash(ALICE, 0)));
        assertEq(signer.checkUserOpSignature(ID, op, HASH), 1);

        validator.onInstall(_config(BOB, 1));
        signer.onInstall(bytes.concat(ID, _config(BOB, 1)));
        assertEq(validator.configurationHash(address(this)), _configHash(BOB, 1));
        assertEq(signer.configurationHash(ID, address(this)), _configHash(BOB, 1));
        op.signature = _one(BOB, 1, _finalDigest(address(validator), false, HASH, 0, _configHash(BOB, 1)));
        assertEq(validator.validateUserOp(op, HASH), 0);
    }

    /// @dev Each install reports its hash, threshold and total weight; the signer's events carry
    ///      the permission id.
    function testInstallsReportTheirConfiguration() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        vm.startPrank(wallet);
        vm.expectEmit(address(validator));
        emit WeightedValidator.ConfigurationInstalled(wallet, keccak256(_mixedConfig(2)), 2, 3);
        validator.onInstall(_mixedConfig(2));

        vm.expectEmit(address(signer));
        emit WeightedSigner.GuardianAdded(ID, _owner(ALICE, 0), wallet, 1);
        vm.expectEmit(address(signer));
        emit WeightedSigner.ConfigurationInstalled(ID, wallet, keccak256(_mixedConfig(2)), 2, 3);
        signer.onInstall(bytes.concat(ID, _mixedConfig(2)));

        vm.expectEmit(address(signer));
        emit WeightedSigner.GuardianRemoved(ID, _owner(CAROL, 2), wallet);
        signer.onUninstall(bytes.concat(ID));
        vm.stopPrank();
    }

    /// @dev A final approval that recovers no owner address soft-fails, alone or after proposals.
    function testAFinalApprovalOfNoAddressSoftFails() public {
        validator.onInstall(_mixedConfig(2));
        bytes memory nobody = abi.encodePacked(uint8(0), bytes32(0), bytes32(0), uint8(27));
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = nobody;
        assertEq(validator.validateUserOp(op, HASH), 1);
        op.signature = bytes.concat(
            _one(ALICE, 0, _proposal(address(validator), false, op, bytes32(0), keccak256(_mixedConfig(2)))), nobody
        );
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
        bytes memory config = abi.encode(owners, weights, weight + extra, bytes32(0));
        validator.onInstall(config);
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        op.signature = _two(
            ALICE,
            0,
            ALICE,
            0,
            _proposal(address(validator), false, op, 0, keccak256(config)),
            _finalDigest(address(validator), false, HASH, 0, keccak256(config))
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
        bytes memory good = _one(BOB, 1, _rootMessage(HASH, _configHash(BOB, 1)));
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
        {
            bytes memory twoOfTwo = _aliceAndBob(2, bytes32(0));
            bytes memory oneOfTwo = _aliceAndBob(1, bytes32(uint256(1)));
            validator.onInstall(twoOfTwo);
            bytes memory stale = _one(ALICE, 0, _rootMessage(HASH, keccak256(twoOfTwo)));
            assertEq(validator.isValidSignatureWithSender(address(0), HASH, stale), INVALID);
            validator.onUninstall("");
            validator.onInstall(oneOfTwo);
            assertEq(validator.isValidSignatureWithSender(address(0), HASH, stale), INVALID);
            bytes memory fresh = _one(ALICE, 0, _rootMessage(HASH, keccak256(oneOfTwo)));
            assertEq(validator.isValidSignatureWithSender(address(0), HASH, fresh), MAGIC);
        }

        // Threshold raised: an approval from the threshold-1 configuration plus the new owner's falls short.
        bytes memory alone = _config(low, lowKind, bytes32(uint256(2)));
        bytes memory twoFactor = _aliceAndBob(2, bytes32(uint256(3)));
        validator.onUninstall("");
        validator.onInstall(alone);
        bytes memory before = _approval(low, lowKind, _rootMessage(HASH, keccak256(alone)));
        validator.onUninstall("");
        validator.onInstall(twoFactor);
        bytes memory completed =
            bytes.concat(before, _approval(high, highKind, _rootMessage(HASH, keccak256(twoFactor))));
        assertEq(validator.isValidSignatureWithSender(address(0), HASH, completed), INVALID);
        bytes32 current = _rootMessage(HASH, keccak256(twoFactor));
        assertEq(
            validator.isValidSignatureWithSender(
                address(0), HASH, _two(low, lowKind, high, highKind, current, current)
            ),
            MAGIC
        );
    }

    /// @dev ALICE (ECDSA) and BOB (passkey) at weight 1 each, under `threshold` and `salt`.
    function _aliceAndBob(uint24 threshold, bytes32 salt) private pure returns (bytes memory) {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 1);
        weights[0] = 1;
        weights[1] = 1;
        return abi.encode(owners, weights, threshold, salt);
    }

    /// @dev A permission's message approvals die when the same id gets other data, and never serve
    ///      another id holding the same data.
    function testReinstallVoidsPermissionMessageApprovals() public {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(CAROL, 2);
        weights[0] = 1;
        weights[1] = 1;
        bytes memory twoOfTwo = abi.encode(owners, weights, uint24(2), bytes32(0));
        signer.onInstall(bytes.concat(ID, twoOfTwo));
        bytes memory stale = _one(ALICE, 0, _permissionMessage(ID, HASH, keccak256(twoOfTwo)));
        assertEq(signer.checkSignature(ID, address(0), HASH, stale), INVALID);
        signer.onUninstall(bytes.concat(ID));
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        assertEq(signer.checkSignature(ID, address(0), HASH, stale), INVALID);
        bytes memory fresh = _one(ALICE, 0, _permissionMessage(ID, HASH, _configHash(ALICE, 0)));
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

    function testUninstallEmitsConfigurationRemovedWithTheHashAndClearsIt() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        vm.startPrank(wallet);
        validator.onInstall(_config(ALICE, 0));
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        vm.expectEmit(address(validator));
        emit WeightedValidator.GuardianRemoved(_owner(ALICE, 0), wallet);
        vm.expectEmit(address(validator));
        emit WeightedValidator.ConfigurationRemoved(wallet, _configHash(ALICE, 0));
        validator.onUninstall("");
        vm.expectEmit(address(signer));
        emit WeightedSigner.GuardianRemoved(ID, _owner(ALICE, 0), wallet);
        vm.expectEmit(address(signer));
        emit WeightedSigner.ConfigurationRemoved(ID, wallet, _configHash(ALICE, 0));
        signer.onUninstall(bytes.concat(ID));
        assertEq(validator.configurationHash(wallet), bytes32(0));
        assertEq(signer.configurationHash(ID, wallet), bytes32(0));
        vm.recordLogs();
        validator.onUninstall("");
        signer.onUninstall(bytes.concat(ID));
        assertEq(vm.getRecordedLogs().length, 0);
        vm.stopPrank();
    }

    /// @dev Anything but a wallet account (here a key, then this test contract) installs and removes
    ///      a configuration for itself as before, and logs nothing.
    function testOnlyWalletAccountsLog() public {
        vm.recordLogs();
        vm.startPrank(makeAddr("key"));
        validator.onInstall(_mixedConfig(2));
        signer.onInstall(bytes.concat(ID, _mixedConfig(2)));
        validator.onUninstall("");
        signer.onUninstall(bytes.concat(ID));
        vm.stopPrank();
        validator.onInstall(_config(ALICE, 0));
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        assertEq(validator.configurationHash(address(this)), _configHash(ALICE, 0));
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
