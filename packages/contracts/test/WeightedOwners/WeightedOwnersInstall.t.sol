// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IModule} from "../../src/kernel-7579-plugins/src/interfaces/IERC7579Modules.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

/// @dev WeightedValidator's and WeightedSigner's installs, removals, refusals and events, and
///      WeightedValidator's sole owner, called directly. Their approvals are in WeightedOwners.t.sol.
contract WeightedOwnersInstallTest is WeightedOwnersFixture {
    bytes32 private constant HASH = keccak256("operation");

    function setUp() public {
        _owners();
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
        vm.expectRevert(bytes(""));
        validator.onInstall(abi.encode(uint256(0x60), uint256(0x60), uint256(1)));
        vm.expectRevert(bytes(""));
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

    /// @dev A P-256 key listed as both a passkey and a raw key is one owner, and each malformed
    ///      configuration (one weight too many, no owners, a zero threshold, the account itself, the
    ///      zero address, a zero weight, a threshold above the total) is refused by both modules.
    function testInvalidConfigurationAndDuplicateP256IdRevert() public {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(BOB, 1);
        owners[1] = _owner(BOB, 2);
        weights[0] = 1;
        weights[1] = 1;
        vm.expectRevert(WeightedValidator.GuardianAlreadyEnabled.selector);
        validator.onInstall(abi.encode(owners, weights, uint24(2), bytes32(0)));
        vm.expectRevert(WeightedSigner.GuardianAlreadyEnabled.selector);
        signer.onInstall(bytes.concat(ID, abi.encode(owners, weights, uint24(2), bytes32(0))));

        address[] memory alice = new address[](1);
        alice[0] = _owner(ALICE, 0);
        address[] memory self = new address[](1);
        self[0] = address(this);
        uint24[] memory one = new uint24[](1);
        one[0] = 1;
        bytes[7] memory refused = [
            abi.encode(alice, weights, uint24(1), bytes32(0)),
            abi.encode(new address[](0), new uint24[](0), uint24(1), bytes32(0)),
            abi.encode(alice, one, uint24(0), bytes32(0)),
            abi.encode(self, one, uint24(1), bytes32(0)),
            abi.encode(new address[](1), one, uint24(1), bytes32(0)),
            abi.encode(alice, new uint24[](1), uint24(1), bytes32(0)),
            abi.encode(alice, one, uint24(2), bytes32(0))
        ];
        bytes4[7] memory validatorErrors = [
            WeightedValidator.LengthMismatch.selector,
            WeightedValidator.EmptyGuardians.selector,
            WeightedValidator.ZeroThreshold.selector,
            WeightedValidator.GuardianCannotBeSelf.selector,
            WeightedValidator.ZeroAddressGuardian.selector,
            WeightedValidator.ZeroWeight.selector,
            WeightedValidator.ThresholdExceedsTotalWeight.selector
        ];
        bytes4[7] memory signerErrors = [
            WeightedSigner.LengthMismatch.selector,
            WeightedSigner.EmptyGuardians.selector,
            WeightedSigner.ZeroThreshold.selector,
            WeightedSigner.GuardianCannotBeSelf.selector,
            WeightedSigner.ZeroAddressGuardian.selector,
            WeightedSigner.ZeroWeight.selector,
            WeightedSigner.ThresholdExceedsTotalWeight.selector
        ];
        for (uint256 i; i < refused.length; i++) {
            vm.expectRevert(validatorErrors[i]);
            validator.onInstall(refused[i]);
            vm.expectRevert(signerErrors[i]);
            signer.onInstall(bytes.concat(ID, refused[i]));
        }
    }

    /// @dev A configuration is removed before another installs: reinstalling over one is refused.
    function testInstallOverAConfigurationIsRefused() public {
        validator.onInstall(_config(ALICE, 0));
        vm.expectRevert(abi.encodeWithSelector(IModule.AlreadyInitialized.selector, address(this)));
        validator.onInstall(_config(BOB, 1, bytes32(uint256(1))));
        signer.onInstall(bytes.concat(ID, _config(ALICE, 0)));
        vm.expectRevert(abi.encodeWithSelector(IModule.AlreadyInitialized.selector, address(this)));
        signer.onInstall(bytes.concat(ID, _config(BOB, 1, bytes32(uint256(1)))));
    }

    /// @dev Proposal approvals out of ascending signer order revert on both modules.
    function testUnsortedProposalApprovalsRevert() public {
        validator.onInstall(_mixedConfig(3));
        signer.onInstall(bytes.concat(ID, _mixedConfig(3)));
        PackedUserOperation memory op = _op(address(this), 0, "", hex"12345678");
        (uint256 high, uint8 highKind, uint256 low, uint8 lowKind) =
            _owner(ALICE, 0) > _owner(BOB, 1) ? (ALICE, 0, BOB, 1) : (BOB, 1, ALICE, 0);
        bytes32 configuration = keccak256(_mixedConfig(3));
        bytes32 proposal = _proposal(address(validator), false, op, 0, configuration);
        op.signature = bytes.concat(
            _approval(high, highKind, proposal),
            _approval(low, lowKind, proposal),
            _approval(CAROL, 2, _finalDigest(address(validator), false, HASH, 0, configuration))
        );
        vm.expectRevert(WeightedValidator.SignersNotSorted.selector);
        validator.validateUserOp(op, HASH);
        proposal = _proposal(address(signer), true, op, ID, configuration);
        op.signature = bytes.concat(
            _approval(high, highKind, proposal),
            _approval(low, lowKind, proposal),
            _approval(CAROL, 2, _finalDigest(address(signer), true, HASH, 0, configuration))
        );
        vm.expectRevert(WeightedSigner.SignersNotSorted.selector);
        signer.checkUserOpSignature(ID, op, HASH);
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
        emit WeightedValidator.GuardianAdded(_owner(ALICE, 0), wallet, 1);
        vm.expectEmit(address(validator));
        emit WeightedValidator.GuardianAdded(_owner(BOB, 1), wallet, 1);
        vm.expectEmit(address(validator));
        emit WeightedValidator.GuardianAdded(_owner(CAROL, 2), wallet, 1);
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

    /// @dev The sole owner of the root Slice installs: one owner at weight 1.
    function testSoleOwnerIsTheOnlyOwnerOfWeightOne() public {
        validator.onInstall(_config(ALICE, 0));
        assertEq(validator.soleOwner(address(this)), _owner(ALICE, 0));
    }

    /// @dev One owner carrying more weight still holds the root alone, whatever the threshold.
    function testSoleOwnerIsTheOnlyOwnerWhateverItsWeight() public {
        address[] memory owners = new address[](1);
        uint24[] memory weights = new uint24[](1);
        owners[0] = _owner(BOB, 1);
        weights[0] = 2;
        validator.onInstall(abi.encode(owners, weights, uint24(1), bytes32(0)));
        assertEq(validator.soleOwner(address(this)), _owner(BOB, 1));
        validator.onUninstall("");
        validator.onInstall(abi.encode(owners, weights, uint24(2), bytes32(uint256(1))));
        assertEq(validator.soleOwner(address(this)), _owner(BOB, 1));
    }

    /// @dev Two owners share the root, so neither holds it alone, even one carrying the threshold.
    function testSoleOwnerIsNoneForTwoOwners() public {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 1);
        weights[0] = 2;
        weights[1] = 1;
        validator.onInstall(abi.encode(owners, weights, uint24(2), bytes32(0)));
        assertEq(validator.soleOwner(address(this)), address(0));
    }

    /// @dev No owner before an install, nor after the configuration is removed.
    function testSoleOwnerIsNoneWithoutAConfiguration() public {
        assertEq(validator.soleOwner(address(this)), address(0));
        assertEq(validator.soleOwner(address(0)), address(0));
        validator.onInstall(_config(ALICE, 0));
        validator.onUninstall("");
        assertEq(validator.soleOwner(address(this)), address(0));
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
}
