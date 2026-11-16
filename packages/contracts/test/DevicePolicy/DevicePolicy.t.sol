// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {DevicePolicy} from "../../src/policies/DevicePolicy.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

/// @dev The device permission's policy: SudoPolicy's answers, and a log of each install and removal
///      for a wallet account.
contract DevicePolicyTest is Test {
    bytes32 private constant ID = bytes32(bytes4(0xde71ce01));

    DevicePolicy private policy;

    function setUp() public {
        policy = new DevicePolicy();
    }

    function testItPassesEveryOperationAndEverySignature() public {
        PackedUserOperation memory op;
        assertEq(policy.checkUserOpPolicy(ID, op), 0);
        assertEq(policy.checkSignaturePolicy(ID, address(this), keccak256("message"), ""), 0);
    }

    function testAWalletAccountsInstallAndRemovalAreLogged() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        vm.startPrank(wallet);
        vm.expectEmit(address(policy));
        emit DevicePolicy.DeviceInstalled(ID, wallet);
        policy.onInstall(bytes.concat(ID));
        vm.expectEmit(address(policy));
        emit DevicePolicy.DeviceRemoved(ID, wallet);
        policy.onUninstall(bytes.concat(ID));
        vm.stopPrank();
    }

    /// @dev A key or a contract that isn't a wallet account installs for itself, unlogged.
    function testOnlyWalletAccountsLog() public {
        vm.recordLogs();
        vm.prank(makeAddr("key"));
        policy.onInstall(bytes.concat(ID));
        policy.onInstall(bytes.concat(ID));
        policy.onUninstall(bytes.concat(ID));
        assertEq(vm.getRecordedLogs().length, 0);
    }
}
