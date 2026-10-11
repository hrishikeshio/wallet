// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SliceRateLimitPolicy} from "../../src/policies/SliceRateLimitPolicy.sol";
import {SliceTimestampPolicy} from "../../src/policies/SliceTimestampPolicy.sol";
import {ValidAfter, ValidUntil} from "../../src/kernel-7579-plugins/src/types/Types.sol";

contract PolicyLifecycleTest is Test {
    bytes32 private constant ID = bytes32(bytes4(0x12345678));
    address private constant WALLET = address(0xbeef);

    function testTimestampSameIdReinstallReplacesTheWindow() public {
        SliceTimestampPolicy policy = new SliceTimestampPolicy();
        vm.prank(WALLET);
        policy.onInstall(bytes.concat(ID, abi.encode(uint48(100), uint48(200))));
        vm.prank(WALLET);
        policy.onUninstall(bytes.concat(ID));
        (ValidAfter start, ValidUntil end) = policy.timestampPolicyConfig(ID, WALLET);
        assertEq(ValidAfter.unwrap(start), 0);
        assertEq(ValidUntil.unwrap(end), 0);
        assertFalse(policy.isInitialized(WALLET));

        vm.prank(WALLET);
        policy.onInstall(bytes.concat(ID, abi.encode(uint48(300), uint48(400))));
        PackedUserOperation memory operation;
        vm.prank(WALLET);
        assertEq(policy.checkUserOpPolicy(ID, operation), uint256(300) << 208 | uint256(400) << 160);
        assertEq(policy.usedIds(WALLET), 1);
        vm.prank(WALLET);
        policy.onInstall(bytes.concat(ID, abi.encode(uint48(500), uint48(600))));
        assertEq(policy.usedIds(WALLET), 1);
    }

    function testRateBudgetSurvivesValidationAndResetsOnlyOnExplicitInstallation() public {
        SliceRateLimitPolicy policy = new SliceRateLimitPolicy();
        bytes memory data = bytes.concat(ID, abi.encodePacked(uint48(60), uint48(2), uint48(100)));
        vm.prank(WALLET);
        policy.onInstall(data);
        PackedUserOperation memory operation;
        vm.prank(WALLET);
        assertEq(policy.checkUserOpPolicy(ID, operation), uint256(100) << 208);
        (, uint48 count, ValidAfter start) = policy.rateLimitConfigs(ID, WALLET);
        assertEq(count, 1);
        assertEq(ValidAfter.unwrap(start), 160);
        vm.prank(WALLET);
        assertEq(policy.checkUserOpPolicy(ID, operation), uint256(160) << 208);
        vm.prank(WALLET);
        assertEq(policy.checkUserOpPolicy(ID, operation), 1);

        vm.prank(WALLET);
        policy.onUninstall(bytes.concat(ID));
        assertFalse(policy.isInitialized(WALLET));
        (uint48 interval, uint48 remaining, ValidAfter clearedStart) = policy.rateLimitConfigs(ID, WALLET);
        assertEq(interval, 0);
        assertEq(remaining, 0);
        assertEq(ValidAfter.unwrap(clearedStart), 0);
        vm.prank(WALLET);
        policy.onInstall(data);
        vm.prank(WALLET);
        assertEq(policy.checkUserOpPolicy(ID, operation), uint256(100) << 208);
        assertEq(policy.usedIds(WALLET), 1);
        vm.prank(WALLET);
        policy.onInstall(data);
        (, count, start) = policy.rateLimitConfigs(ID, WALLET);
        assertEq(count, 2);
        assertEq(ValidAfter.unwrap(start), 100);
        assertEq(policy.usedIds(WALLET), 1);
    }
}
