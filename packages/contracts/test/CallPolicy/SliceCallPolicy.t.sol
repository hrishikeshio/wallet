// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC7579Account} from "../../src/interfaces/IERC7579Account.sol";
import {SliceCallPolicy, Permission, ParamCondition, ParamRule} from "../../src/policies/SliceCallPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";

contract SliceCallPolicyTest is Test {
    bytes32 private constant ID = bytes32(bytes4(0x12345678));
    address private constant WALLET = address(0xbeef);
    address private constant TARGET = address(0x1234);
    bytes4 private constant SELECTOR = bytes4(keccak256("record(uint256)"));
    SliceCallPolicy private policy;

    function setUp() public {
        policy = new SliceCallPolicy();
    }

    function testUninstallClearsRulesAndSameIdCanBeReinstalled() public {
        Permission[] memory rules = _rules(SELECTOR, TARGET);
        _install(WALLET, rules);
        bytes32 hash = keccak256(abi.encodePacked(bytes1(0), TARGET, SELECTOR));
        assertEq(policy.usedIds(WALLET), 1);
        assertTrue(policy.encodedPermissions(ID, hash, WALLET).length != 0);
        _check(WALLET, SELECTOR, TARGET, 10);

        vm.prank(WALLET);
        policy.onUninstall(abi.encodePacked(ID));
        assertEq(policy.usedIds(WALLET), 0);
        assertFalse(policy.isInitialized(WALLET));
        assertEq(policy.encodedPermissions(ID, hash, WALLET).length, 0);

        _install(WALLET, rules);
        assertEq(policy.usedIds(WALLET), 1);
        _check(WALLET, SELECTOR, TARGET, 10);
    }

    function testReinstallDoesNotRetainAnEarlierRulesAuthority() public {
        _install(WALLET, _rules(SELECTOR, TARGET));
        vm.prank(WALLET);
        policy.onUninstall(abi.encodePacked(ID));
        bytes4 other = bytes4(keccak256("other(uint256)"));
        _install(WALLET, _rules(other, TARGET));
        vm.expectRevert(SliceCallPolicy.InvalidCallData.selector);
        _check(WALLET, SELECTOR, TARGET, 10);
        _check(WALLET, other, TARGET, 10);
    }

    function testRuleDataIsIsolatedByAccountAndPermission() public {
        address another = address(0xcafe);
        _install(WALLET, _rules(SELECTOR, TARGET));
        _install(another, _rules(SELECTOR, TARGET));
        vm.prank(WALLET);
        policy.onUninstall(abi.encodePacked(ID));
        _check(another, SELECTOR, TARGET, 10);
        assertEq(policy.usedIds(another), 1);
    }

    function testWildcardTargetsKeepTheirExistingMeaning() public {
        _install(WALLET, _rules(SELECTOR, address(0)));
        _check(WALLET, SELECTOR, address(0x9876), 10);
    }

    function testOneOfConditionKeepsItsExistingMeaning() public {
        Permission[] memory rules = _rules(SELECTOR, TARGET);
        rules[0].rules[0].condition = ParamCondition.ONE_OF;
        rules[0].rules[0].params = new bytes32[](2);
        rules[0].rules[0].params[0] = bytes32(uint256(10));
        rules[0].rules[0].params[1] = bytes32(uint256(20));
        _install(WALLET, rules);
        _check(WALLET, SELECTOR, TARGET, 10);
        _check(WALLET, SELECTOR, TARGET, 20);
        vm.expectRevert(SliceCallPolicy.CallViolatesParamRule.selector);
        _check(WALLET, SELECTOR, TARGET, 11);
    }

    function testInstallBoundsCleanupAndRejectsDuplicateRules() public {
        Permission[] memory rules = new Permission[](65);
        vm.expectRevert(SliceCallPolicy.ConfigurationTooLarge.selector);
        _install(WALLET, rules);
        bytes memory excessive = new bytes(policy.MAX_CONFIG_BYTES() + 32);
        vm.expectRevert(SliceCallPolicy.ConfigurationTooLarge.selector);
        vm.prank(WALLET);
        policy.onInstall(bytes.concat(ID, excessive));
        rules = new Permission[](2);
        Permission memory rule = _rules(SELECTOR, TARGET)[0];
        rules[0] = rule;
        rules[1] = rule;
        vm.expectRevert("duplicate permissionHash");
        _install(WALLET, rules);
        assertEq(policy.usedIds(WALLET), 0);
    }

    function testEveryBoundedRuleIsRemoved() public {
        Permission[] memory rules = new Permission[](64);
        for (uint256 i; i < rules.length; i++) {
            rules[i] = _rules(bytes4(uint32(i + 1)), TARGET)[0];
        }
        _install(WALLET, rules);
        vm.prank(WALLET);
        policy.onUninstall(abi.encodePacked(ID));
        for (uint256 i; i < rules.length; i++) {
            bytes32 hash = keccak256(abi.encodePacked(bytes1(0), TARGET, rules[i].selector));
            assertEq(policy.encodedPermissions(ID, hash, WALLET).length, 0);
        }
        _install(WALLET, rules);
        assertEq(policy.usedIds(WALLET), 1);
    }

    function testValidationReadsOnlyAccountAssociatedSlots() public {
        Permission[] memory rules = _rules(SELECTOR, TARGET);
        // Exercise the last ERC-7562 associated offset, not only a small payload.
        rules[0].rules[0].condition = ParamCondition.ONE_OF;
        rules[0].rules[0].params = new bytes32[](120);
        rules[0].rules[0].params[0] = bytes32(uint256(10));
        _install(WALLET, rules);
        bytes32 permissionHash = keccak256(abi.encodePacked(bytes1(0), TARGET, SELECTOR));
        bytes32 payloadSlot = keccak256(abi.encode(WALLET, keccak256(abi.encodePacked(ID, permissionHash))));
        assertEq(policy.encodedPermissions(ID, permissionHash, WALLET).length, 4_096);
        // usedIds is storage slot 0; status is the mapping at slot 1.
        bytes32 statusSlot = keccak256(abi.encode(WALLET, keccak256(abi.encode(ID, uint256(1)))));
        vm.record();
        _check(WALLET, SELECTOR, TARGET, 10);
        (bytes32[] memory reads,) = vm.accesses(address(policy));
        bool reachedLastSlot;
        for (uint256 i; i < reads.length; i++) {
            if (reads[i] == statusSlot) continue;
            assertGe(uint256(reads[i]), uint256(payloadSlot));
            assertLe(uint256(reads[i]) - uint256(payloadSlot), 128);
            reachedLastSlot = reachedLastSlot || uint256(reads[i]) == uint256(payloadSlot) + 128;
        }
        assertTrue(reachedLastSlot);
        vm.prank(WALLET);
        policy.onUninstall(abi.encodePacked(ID));
        for (uint256 i; i <= 128; i++) {
            assertEq(vm.load(address(policy), bytes32(uint256(payloadSlot) + i)), bytes32(0));
        }
    }

    function testRejectsOneRuleOutsideAssociatedStorageRange() public {
        Permission[] memory rules = _rules(SELECTOR, TARGET);
        rules[0].rules[0].condition = ParamCondition.ONE_OF;
        rules[0].rules[0].params = new bytes32[](121);
        vm.expectRevert(SliceCallPolicy.ConfigurationTooLarge.selector);
        _install(WALLET, rules);
    }

    function _rules(bytes4 selector, address target) private pure returns (Permission[] memory rules) {
        rules = new Permission[](1);
        ParamRule[] memory params = new ParamRule[](1);
        bytes32[] memory values = new bytes32[](1);
        values[0] = bytes32(uint256(10));
        params[0] = ParamRule(ParamCondition.EQUAL, 0, values);
        rules[0] = Permission(CallType.wrap(0x00), target, selector, 0, params);
    }

    function _install(address wallet, Permission[] memory rules) private {
        vm.prank(wallet);
        policy.onInstall(bytes.concat(ID, abi.encode(rules)));
    }

    function _check(address wallet, bytes4 selector, address target, uint256 param) private {
        PackedUserOperation memory operation;
        operation.callData = abi.encodeWithSelector(
            IERC7579Account.execute.selector,
            bytes32(0),
            abi.encodePacked(target, uint256(0), abi.encodeWithSelector(selector, param))
        );
        vm.prank(wallet);
        assertEq(policy.checkUserOpPolicy(ID, operation), 0);
    }
}
