// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {ScopedCallPolicy, ParamCondition, ParamRule, Permission} from "../../src/policies/ScopedCallPolicy.sol";
import {RateLimitPolicy} from "../../src/kernel-7579-plugins-v3/policies/ratelimit/src/RateLimitPolicy.sol";
import {TimestampPolicy} from "../../src/kernel-7579-plugins-v3/policies/timestamp/src/TimestampPolicy.sol";
import {IERC7579Account} from "../../src/kernel-v3/src/interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../../src/kernel-v3/src/interfaces/PackedUserOperation.sol";
import {CallType, ValidAfter, ValidUntil} from "../../src/kernel-v3/src/types/Types.sol";

interface IPolicyLifecycle {
    function checkUserOpPolicy(bytes32 id, PackedUserOperation calldata userOp) external payable returns (uint256);
    function isInitialized(address account) external view returns (bool);
    function onInstall(bytes calldata data) external payable;
    function onUninstall(bytes calldata data) external payable;
    function status(bytes32 id, address account) external view returns (uint8);
    function usedIds(address account) external view returns (uint256);
}

/// @dev The lifecycle ScopedCallPolicy, TimestampPolicy and RateLimitPolicy share
///      (kernel-7579-plugins 00746ff5): an account installs a permission id once. While the id is
///      live its configuration cannot be replaced, and once removed it never serves again. So a
///      revoked grant stays revoked whatever approval of it is still around, and a permission
///      that must come back takes a new id.
contract PolicyLifecycleTest is Test {
    bytes32 private constant ID = bytes32(bytes4(0x12345678));
    bytes32 private constant OTHER_ID = bytes32(bytes4(0x12345679));
    address private constant WALLET = address(0xbeef);
    address private constant OTHER_WALLET = address(0xcafe);
    address private constant TARGET = address(0x1234);
    bytes4 private constant SELECTOR = bytes4(keccak256("record(uint256)"));
    uint8 private constant NA = 0;
    uint8 private constant LIVE = 1;
    uint8 private constant DEPRECATED = 2;

    ScopedCallPolicy private callPolicy;
    TimestampPolicy private timestampPolicy;
    RateLimitPolicy private rateLimitPolicy;

    function setUp() public {
        callPolicy = new ScopedCallPolicy();
        timestampPolicy = new TimestampPolicy();
        rateLimitPolicy = new RateLimitPolicy();
    }

    function testAnIdIsInstalledOncePerAccount() public {
        _assertInstalledOnce(IPolicyLifecycle(address(callPolicy)), _callRules(SELECTOR, 10));
        _assertInstalledOnce(IPolicyLifecycle(address(timestampPolicy)), abi.encode(uint48(100), uint48(200)));
        _assertInstalledOnce(
            IPolicyLifecycle(address(rateLimitPolicy)), abi.encodePacked(uint48(60), uint48(2), uint48(100))
        );
    }

    /// @dev All three answer for a live id only: a removed id never serves again, whatever rules
    ///      it still has stored.
    function testARemovedIdIsAnsweredByNone() public {
        PackedUserOperation memory op = _operation(SELECTOR, TARGET, 10);
        address[3] memory policies = [address(callPolicy), address(timestampPolicy), address(rateLimitPolicy)];
        bytes[3] memory configurations = [
            _callRules(SELECTOR, 10),
            abi.encode(uint48(100), uint48(200)),
            abi.encodePacked(uint48(60), uint48(2), uint48(100))
        ];
        for (uint256 i = 0; i < policies.length; i++) {
            _install(policies[i], WALLET, ID, configurations[i]);
            vm.prank(WALLET);
            IPolicyLifecycle(policies[i]).onUninstall(bytes.concat(ID));
        }

        vm.startPrank(WALLET);
        vm.expectRevert(bytes(""));
        callPolicy.checkUserOpPolicy(ID, op);
        vm.expectRevert(bytes(""));
        timestampPolicy.checkUserOpPolicy(ID, op);
        vm.expectRevert(bytes(""));
        rateLimitPolicy.checkUserOpPolicy(ID, op);
    }

    function testALiveCallRuleCannotBeReplaced() public {
        _install(address(callPolicy), WALLET, ID, _callRules(SELECTOR, 10));

        vm.expectRevert(bytes(""));
        _install(address(callPolicy), WALLET, ID, _callRules(bytes4(keccak256("other(uint256)")), 10));
        vm.expectRevert(bytes(""));
        _install(address(callPolicy), WALLET, ID, _callRules(SELECTOR, 11));

        _check(SELECTOR, TARGET, 10);
        vm.expectRevert(ScopedCallPolicy.CallViolatesParamRule.selector);
        _check(SELECTOR, TARGET, 11);
    }

    function testALiveValidityWindowCannotBeExtended() public {
        _install(address(timestampPolicy), WALLET, ID, abi.encode(uint48(100), uint48(200)));

        vm.expectRevert(bytes(""));
        _install(address(timestampPolicy), WALLET, ID, abi.encode(uint48(100), uint48(900)));

        (ValidAfter validAfter, ValidUntil validUntil) = timestampPolicy.timestampPolicyConfig(ID, WALLET);
        assertEq(ValidAfter.unwrap(validAfter), 100);
        assertEq(ValidUntil.unwrap(validUntil), 200);
    }

    /// @dev Operations are spaced by the interval and capped at the count. Neither an install nor
    ///      a removal gives a spent operation back.
    function testASpentRateBudgetCannotBeRefilled() public {
        bytes memory budget = abi.encodePacked(uint48(60), uint48(2), uint48(100));
        _install(address(rateLimitPolicy), WALLET, ID, budget);
        PackedUserOperation memory op;

        vm.startPrank(WALLET);
        assertEq(rateLimitPolicy.checkUserOpPolicy(ID, op), uint256(100) << 208);
        vm.expectRevert(bytes(""));
        rateLimitPolicy.onInstall(bytes.concat(ID, budget));
        assertEq(rateLimitPolicy.checkUserOpPolicy(ID, op), uint256(160) << 208);
        assertEq(rateLimitPolicy.checkUserOpPolicy(ID, op), 1);

        rateLimitPolicy.onUninstall(bytes.concat(ID));
        vm.expectRevert(bytes(""));
        rateLimitPolicy.onInstall(bytes.concat(ID, budget));
        vm.stopPrank();
    }

    /// @dev A zero target stands for any target, and each account and id holds its own rules.
    function testCallRulesAreTheInstallingAccountsAndIdsAlone() public {
        _install(address(callPolicy), WALLET, ID, _rules(SELECTOR, address(0), 10));

        _install(address(callPolicy), OTHER_WALLET, ID, _rules(SELECTOR, address(0x5678), 10));
        _install(address(callPolicy), WALLET, OTHER_ID, _rules(SELECTOR, address(0x5678), 10));

        _check(SELECTOR, address(0x9876), 10);
        vm.prank(OTHER_WALLET);
        vm.expectRevert(ScopedCallPolicy.InvalidCallData.selector);
        callPolicy.checkUserOpPolicy(ID, _operation(SELECTOR, TARGET, 10));
        vm.prank(WALLET);
        vm.expectRevert(ScopedCallPolicy.InvalidCallData.selector);
        callPolicy.checkUserOpPolicy(OTHER_ID, _operation(SELECTOR, TARGET, 10));
    }

    function testACallRuleIsListedOncePerTargetAndSelector() public {
        Permission[] memory rules = new Permission[](2);
        rules[0] = _rule(SELECTOR, TARGET, 10);
        rules[1] = _rule(SELECTOR, TARGET, 11);

        vm.expectRevert("duplicate permissionHash");
        _install(address(callPolicy), WALLET, ID, abi.encode(rules));
    }

    // ==================== Helpers ====================

    function _assertInstalledOnce(IPolicyLifecycle policy, bytes memory configuration) private {
        assertEq(policy.status(ID, WALLET), NA);

        _install(address(policy), WALLET, ID, configuration);
        assertEq(policy.status(ID, WALLET), LIVE);
        assertEq(policy.usedIds(WALLET), 1);
        assertTrue(policy.isInitialized(WALLET));
        vm.expectRevert(bytes(""));
        _install(address(policy), WALLET, ID, configuration);

        vm.prank(WALLET);
        policy.onUninstall(bytes.concat(ID));
        assertEq(policy.status(ID, WALLET), DEPRECATED);
        assertEq(policy.usedIds(WALLET), 0);
        assertFalse(policy.isInitialized(WALLET));
        vm.expectRevert(bytes(""));
        _install(address(policy), WALLET, ID, configuration);
        vm.prank(WALLET);
        vm.expectRevert(bytes(""));
        policy.onUninstall(bytes.concat(ID));

        // The id ended for this account alone, and the account's other ids install.
        _install(address(policy), OTHER_WALLET, ID, configuration);
        _install(address(policy), WALLET, OTHER_ID, configuration);
        assertEq(policy.status(OTHER_ID, WALLET), LIVE);
    }

    function _install(address policy, address wallet, bytes32 id, bytes memory configuration) private {
        vm.prank(wallet);
        IPolicyLifecycle(policy).onInstall(bytes.concat(id, configuration));
    }

    function _callRules(bytes4 selector, uint256 param) private pure returns (bytes memory) {
        return _rules(selector, TARGET, param);
    }

    function _rules(bytes4 selector, address target, uint256 param) private pure returns (bytes memory) {
        Permission[] memory rules = new Permission[](1);
        rules[0] = _rule(selector, target, param);
        return abi.encode(rules);
    }

    function _rule(bytes4 selector, address target, uint256 param) private pure returns (Permission memory) {
        ParamRule[] memory params = new ParamRule[](1);
        bytes32[] memory values = new bytes32[](1);
        values[0] = bytes32(param);
        params[0] = ParamRule(ParamCondition.EQUAL, 0, values);
        return Permission(CallType.wrap(0x00), target, selector, 0, params);
    }

    function _operation(bytes4 selector, address target, uint256 param)
        private
        pure
        returns (PackedUserOperation memory op)
    {
        op.callData = abi.encodeWithSelector(
            IERC7579Account.execute.selector,
            bytes32(0),
            abi.encodePacked(target, uint256(0), abi.encodeWithSelector(selector, param))
        );
    }

    function _check(bytes4 selector, address target, uint256 param) private {
        vm.prank(WALLET);
        assertEq(callPolicy.checkUserOpPolicy(ID, _operation(selector, target, param)), 0);
    }
}
