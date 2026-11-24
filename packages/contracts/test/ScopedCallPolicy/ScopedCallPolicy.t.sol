// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {
    ScopedCallPolicy,
    Permission,
    ParamRule,
    ParamCondition,
    CallType
} from "../../src/policies/ScopedCallPolicy.sol";
import {PackedUserOperation} from "../../src/kernel-v3/src/interfaces/PackedUserOperation.sol";
import {IERC7579Account} from "../../src/interfaces/IERC7579Account.sol";
import {IAccountExecute} from "../../src/interfaces/IAccountExecute.sol";
import {Execution} from "../../src/kernel-v3/src/types/Structs.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

contract NativeRecipient {
    uint256 public received;
    uint256 public fallbackCalls;

    receive() external payable {
        received += msg.value;
    }

    fallback() external payable {
        fallbackCalls++;
    }
}

contract ScopedCallPolicyTest is Test {
    bytes32 constant ID = bytes32(bytes4(0x12345678));
    ScopedCallPolicy policy;
    NativeRecipient recipient;

    function setUp() public {
        policy = new ScopedCallPolicy();
        recipient = new NativeRecipient();
        _install(ID, address(recipient), bytes4(0));
    }

    function _install(bytes32 id, address target, bytes4 selector) private {
        Permission[] memory rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), target, selector, 1 ether, new ParamRule[](0));
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
    }

    function _op(bytes32 mode, bytes memory data) private pure returns (PackedUserOperation memory op) {
        op.callData = abi.encodeCall(IERC7579Account.execute, (mode, data));
    }

    function testInstallAndRemovalEmitTheRules() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        vm.startPrank(wallet);
        bytes32 id = bytes32(bytes4(0x22222222));
        Permission[] memory rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), address(recipient), bytes4(0), 1 ether, new ParamRule[](0));
        vm.expectEmit(address(policy));
        emit ScopedCallPolicy.ConfigurationInstalled(id, wallet, rules);
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        vm.expectEmit(address(policy));
        emit ScopedCallPolicy.ConfigurationRemoved(id, wallet);
        policy.onUninstall(bytes.concat(id));
        vm.stopPrank();
    }

    function testOnlyWalletAccountsLog() public {
        bytes32 id = bytes32(bytes4(0x44444444));
        Permission[] memory rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), address(recipient), bytes4(0), 1 ether, new ParamRule[](0));
        vm.recordLogs();
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        policy.onUninstall(bytes.concat(id));
        assertEq(uint8(policy.status(id, address(this))), 2);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// @dev A rule's encoding may take 127 words, the last slot associated with the account.
    function testRulesBeyondTheAccountsAssociatedStorageAreRefused() public {
        bytes32 id = bytes32(bytes4(0x33333333));
        vm.expectRevert(ScopedCallPolicy.PermissionTooLarge.selector);
        policy.onInstall(bytes.concat(id, abi.encode(_oneOf(120))));
        policy.onInstall(bytes.concat(id, abi.encode(_oneOf(119))));
        assertEq(uint8(policy.status(id, address(this))), 1);
    }

    /// @dev A call to the account reaches its own configuration, and a delegatecall to any target
    ///      runs any code as the account: no rule may grant either.
    function testRulesNamingTheAccountOrDelegatecallingAnyTargetAreRefused() public {
        bytes32 id = bytes32(bytes4(0x44444444));
        Permission[] memory rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), address(this), bytes4(0x11223344), 0, new ParamRule[](0));
        vm.expectRevert(ScopedCallPolicy.AccountTargetNotAllowed.selector);
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        rules[0] = Permission(CallType.wrap(0xFF), address(0), bytes4(0x11223344), 0, new ParamRule[](0));
        vm.expectRevert(ScopedCallPolicy.DelegateCallNotAllowed.selector);
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        rules[0] = Permission(CallType.wrap(0xFF), address(recipient), bytes4(0x11223344), 0, new ParamRule[](0));
        vm.expectRevert(ScopedCallPolicy.DelegateCallNotAllowed.selector);
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        assertEq(uint8(policy.status(id, address(this))), 0);
        rules[0] = Permission(CallType.wrap(0), address(recipient), bytes4(0x11223344), 0, new ParamRule[](0));
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        assertEq(uint8(policy.status(id, address(this))), 1);
        bytes memory call = abi.encodeWithSelector(bytes4(0x11223344), uint256(1));
        vm.expectRevert(ScopedCallPolicy.DelegateCallNotAllowed.selector);
        policy.checkUserOpPolicy(id, _op(bytes32(bytes1(0xFF)), abi.encodePacked(address(recipient), call)));
    }

    function testMalformedRulesAreRefusedAtInstall() public {
        bytes32 id = bytes32(bytes4(0x66666666));
        ParamRule[] memory one = new ParamRule[](1);
        one[0] = ParamRule(ParamCondition.EQUAL, 0, new bytes32[](1));
        Permission[] memory rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), address(recipient), bytes4(0), 0, one);
        vm.expectRevert(ScopedCallPolicy.InvalidCallData.selector);
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        rules[0] = Permission(CallType.wrap(0x01), address(recipient), bytes4(0x11223344), 0, new ParamRule[](0));
        vm.expectRevert(ScopedCallPolicy.InvalidCallType.selector);
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        ParamRule[] memory two = new ParamRule[](1);
        two[0] = ParamRule(ParamCondition.EQUAL, 0, new bytes32[](2));
        rules[0] = Permission(CallType.wrap(0), address(recipient), bytes4(0x11223344), 0, two);
        vm.expectRevert("only OneOf condition can have multiple params");
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        assertEq(uint8(policy.status(id, address(this))), 0);
    }

    /// @dev A wildcard-target rule matches every target except the account itself.
    function testWildcardRulesCannotReachTheAccount() public {
        bytes32 id = bytes32(bytes4(0x55555555));
        Permission[] memory rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), address(0), bytes4(0x11223344), 0, new ParamRule[](0));
        policy.onInstall(bytes.concat(id, abi.encode(rules)));
        bytes memory call = abi.encodeWithSelector(bytes4(0x11223344), uint256(1));
        policy.checkUserOpPolicy(id, _op(0, abi.encodePacked(address(recipient), uint256(0), call)));
        vm.expectRevert(ScopedCallPolicy.AccountTargetNotAllowed.selector);
        policy.checkUserOpPolicy(id, _op(0, abi.encodePacked(address(this), uint256(0), call)));
        Execution[] memory batch = new Execution[](2);
        batch[0] = Execution(address(recipient), 0, call);
        batch[1] = Execution(address(this), 0, call);
        vm.expectRevert(ScopedCallPolicy.AccountTargetNotAllowed.selector);
        policy.checkUserOpPolicy(id, _op(bytes32(uint256(1) << 248), abi.encode(batch)));
    }

    /// @dev One rule with one ONE_OF parameter rule of `params` values: 8 + `params` words.
    function _oneOf(uint256 params) private view returns (Permission[] memory rules) {
        ParamRule[] memory paramRules = new ParamRule[](1);
        paramRules[0] = ParamRule(ParamCondition.ONE_OF, 0, new bytes32[](params));
        rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), address(recipient), bytes4(0x11223344), 0, paramRules);
    }

    function testEmptyNativeTransferCannotAuthorizeFallbackPayload() public {
        policy.checkUserOpPolicy(ID, _op(0, abi.encodePacked(address(recipient), uint256(1 ether))));
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(recipient).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(recipient.received(), 1 ether);
        for (uint256 i = 1; i <= 36; i++) {
            vm.expectRevert(ScopedCallPolicy.InvalidCallData.selector);
            policy.checkUserOpPolicy(ID, _op(0, abi.encodePacked(address(recipient), uint256(0), new bytes(i))));
        }
        assertEq(recipient.fallbackCalls(), 0);
    }

    function testWildcardAndBatchCannotBypassEmptyDataRule() public {
        bytes32 wildcard = bytes32(bytes4(0x87654321));
        _install(wildcard, address(0), bytes4(0));
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(recipient), 0, hex"00000000");
        vm.expectRevert(ScopedCallPolicy.InvalidCallData.selector);
        policy.checkUserOpPolicy(wildcard, _op(bytes32(uint256(1) << 248), abi.encode(calls)));
    }

    function testNonzeroSelectorAndTryModeRemainAvailable() public {
        bytes32 id = bytes32(bytes4(0xaabbccdd));
        _install(id, address(recipient), bytes4(0x11223344));
        PackedUserOperation memory op =
            _op(bytes32(uint256(1) << 240), abi.encodePacked(address(recipient), uint256(0), hex"11223344"));
        op.callData = bytes.concat(IAccountExecute.executeUserOp.selector, op.callData);
        assertEq(policy.checkUserOpPolicy(id, op), 0);
    }

    /// @dev App grants name recipients with EQUAL alone; checkout keys still rely on GREATER_THAN
    ///      (positive approvals), and every condition must keep refusing what it excludes.
    function testEveryParameterConditionIsEnforced() public {
        bytes32 id = bytes32(bytes4(0x33333333));
        bytes4 selector = 0x11223344;
        ParamRule[] memory paramRules = new ParamRule[](4);
        paramRules[0] = ParamRule(ParamCondition.GREATER_THAN, 0, _word(0));
        paramRules[1] = ParamRule(ParamCondition.LESS_THAN_OR_EQUAL, 0, _word(100));
        paramRules[2] = ParamRule(ParamCondition.EQUAL, 32, _word(uint256(uint160(address(recipient)))));
        paramRules[3] = ParamRule(ParamCondition.NOT_EQUAL, 64, _word(7));
        Permission[] memory rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), address(recipient), selector, 0, paramRules);
        policy.onInstall(bytes.concat(id, abi.encode(rules)));

        assertEq(policy.checkUserOpPolicy(id, _call(selector, 50, address(recipient), 8)), 0);
        vm.expectRevert(ScopedCallPolicy.CallViolatesParamRule.selector);
        policy.checkUserOpPolicy(id, _call(selector, 0, address(recipient), 8));
        vm.expectRevert(ScopedCallPolicy.CallViolatesParamRule.selector);
        policy.checkUserOpPolicy(id, _call(selector, 101, address(recipient), 8));
        vm.expectRevert(ScopedCallPolicy.CallViolatesParamRule.selector);
        policy.checkUserOpPolicy(id, _call(selector, 50, address(0xdead), 8));
        vm.expectRevert(ScopedCallPolicy.CallViolatesParamRule.selector);
        policy.checkUserOpPolicy(id, _call(selector, 50, address(recipient), 7));
    }

    function _word(uint256 value) private pure returns (bytes32[] memory params) {
        params = new bytes32[](1);
        params[0] = bytes32(value);
    }

    function _call(bytes4 selector, uint256 amount, address to, uint256 other)
        private
        view
        returns (PackedUserOperation memory)
    {
        return _op(
            0, abi.encodePacked(address(recipient), uint256(0), abi.encodeWithSelector(selector, amount, to, other))
        );
    }

    function testInactiveAndDeprecatedIdsFailClosed() public {
        PackedUserOperation memory op = _op(0, abi.encodePacked(address(recipient), uint256(0)));
        vm.expectRevert(bytes(""));
        policy.checkUserOpPolicy(bytes32(0), op);
        policy.onUninstall(bytes.concat(ID));
        vm.expectRevert(bytes(""));
        policy.checkUserOpPolicy(ID, op);
    }

    function testReservedModeAndMalformedEnvelopeFailDuringValidation() public {
        bytes memory data = abi.encodePacked(address(recipient), uint256(0));
        vm.expectRevert(ScopedCallPolicy.InvalidCallType.selector);
        policy.checkUserOpPolicy(ID, _op(bytes32(uint256(2) << 240), data));
        vm.expectRevert(ScopedCallPolicy.InvalidCallType.selector);
        policy.checkUserOpPolicy(ID, _op(bytes32(uint256(1)), data));
        PackedUserOperation memory op = _op(0, data);
        // The bytes offset must stay inside this execution envelope.
        bytes memory malformed = op.callData;
        assembly ("memory-safe") { mstore(add(malformed, 68), 0xffff) }
        vm.expectRevert(bytes(""));
        policy.checkUserOpPolicy(ID, op);
        vm.expectRevert(bytes(""));
        policy.onInstall(bytes.concat(bytes32(bytes4(0x99999999)), abi.encode(uint256(0xffff))));
    }
}
