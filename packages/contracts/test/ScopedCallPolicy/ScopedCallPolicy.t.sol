// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {ScopedCallPolicy, Permission, ParamRule, ParamCondition, CallType} from "../../src/policies/ScopedCallPolicy.sol";
import {CallPolicy} from "../../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {PackedUserOperation} from "../../src/kernel-v3/src/interfaces/PackedUserOperation.sol";
import {IERC7579Account} from "../../src/interfaces/IERC7579Account.sol";
import {IAccountExecute} from "../../src/interfaces/IAccountExecute.sol";
import {Execution} from "../../src/kernel-v3/src/types/Structs.sol";

contract ScopedCallPolicyTest is Test {
    bytes32 constant ID = bytes32(bytes4(0x12345678));
    address constant RECIPIENT = address(0xBEEF);
    ScopedCallPolicy policy;
    CallPolicy upstream;

    function setUp() public {
        policy = new ScopedCallPolicy();
        upstream = new CallPolicy();
        _install(ID, RECIPIENT, bytes4(0), new ParamRule[](0));
    }

    function _install(bytes32 id, address target, bytes4 selector, ParamRule[] memory params) private {
        Permission[] memory rules = new Permission[](1);
        rules[0] = Permission(CallType.wrap(0), target, selector, 1 ether, params);
        bytes memory data = bytes.concat(id, abi.encode(rules));
        policy.onInstall(data);
        upstream.onInstall(data);
    }

    function _op(bytes32 mode, bytes memory data) private pure returns (PackedUserOperation memory op) {
        op.callData = abi.encodeCall(IERC7579Account.execute, (mode, data));
    }

    function _assertAccepted(bytes32 id, PackedUserOperation memory op) private {
        assertEq(upstream.checkUserOpPolicy(id, op), 0);
        assertEq(policy.checkUserOpPolicy(id, op), 0);
        op.callData = bytes.concat(IAccountExecute.executeUserOp.selector, op.callData);
        assertEq(policy.checkUserOpPolicy(id, op), 0);
    }

    function _assertRejected(bytes32 id, PackedUserOperation memory op) private {
        vm.expectRevert();
        upstream.checkUserOpPolicy(id, op);
        vm.expectRevert();
        policy.checkUserOpPolicy(id, op);
        op.callData = bytes.concat(IAccountExecute.executeUserOp.selector, op.callData);
        vm.expectRevert();
        policy.checkUserOpPolicy(id, op);
    }

    function testZeroSelectorMatchesUpstreamForEmptyAndNonemptyData() public {
        _assertAccepted(ID, _op(0, abi.encodePacked(RECIPIENT, uint256(1 ether))));
        _assertAccepted(ID, _op(0, abi.encodePacked(RECIPIENT, uint256(0), hex"00000000")));
        _assertAccepted(ID, _op(0, abi.encodePacked(RECIPIENT, uint256(0), bytes4(0), abi.encode(uint256(7)))));
    }

    function testZeroSelectorParameterRulesMatchUpstream() public {
        bytes32 id = bytes32(bytes4(0x44556677));
        bytes32[] memory values = new bytes32[](1);
        values[0] = bytes32(uint256(7));
        ParamRule[] memory params = new ParamRule[](1);
        params[0] = ParamRule(ParamCondition.EQUAL, 0, values);
        _install(id, RECIPIENT, bytes4(0), params);
        _assertAccepted(id, _op(0, abi.encodePacked(RECIPIENT, uint256(0), bytes4(0), abi.encode(uint256(7)))));
        _assertRejected(id, _op(0, abi.encodePacked(RECIPIENT, uint256(0), bytes4(0), abi.encode(uint256(8)))));
        _assertRejected(id, _op(0, abi.encodePacked(RECIPIENT, uint256(0))));
    }

    function testShortCalldataAndOutOfScopeCallsStillRejectLikeUpstream() public {
        for (uint256 i = 1; i < 4; i++) {
            _assertRejected(ID, _op(0, abi.encodePacked(RECIPIENT, uint256(0), new bytes(i))));
        }
        _assertRejected(ID, _op(0, abi.encodePacked(RECIPIENT, uint256(1 ether + 1), hex"00000000")));
        _assertRejected(ID, _op(0, abi.encodePacked(address(0xCAFE), uint256(0), hex"00000000")));
        _assertRejected(ID, _op(0, abi.encodePacked(RECIPIENT, uint256(0), hex"11223344")));
    }

    function testWildcardAndBatchZeroSelectorMatchUpstream() public {
        bytes32 wildcard = bytes32(bytes4(0x87654321));
        _install(wildcard, address(0), bytes4(0), new ParamRule[](0));
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(RECIPIENT, 1 ether, "");
        calls[1] = Execution(address(0xCAFE), 0, abi.encodePacked(bytes4(0), uint256(7)));
        _assertAccepted(wildcard, _op(bytes32(uint256(1) << 248), abi.encode(calls)));
        calls[1].callData = hex"11223344";
        _assertRejected(wildcard, _op(bytes32(uint256(1) << 248), abi.encode(calls)));
    }

    function testNonzeroSelectorAndTryModeRemainAvailable() public {
        bytes32 id = bytes32(bytes4(0xaabbccdd));
        _install(id, RECIPIENT, bytes4(0x11223344), new ParamRule[](0));
        _assertAccepted(id, _op(bytes32(uint256(1) << 240), abi.encodePacked(RECIPIENT, uint256(0), hex"11223344")));
    }

    function testInactiveAndDeprecatedIdsFailClosed() public {
        PackedUserOperation memory op = _op(0, abi.encodePacked(RECIPIENT, uint256(0)));
        vm.expectRevert();
        policy.checkUserOpPolicy(bytes32(0), op);
        policy.onUninstall(bytes.concat(ID));
        vm.expectRevert();
        policy.checkUserOpPolicy(ID, op);
    }

    function testReservedModeAndMalformedEnvelopeFailDuringValidation() public {
        bytes memory data = abi.encodePacked(RECIPIENT, uint256(0));
        vm.expectRevert(ScopedCallPolicy.InvalidCallType.selector);
        policy.checkUserOpPolicy(ID, _op(bytes32(uint256(2) << 240), data));
        vm.expectRevert(ScopedCallPolicy.InvalidCallType.selector);
        policy.checkUserOpPolicy(ID, _op(bytes32(uint256(1)), data));
        PackedUserOperation memory op = _op(0, data);
        // The bytes offset must stay inside this execution envelope.
        bytes memory malformed = op.callData;
        assembly ("memory-safe") { mstore(add(malformed, 68), 0xffff) }
        vm.expectRevert();
        policy.checkUserOpPolicy(ID, op);
        vm.expectRevert();
        policy.onInstall(bytes.concat(bytes32(bytes4(0x99999999)), abi.encode(uint256(0xffff))));
    }
}
