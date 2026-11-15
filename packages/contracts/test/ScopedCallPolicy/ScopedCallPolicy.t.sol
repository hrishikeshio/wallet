// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {ScopedCallPolicy, Permission, ParamRule, CallType} from "../../src/policies/ScopedCallPolicy.sol";
import {PackedUserOperation} from "../../src/kernel-v3/src/interfaces/PackedUserOperation.sol";
import {IERC7579Account} from "../../src/interfaces/IERC7579Account.sol";
import {IAccountExecute} from "../../src/interfaces/IAccountExecute.sol";
import {Execution} from "../../src/kernel-v3/src/types/Structs.sol";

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

    function testInactiveAndDeprecatedIdsFailClosed() public {
        PackedUserOperation memory op = _op(0, abi.encodePacked(address(recipient), uint256(0)));
        vm.expectRevert();
        policy.checkUserOpPolicy(bytes32(0), op);
        policy.onUninstall(bytes.concat(ID));
        vm.expectRevert();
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
        vm.expectRevert();
        policy.checkUserOpPolicy(ID, op);
        vm.expectRevert();
        policy.onInstall(bytes.concat(bytes32(bytes4(0x99999999)), abi.encode(uint256(0xffff))));
    }
}
