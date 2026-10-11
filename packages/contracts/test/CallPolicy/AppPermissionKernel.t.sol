// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {
    CallPolicy,
    ParamCondition,
    ParamRule,
    Permission
} from "../../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {RateLimitPolicy} from "../../src/kernel-7579-plugins-v3/policies/ratelimit/src/RateLimitPolicy.sol";
import {TimestampPolicy} from "../../src/kernel-7579-plugins-v3/policies/timestamp/src/TimestampPolicy.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WebAuthnValidator} from "../../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {CallRecorder, KernelV4Harness} from "../utils/KernelV4Harness.sol";

/// @dev An app permission as `@slicekit/wallet` installs it (`toWalletPermissionPolicies`), on
///      Kernel v4 (c960b42) through EntryPoint v0.9 `handleOps`: CallPolicy v0.0.4 with the
///      wallet's parameter conditions (equal 0, greater_than 1, less_than_or_equal 4, not_equal 5),
///      TimestampPolicy's validity window and RateLimitPolicy's spaced, finite budget
///      (kernel-7579-plugins 00746ff5), then Slice's DenySignaturePolicy, signed by a session key
///      through PR #61's WebAuthnSigner. test/DenySignaturePolicy covers the messages that last policy
///      keeps the key from signing, and AppPermissionRevocation.t.sol what revoking the grant ends.
contract AppPermissionKernelTest is KernelV4Harness {
    bytes4 private constant APP_ID = 0xa9910001;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant SESSION_KEY = 0x5E5510;
    uint256 private constant POLICIES = 4;
    uint48 private constant INTERVAL = 1 hours;
    uint48 private constant COUNT = 2;
    address private constant RECIPIENT = address(0xbeef);

    WebAuthnValidator private rootValidator;
    CallPolicy private callPolicy;
    TimestampPolicy private timestampPolicy;
    RateLimitPolicy private rateLimitPolicy;
    DenySignaturePolicy private denySignaturePolicy;
    WebAuthnSigner private webAuthnSigner;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;
    uint48 private validAfter;
    uint48 private validUntil;
    uint64 private sequence;

    function setUp() public {
        vm.warp(1_800_000_000);
        _deployKernelV4();
        rootValidator = new WebAuthnValidator();
        callPolicy = new CallPolicy();
        timestampPolicy = new TimestampPolicy();
        rateLimitPolicy = new RateLimitPolicy();
        denySignaturePolicy = new DenySignaturePolicy();
        webAuthnSigner = new WebAuthnSigner();
        recorder = new CallRecorder();
        validAfter = uint48(block.timestamp);
        validUntil = uint48(block.timestamp + 1 days);

        packages.push(_rootInstall(address(rootValidator), _webAuthnInstallData(ROOT_KEY)));
        packages.push(_policyInstall(APP_ID, address(callPolicy), _callRules()));
        packages.push(_policyInstall(APP_ID, address(timestampPolicy), abi.encode(validAfter, validUntil)));
        packages.push(_policyInstall(APP_ID, address(rateLimitPolicy), abi.encodePacked(INTERVAL, COUNT, validAfter)));
        packages.push(_policyInstall(APP_ID, address(denySignaturePolicy), ""));
        packages.push(_signerInstall(APP_ID, address(webAuthnSigner), _webAuthnInstallData(SESSION_KEY)));
        account = _accountAddress(packages, 0);
        kernelFactory.deploy(packages, 0);
        vm.deal(account, 10 ether);
        // EntryPoint v0.9 treats an operation as due only strictly after its validAfter.
        vm.warp(block.timestamp + 1);
    }

    // ==================== CallPolicy ====================

    function testACallWithinItsRulesRuns() public {
        _submit(_appOp(_record(50, RECIPIENT, 0)));

        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
    }

    function testEveryParameterConditionIsEnforced() public {
        _expectRuleViolation(_record(0, RECIPIENT, 0)); // greater_than 0
        _expectRuleViolation(_record(101, RECIPIENT, 0)); // less_than_or_equal 100
        _expectRuleViolation(_record(50, address(0xdead), 0)); // equal RECIPIENT
        _expectRuleViolation(_single(address(recorder), 0, abi.encodeCall(CallRecorder.other, (7)))); // not_equal 7

        _submit(_appOp(_single(address(recorder), 0, abi.encodeCall(CallRecorder.other, (8)))));
        assertEq(recorder.callCount(), 1);
    }

    function testTheValueLimitIsEnforced() public {
        PackedUserOperation memory op = _appOp(_record(50, RECIPIENT, 1 ether + 1));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(CallPolicy.CallViolatesValueRule.selector)
            )
        );
        _submit(op);
    }

    function testAnUnlistedCallIsRejected() public {
        PackedUserOperation memory op =
            _appOp(_single(address(rootValidator), 0, abi.encodeCall(WebAuthnValidator.onUninstall, (""))));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(CallPolicy.InvalidCallData.selector)
            )
        );
        _submit(op);
    }

    function testEveryCallOfABatchIsChecked() public {
        address[] memory targets = new address[](2);
        targets[0] = address(recorder);
        targets[1] = address(recorder);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(CallRecorder.record, (10, RECIPIENT));
        data[1] = abi.encodeCall(CallRecorder.other, (8));
        _submit(_appOp(_batch(targets, data)));
        assertEq(recorder.callCount(), 2);

        data[1] = abi.encodeCall(CallRecorder.other, (7));
        _expectRuleViolation(_batch(targets, data));
    }

    // ==================== TimestampPolicy ====================

    function testThePermissionExpiresWithItsWindow() public {
        vm.warp(validUntil + 1);
        PackedUserOperation memory op = _appOp(_record(50, RECIPIENT, 0));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _submit(op);
    }

    // ==================== RateLimitPolicy ====================

    /// @dev Operations are spaced by the interval and capped at the count, never refilled.
    function testOperationsAreSpacedAndCapped() public {
        _submit(_appOp(_record(1, RECIPIENT, 0)));

        PackedUserOperation memory early = _appOp(_record(2, RECIPIENT, 0));
        sequence--;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _submit(early);

        vm.warp(block.timestamp + INTERVAL);
        _submit(_appOp(_record(2, RECIPIENT, 0)));

        vm.warp(block.timestamp + 3 * INTERVAL);
        PackedUserOperation memory third = _appOp(_record(3, RECIPIENT, 0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(third);
        assertEq(recorder.callCount(), 2);
    }

    /// @dev Each operation's turn is counted from the grant's start, not from the operation before
    ///      it: a turn not used yet stays available, so after a pause two run back to back.
    function testATurnNotUsedYetStaysAvailable() public {
        vm.warp(block.timestamp + INTERVAL);
        _submit(_appOp(_record(1, RECIPIENT, 0)));
        _submit(_appOp(_record(2, RECIPIENT, 0)));
        assertEq(recorder.callCount(), 2);

        // The count is the grant's whole budget: nothing refills it.
        vm.warp(block.timestamp + 3 * INTERVAL);
        PackedUserOperation memory third = _appOp(_record(3, RECIPIENT, 0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(third);
    }

    // ==================== Signer ====================

    function testOnlyTheSessionKeySignsForThePermission() public {
        PackedUserOperation memory op = _op(account, _permissionNonce(APP_ID, 0, false), "", _record(50, RECIPIENT, 0));
        op.signature = _permissionSignature(POLICIES, _webAuthnSignature(ROOT_KEY, _signingHash(op)));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
    }

    // ==================== Helpers ====================

    /// @dev `record(amount, recipient)`: 0 < amount <= 100, recipient == RECIPIENT, at most 1 ether.
    ///      `other(n)`: n != 7.
    function _callRules() private view returns (bytes memory) {
        Permission[] memory permissions = new Permission[](2);
        ParamRule[] memory recordRules = new ParamRule[](3);
        recordRules[0] = _rule(ParamCondition.GREATER_THAN, 0, bytes32(0));
        recordRules[1] = _rule(ParamCondition.LESS_THAN_OR_EQUAL, 0, bytes32(uint256(100)));
        recordRules[2] = _rule(ParamCondition.EQUAL, 32, bytes32(uint256(uint160(RECIPIENT))));
        permissions[0] = Permission({
            callType: CallType.wrap(0x00),
            target: address(recorder),
            selector: CallRecorder.record.selector,
            valueLimit: 1 ether,
            rules: recordRules
        });
        ParamRule[] memory otherRules = new ParamRule[](1);
        otherRules[0] = _rule(ParamCondition.NOT_EQUAL, 0, bytes32(uint256(7)));
        permissions[1] = Permission({
            callType: CallType.wrap(0x00),
            target: address(recorder),
            selector: CallRecorder.other.selector,
            valueLimit: 0,
            rules: otherRules
        });
        return abi.encode(permissions);
    }

    function _rule(ParamCondition condition, uint64 offset, bytes32 param) private pure returns (ParamRule memory) {
        bytes32[] memory params = new bytes32[](1);
        params[0] = param;
        return ParamRule({condition: condition, offset: offset, params: params});
    }

    function _record(uint256 amount, address recipient, uint256 value) private view returns (bytes memory) {
        return _single(address(recorder), value, abi.encodeCall(CallRecorder.record, (amount, recipient)));
    }

    function _appOp(bytes memory callData) private returns (PackedUserOperation memory op) {
        op = _op(account, _permissionNonce(APP_ID, sequence++, false), "", callData);
        op.signature = _permissionSignature(POLICIES, _webAuthnSignature(SESSION_KEY, _signingHash(op)));
    }

    function _expectRuleViolation(bytes memory callData) private {
        PackedUserOperation memory op = _appOp(callData);
        sequence--;
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(CallPolicy.CallViolatesParamRule.selector)
            )
        );
        _submit(op);
    }
}
