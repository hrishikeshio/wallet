// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {ParamCondition, ParamRule, Permission} from "../../src/policies/ScopedCallPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {CallRecorder} from "../utils/KernelV4Harness.sol";
import {AppGrantFixture, IKernelV4Modules} from "./AppGrantFixture.sol";

/// @dev An app grant under ERC-7562, on the opcodes its validation executes. A bundler validates
///      an operation in a sandbox: the modules it runs may touch only storage associated with the
///      account and may not read the environment. An app grant's modules run during validation
///      for every one of its operations, and so do their installs: the grant's first operation
///      installs it (Kernel's enable mode), or the account's creation does (`initCode`). Each
///      operation here first runs through EntryPoint v0.9 `handleOps`, then is validated again
///      from the same state with its opcodes recorded.
///
///      ScopedCallPolicy keeps each call rule in consecutive slots from one associated slot, so
///      a rule stays associated only while it fits the 128 slots ERC-7562 counts from there. The
///      policy refuses a rule over 127 words at install, as the wallet SDK does before it
///      (`normalizeWalletPolicyDescriptor`).
contract AppPermissionErc7562Test is AppGrantFixture {
    bytes4 private constant APP_ID = 0xa9910001;
    /// @dev The most one-value parameter rules the wallet SDK admits in a call rule: 3,936 bytes,
    ///      held in the slots +0..+123.
    uint256 private constant MAXIMUM_PARAMETER_RULES = 20;

    address private fresh;
    address private granted;

    function setUp() public {
        _deployAppGrantModules();
        fresh = _deployAccount(new KernelInstall[](0), 0);
        granted = _deployAccount(_grant(APP_ID, _callRules(2, 2)), 1);
        _passValidAfter();
    }

    function testTheFirstOperationsInstallStaysInAssociatedStorage() public {
        Vm.DebugStep[] memory steps = _validation(_enabling(_grant(APP_ID, _callRules(2, 2))), fresh);

        _assertGrantModulesFollowTheRules(steps, fresh);
        // The root validator checks the approval, also during validation.
        _assertFollowsTheRules(steps, fresh, address(rootValidator), false);
    }

    function testAnInstallAtAccountCreationStaysInAssociatedStorage() public {
        KernelInstall[] memory packages = _accountPackages(_grant(APP_ID, _callRules(2, 2)));
        address account = _accountAddress(packages, 2);
        PackedUserOperation memory op =
            _roomy(_op(account, _permissionNonce(APP_ID, 0, false), _initCode(packages, 2), _record(50)));
        op.signature = _permissionSignature(GRANT_POLICIES, _webAuthnSignature(SESSION_KEY, _signingHash(op)));

        Vm.DebugStep[] memory steps = _validation(op, account);

        _assertGrantModulesFollowTheRules(steps, account);
        _assertFollowsTheRules(steps, account, address(rootValidator), true);
    }

    function testALaterOperationStaysInAssociatedStorage() public {
        Vm.DebugStep[] memory steps = _validation(_grantOp(granted, APP_ID, _record(50)), granted);

        Erc7562Trace.Report memory report = _assertFollowsTheRules(steps, granted, address(callPolicy), false);
        assertGt(report.reads, 0);
        // RateLimitPolicy spends one of the grant's operations.
        report = _assertFollowsTheRules(steps, granted, address(rateLimitPolicy), true);
        _assertFollowsTheRules(steps, granted, address(timestampPolicy), false);
        _assertFollowsTheRules(steps, granted, address(webAuthnSigner), false);
        _assertStateless(steps, granted);
    }

    /// @dev The largest call rule the SDK admits, to its last slot, as ScopedCallPolicy stores it.
    function testTheLargestCallRuleIsStoredInAssociatedStorage() public {
        Vm.DebugStep[] memory steps = _traceInstall(fresh, _grant(APP_ID, _callRules(1, MAXIMUM_PARAMETER_RULES)));

        Erc7562Trace.Report memory report = _assertFollowsTheRules(steps, fresh, address(callPolicy), true);
        // The rule's length and its 123 words, the policy's status, the account's count of installs.
        assertEq(report.writes, 124 + 2);
    }

    /// @dev And as ScopedCallPolicy reads it back for each of the grant's operations.
    function testTheLargestCallRuleIsReadFromAssociatedStorage() public {
        vm.prank(fresh);
        IKernelV4Modules(fresh).installModule(_grant(APP_ID, _callRules(1, MAXIMUM_PARAMETER_RULES)));

        Vm.DebugStep[] memory steps = _validation(_grantOp(fresh, APP_ID, _record(50)), fresh);

        Erc7562Trace.Report memory report = _assertFollowsTheRules(steps, fresh, address(callPolicy), false);
        // The rule's length and its 123 words, and the id's status, which the policy checks first.
        assertEq(report.reads, 124 + 1);
    }

    /// @dev The largest rule ScopedCallPolicy admits, 127 words, reaches the last associated slot.
    function testACallRuleAtThePolicysBoundStaysInAssociatedStorage() public {
        Vm.DebugStep[] memory steps = _traceInstall(fresh, _grant(APP_ID, _oneOfRule(119)));

        Erc7562Trace.Report memory report = _assertFollowsTheRules(steps, fresh, address(callPolicy), true);
        // The rule's length and its 127 words, the policy's status, the account's count of installs.
        assertEq(report.writes, 128 + 2);
    }

    /// @dev One word more would leave the account's associated storage, so the install is refused
    ///      and no bundler sees an operation that stores or reads such a rule.
    function testALargerCallRuleIsRefusedAtInstall() public {
        vm.startPrank(fresh);
        vm.expectRevert(IKernelV4Modules.ModuleInstallFailed.selector);
        IKernelV4Modules(fresh).installModule(_grant(APP_ID, _oneOfRule(120)));
        vm.expectRevert(IKernelV4Modules.ModuleInstallFailed.selector);
        IKernelV4Modules(fresh).installModule(_grant(APP_ID, _callRules(1, MAXIMUM_PARAMETER_RULES + 1)));
        vm.stopPrank();
    }

    // ==================== Helpers ====================

    /// @dev One call rule with one ONE_OF parameter rule of `params` values: 8 + `params` words.
    function _oneOfRule(uint256 params) private view returns (bytes memory) {
        ParamRule[] memory rules = new ParamRule[](1);
        rules[0] = ParamRule({condition: ParamCondition.ONE_OF, offset: 0, params: new bytes32[](params)});
        Permission[] memory permissions = new Permission[](1);
        permissions[0] = Permission({
            callType: CallType.wrap(0x00),
            target: address(recorder),
            selector: CallRecorder.record.selector,
            valueLimit: 0,
            rules: rules
        });
        return abi.encode(permissions);
    }

    function _enabling(KernelInstall[] memory grant) private view returns (PackedUserOperation memory) {
        uint256 installNonce = IKernelV4Modules(fresh).nonce(0);
        return _enablingOp(fresh, APP_ID, installNonce, grant, _approval(fresh, installNonce, grant), _record(50));
    }

    /// @dev `op` runs for `account` through `handleOps`; then, from the state it started in, the
    ///      opcodes of its validation.
    function _validation(PackedUserOperation memory op, address account) private returns (Vm.DebugStep[] memory steps) {
        uint256 initial = vm.snapshotState();
        _submit(op);
        assertEq(recorder.lastCaller(), account);
        vm.revertToState(initial);
        return _traceValidation(op);
    }

    /// @dev Each stateful module of the grant writes its configuration, all of it associated with
    ///      the account, and none reads the environment.
    function _assertGrantModulesFollowTheRules(Vm.DebugStep[] memory steps, address account) private view {
        _assertFollowsTheRules(steps, account, address(callPolicy), true);
        _assertFollowsTheRules(steps, account, address(timestampPolicy), true);
        _assertFollowsTheRules(steps, account, address(rateLimitPolicy), true);
        _assertFollowsTheRules(steps, account, address(webAuthnSigner), true);
        _assertStateless(steps, account);
    }

    function _assertFollowsTheRules(Vm.DebugStep[] memory steps, address account, address module, bool writes)
        private
        pure
        returns (Erc7562Trace.Report memory report)
    {
        report = Erc7562Trace.inspect(steps, account, module);
        assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
        assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
        if (writes) assertGt(report.writes, 0);
        else assertEq(report.writes, 0);
    }

    /// @dev DenySignaturePolicy touches no storage at all.
    function _assertStateless(Vm.DebugStep[] memory steps, address account) private view {
        Erc7562Trace.Report memory report = _assertFollowsTheRules(steps, account, address(denySignaturePolicy), false);
        assertEq(report.reads, 0);
    }
}
