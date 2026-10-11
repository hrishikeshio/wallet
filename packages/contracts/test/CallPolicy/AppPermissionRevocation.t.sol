// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {CallPolicy, Status} from "../../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {AppGrantFixture, IKernelV4Modules} from "./AppGrantFixture.sol";

/// @dev What revoking an app grant ends. The root approves a grant's modules off chain, at one of
///      the account's install nonces, and whoever holds that approval installs the grant with it:
///      in an operation's validation (Kernel's enable mode) or by handing it to the account. An
///      approval the root never withdrew is as good after the grant's revocation as before: only
///      the grant's own modules can refuse to come back. CallPolicy v0.0.4, TimestampPolicy and
///      RateLimitPolicy (kernel-7579-plugins 00746ff5) do, for good, and they refuse to be
///      installed over a live grant too.
contract AppPermissionRevocationTest is AppGrantFixture {
    bytes4 private constant APP_ID = 0xa9910001;
    bytes4 private constant RENEWED_ID = 0xa9910002;
    uint192 private constant FIRST_APPROVAL_KEY = 1;
    uint192 private constant SECOND_APPROVAL_KEY = 2;
    bytes4 private constant INVALID_NONCE = bytes4(keccak256("InvalidNonce()"));

    address private account;
    KernelInstall[] private grant;
    uint256 private firstNonce;
    uint256 private secondNonce;
    bytes private firstApproval;
    bytes private secondApproval;

    function setUp() public {
        _deployAppGrantModules();
        account = _deployAccount(new KernelInstall[](0), 0);
        KernelInstall[] memory installs = _grant(APP_ID, _callRules(1, 2));
        for (uint256 i = 0; i < installs.length; i++) {
            grant.push(installs[i]);
        }
        // The root approves the grant twice, each approval at its own install nonce.
        firstNonce = IKernelV4Modules(account).nonce(FIRST_APPROVAL_KEY);
        secondNonce = IKernelV4Modules(account).nonce(SECOND_APPROVAL_KEY);
        firstApproval = _approval(account, firstNonce, installs);
        secondApproval = _approval(account, secondNonce, installs);
        _passValidAfter();

        _submit(_enablingOp(account, APP_ID, firstNonce, grant, firstApproval, _record(50)));
        assertTrue(_validationInfo(account, APP_ID).installed);
        assertEq(recorder.callCount(), 1);
    }

    function testARevokedGrantCannotBeInstalledAgainByReplayingItsApproval() public {
        _submit(_revocation(account, grant));
        assertFalse(_validationInfo(account, APP_ID).installed);

        // The approval that installed it is spent: Kernel takes an install nonce once.
        PackedUserOperation memory op = _enablingOp(account, APP_ID, firstNonce, grant, firstApproval, _record(51));
        vm.expectRevert(_validationRevert(INVALID_NONCE));
        _submit(op);

        // The other approval is not: its nonce is free and the root's signature holds. The
        // grant's policies refuse the install.
        op = _enablingOp(account, APP_ID, secondNonce, grant, secondApproval, _record(51));
        vm.expectRevert(_validationRevert(IKernelV4Modules.ModuleInstallFailed.selector));
        _submit(op);
        // Anyone may also hand an approval to the account itself.
        vm.expectRevert(IKernelV4Modules.ModuleInstallFailed.selector);
        IKernelV4Modules(account).installModule(false, secondNonce, grant, secondApproval);

        assertFalse(_validationInfo(account, APP_ID).installed);
        assertEq(recorder.callCount(), 1);
        assertEq(uint8(callPolicy.status(bytes32(APP_ID), account)), uint8(Status.Deprecated));
        // The refused installs left the approval's nonce unspent, and it still installs nothing.
        assertEq(IKernelV4Modules(account).nonce(SECOND_APPROVAL_KEY), secondNonce);
    }

    /// @dev Not even the account's root brings the id back. A renewed grant has another id: the
    ///      SDK derives a grant's id from its validity window and its key, among the rest.
    function testARevokedGrantsIdIsNeverInstalledAgain() public {
        _submit(_revocation(account, grant));

        vm.expectRevert(IKernelV4Modules.ModuleInstallFailed.selector);
        vm.prank(account);
        IKernelV4Modules(account).installModule(grant);

        KernelInstall[] memory renewed = _grant(RENEWED_ID, _callRules(1, 2));
        uint256 installNonce = IKernelV4Modules(account).nonce(0);
        _submit(
            _enablingOp(
                account, RENEWED_ID, installNonce, renewed, _approval(account, installNonce, renewed), _record(51)
            )
        );
        assertTrue(_validationInfo(account, RENEWED_ID).installed);
        assertEq(recorder.callCount(), 2);
    }

    /// @dev A live grant keeps the rules, the window and the budget it was installed with: no
    ///      approval of the same id, of these modules or of wider ones, installs over it.
    function testALiveGrantCannotBeInstalledOver() public {
        PackedUserOperation memory op = _enablingOp(account, APP_ID, secondNonce, grant, secondApproval, _record(51));
        vm.expectRevert(_validationRevert(IKernelV4Modules.ModuleInstallFailed.selector));
        _submit(op);

        // The same id with no parameter rule: any amount, to anyone.
        KernelInstall[] memory wider = _grant(APP_ID, _callRules(1, 0));
        uint256 installNonce = IKernelV4Modules(account).nonce(0);
        op = _enablingOp(account, APP_ID, installNonce, wider, _approval(account, installNonce, wider), _record(101));
        vm.expectRevert(_validationRevert(IKernelV4Modules.ModuleInstallFailed.selector));
        _submit(op);
        vm.expectRevert(IKernelV4Modules.ModuleInstallFailed.selector);
        vm.prank(account);
        IKernelV4Modules(account).installModule(wider);

        // The grant is as it was: its amount rule holds, and one of its operations is spent.
        op = _grantOp(account, APP_ID, _record(101));
        vm.expectRevert(_validationRevert(CallPolicy.CallViolatesParamRule.selector));
        _submit(op);
        (, uint48 remaining,) = rateLimitPolicy.rateLimitConfigs(bytes32(APP_ID), account);
        assertEq(remaining, COUNT - 1);
        vm.warp(block.timestamp + INTERVAL);
        _submit(_grantOp(account, APP_ID, _record(100)));
        assertEq(recorder.callCount(), 2);
    }

    function _validationRevert(bytes4 selector) private pure returns (bytes memory) {
        return abi.encodeWithSelector(
            IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", abi.encodeWithSelector(selector)
        );
    }
}
