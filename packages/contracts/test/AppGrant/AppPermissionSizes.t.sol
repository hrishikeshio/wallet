// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {AppGrantFixture, IKernelV4Modules} from "./AppGrantFixture.sol";

/// @dev An app grant through EntryPoint v0.9 `handleOps`, at a typical size and at the largest the
///      wallet SDK admits: one of the grant's operations, the first operation that also installs the
///      grant (Kernel's enable mode), and the root's operation that revokes it. A typical grant holds
///      one call rule (a token transfer to one recipient) and the token's limit; the largest holds the
///      sixteen call rules the wallet SDK admits in an app grant, beside the same limit.
contract AppPermissionSizesTest is AppGrantFixture {
    bytes4 private constant APP_ID = 0xa9910001;
    uint256 private constant POLICIES = 5;

    /// @dev By the grant's number of call rules: an account holding the grant, and one holding
    ///      its root passkey only.
    mapping(uint256 callRules => address) private granted;
    mapping(uint256 callRules => address) private fresh;

    function setUp() public {
        _deployAppGrantModules();
        uint256[2] memory sizes = [uint256(1), 16];
        for (uint256 i = 0; i < sizes.length; i++) {
            granted[sizes[i]] = _deployAccount(_grant(APP_ID, _callRules(sizes[i])), i);
            fresh[sizes[i]] = _deployAccount(new KernelInstall[](0), 100 + i);
        }
        _passValidAfter();
    }

    function testATypicalGrantRunsInstallsAndIsRevoked() public {
        _runInstallRevoke(1);
    }

    function testTheLargestAppGrantRunsInstallsAndIsRevoked() public {
        _runInstallRevoke(16);
    }

    function _runInstallRevoke(uint256 callRules) private {
        KernelInstall[] memory grant = _grant(APP_ID, _callRules(callRules));
        uint256 initial = vm.snapshotState();

        _submit(_grantOp(granted[callRules], APP_ID, POLICIES, _transfer(50)));
        assertEq(token.balanceOf(RECIPIENT), 50);
        vm.revertToState(initial);

        address account = fresh[callRules];
        uint256 installNonce = IKernelV4Modules(account).nonce(0);
        _submit(
            _enablingOp(account, APP_ID, installNonce, grant, _approval(account, installNonce, grant), _transfer(50))
        );
        assertEq(token.balanceOf(RECIPIENT), 50);
        assertEq(_spent(account, APP_ID), 50);
        vm.revertToState(initial);

        _submit(_revocation(granted[callRules], grant));
        assertFalse(_validationInfo(granted[callRules], APP_ID).installed);
        assertEq(spendingLimitHook.listLength(_hookId(APP_ID), granted[callRules]), 0);
    }
}
