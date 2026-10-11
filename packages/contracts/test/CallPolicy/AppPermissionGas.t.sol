// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {AppGrantFixture, IKernelV4Modules} from "./AppGrantFixture.sol";

/// @dev What an app grant costs through EntryPoint v0.9 `handleOps`, as the EVM counts the gas of
///      that call: one of the grant's operations, the first operation that also installs the
///      grant (Kernel's enable mode), and the root's operation that revokes it. Every measurement
///      starts from storage committed in `setUp`, so it pays cold accesses as a later transaction
///      does. A typical grant holds one call rule with two parameter rules (a capped token
///      transfer to one recipient); the largest holds the sixteen call rules the wallet SDK admits
///      in an app grant.
contract AppPermissionGasTest is AppGrantFixture {
    bytes4 private constant APP_ID = 0xa9910001;
    uint256 private constant PARAMETER_RULES = 2;

    /// @dev By the grant's number of call rules: an account holding the grant, and one holding
    ///      its root passkey only.
    mapping(uint256 callRules => address) private granted;
    mapping(uint256 callRules => address) private fresh;

    function setUp() public {
        _deployAppGrantModules();
        uint256[2] memory sizes = [uint256(1), 16];
        for (uint256 i = 0; i < sizes.length; i++) {
            granted[sizes[i]] = _deployAccount(_grant(APP_ID, _callRules(sizes[i], PARAMETER_RULES)), i);
            fresh[sizes[i]] = _deployAccount(new KernelInstall[](0), 100 + i);
        }
        _passValidAfter();
    }

    function testGasOfATypicalGrant() public {
        _measure("typical grant", 1, 310_000, 1_050_000, 280_000);
    }

    function testGasOfTheLargestAppGrant() public {
        _measure("16 call rules", 16, 310_000, 5_900_000, 280_000);
    }

    function _measure(
        string memory label,
        uint256 callRules,
        uint256 operationBound,
        uint256 installBound,
        uint256 revocationBound
    ) private {
        KernelInstall[] memory grant = _grant(APP_ID, _callRules(callRules, PARAMETER_RULES));
        uint256 initial = vm.snapshotState();

        (uint256 operation,) = _submissionGas(_grantOp(granted[callRules], APP_ID, _record(50)));
        vm.revertToState(initial);

        address account = fresh[callRules];
        uint256 installNonce = IKernelV4Modules(account).nonce(0);
        (uint256 install,) = _submissionGas(
            _enablingOp(account, APP_ID, installNonce, grant, _approval(account, installNonce, grant), _record(50))
        );
        assertEq(recorder.callCount(), 1);
        vm.revertToState(initial);

        (uint256 revocation, int256 refund) = _submissionGas(_revocation(granted[callRules], grant));
        assertFalse(_validationInfo(granted[callRules], APP_ID).installed);

        emit log_named_uint(string.concat(label, ": operation"), operation);
        emit log_named_uint(string.concat(label, ": first operation, installing the grant"), install);
        emit log_named_uint(string.concat(label, ": revocation"), revocation);
        emit log_named_int(string.concat(label, ": revocation, refund counter"), refund);
        assertLt(operation, operationBound);
        assertLt(install, installBound);
        assertLt(revocation, revocationBound);
    }

    /// @dev The gas `handleOps` itself used, as the EVM counted it for that call.
    function _submissionGas(PackedUserOperation memory op) private returns (uint256 used, int256 refund) {
        _submit(op);
        used = vm.lastCallGas().gasTotalUsed;
        refund = vm.lastCallGas().gasRefunded;
    }
}
