// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {INonceManager} from "account-abstraction/interfaces/INonceManager.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {SudoPolicy} from "../../src/kernel-7579-plugins/src/policies/SudoPolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WebAuthnValidator} from "../../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {AccountChangeLog} from "../../src/registries/AccountChangeLog.sol";
import {DETERMINISTIC_DEPLOYER} from "../utils/EntryPointV09.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IKernelV4Modules {
    error InvalidVid(bytes21 validationId);

    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
}

/// @dev Slice ID's account changes on Kernel v4 (c960b42) through EntryPoint v0.9 `handleOps`: a
///      WebAuthn root and a device permission of SudoPolicy and WebAuthnSigner. Every change is a
///      replayable operation (nonce bit 0x40) whose batch ends with the account's own call to
///      AccountChangeLog, at its manifest address, with the operation's nonce. The two changes
///      tested name the account nowhere else: removing a device (neither module emits on
///      uninstall) and a recovery cancel that only burns the recovery key's next nonce.
contract AccountChangeLogKernelTest is KernelV4Harness {
    bytes4 private constant DEVICE_ID = 0xde71ce01;
    bytes4 private constant RECOVERY_ID = 0x7ec0ae42;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant DEVICE_KEY = 0xDE71CE;

    WebAuthnValidator private rootValidator;
    WebAuthnSigner private webAuthnSigner;
    SudoPolicy private sudoPolicy;
    AccountChangeLog private changeLog;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WebAuthnValidator();
        webAuthnSigner = new WebAuthnSigner();
        sudoPolicy = new SudoPolicy();
        // As DeploySliceWalletContracts and the local seed deploy it.
        (bool deployed,) = DETERMINISTIC_DEPLOYER.call(
            bytes.concat(keccak256("slice.kernel.account-change-log.v1"), type(AccountChangeLog).creationCode)
        );
        changeLog = AccountChangeLog(
            vm.parseJsonAddress(vm.readFile("deployments/addresses.json"), ".contracts.accountChangeLog.address")
        );
        require(deployed && address(changeLog).code.length != 0, "AccountChangeLog deployment failed");

        packages.push(_rootInstall(address(rootValidator), _webAuthnInstallData(ROOT_KEY)));
        packages.push(_policyInstall(DEVICE_ID, address(sudoPolicy), ""));
        packages.push(_signerInstall(DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(DEVICE_KEY)));
        account = _accountAddress(packages, 0);
        kernelFactory.deploy(packages, 0);
    }

    // ==================== The record ====================

    function testRemovingADeviceNamesTheAccountAtTheChangesNonce() public {
        uint256 nonce = _rootNonce(0, true);
        PackedUserOperation memory op = _rootChange(nonce, _deviceRemoval());

        vm.recordLogs();
        _submit(op);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        _assertRecorded(logs, nonce);
        // The modules a removal runs emit nothing: without the record, no Slice contract shows it.
        assertEq(_countFrom(logs, address(sudoPolicy)), 0);
        assertEq(_countFrom(logs, address(webAuthnSigner)), 0);
        assertEq(_countFrom(logs, address(rootValidator)), 0);

        // The removal ran: the device passkey no longer signs for the account.
        (uint256 x,) = webAuthnSigner.webAuthnSignerStorage(bytes32(DEVICE_ID), account);
        assertEq(x, 0);
        PackedUserOperation memory removed = _deviceChange(_permissionNonce(DEVICE_ID, 0, true), _recoveryNonceBurn());
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(
                    IKernelV4Modules.InvalidVid.selector, bytes21(abi.encodePacked(bytes1(0x02), DEVICE_ID))
                )
            )
        );
        _submit(removed);
    }

    /// @dev Stopping a recovery on a chain its proposal never reached cancels nothing there: the
    ///      account only burns the recovery key's next nonce on EntryPoint, whose `incrementNonce`
    ///      emits nothing.
    function testACancelThatOnlyBurnsTheNonceNamesTheAccount() public {
        uint256 nonce = _rootNonce(0, true);
        uint192 recoveryKey = _recoveryKey();
        assertEq(ENTRY_POINT.getNonce(account, recoveryKey), uint256(recoveryKey) << 64);

        vm.recordLogs();
        _submit(_rootChange(nonce, _recoveryNonceBurn()));

        Vm.Log[] memory logs = vm.getRecordedLogs();
        _assertRecorded(logs, nonce);
        // Every other log is EntryPoint's own record of the operation.
        assertEq(_countFrom(logs, address(ENTRY_POINT)), logs.length - 1);
        // The burn ran: an operation signed for that sequence can never run.
        assertEq(ENTRY_POINT.getNonce(account, recoveryKey), uint256(recoveryKey) << 64 | 1);
    }

    /// @dev Why the record exists: without it, both changes run and only EntryPoint and the
    ///      account itself emit, the two emitters no Slice-only indexer watches.
    function testWithoutTheRecordNeitherChangeShowsAtAnySliceContract() public {
        uint256 nonce = _rootNonce(0, true);
        uint256 initial = vm.snapshotState();

        vm.recordLogs();
        _submit(_signedByRoot(_op(account, nonce, "", _calls(_deviceRemoval(), false, nonce))));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (uint256 x,) = webAuthnSigner.webAuthnSignerStorage(bytes32(DEVICE_ID), account);
        assertEq(x, 0);
        assertEq(_countFrom(logs, address(ENTRY_POINT)) + _countFrom(logs, account), logs.length);

        vm.revertToState(initial);
        vm.recordLogs();
        _submit(_signedByRoot(_op(account, nonce, "", _calls(_recoveryNonceBurn(), false, nonce))));
        logs = vm.getRecordedLogs();
        assertEq(ENTRY_POINT.getNonce(account, _recoveryKey()), uint256(_recoveryKey()) << 64 | 1);
        assertEq(_countFrom(logs, address(ENTRY_POINT)), logs.length);
    }

    /// @dev The caller is the account whichever key signed, and the nonce carries that key.
    function testADevicePasskeysChangeNamesTheAccountAtItsPermissionsNonce() public {
        uint256 nonce = _permissionNonce(DEVICE_ID, 0, true);

        vm.recordLogs();
        _submit(_deviceChange(nonce, _recoveryNonceBurn()));

        _assertRecorded(vm.getRecordedLogs(), nonce);
        assertEq(ENTRY_POINT.getNonce(account, _recoveryKey()), uint256(_recoveryKey()) << 64 | 1);
    }

    /// @dev The nonce is the same on every chain, so the record leaves the calldata, and the one
    ///      signature over it, valid everywhere.
    function testOneSignedChangeRecordsTheSameNonceOnEveryChain() public {
        uint256 nonce = _rootNonce(0, true);
        PackedUserOperation memory op = _rootChange(nonce, _deviceRemoval());
        uint256 initial = vm.snapshotState();

        uint64[4] memory chains = [uint64(1), 10, 8453, 42161];
        for (uint256 i = 0; i < chains.length; i++) {
            vm.revertToState(initial);
            vm.chainId(chains[i]);
            vm.recordLogs();
            _submit(op);
            _assertRecorded(vm.getRecordedLogs(), nonce);
        }
    }

    /// @dev A record of another nonce is the account's to make: the log holds what accounts say,
    ///      and readers match it against the operation that carried it.
    function testTheLogDoesNotCheckTheNonce() public {
        uint256 nonce = _rootNonce(0, true);
        address[] memory targets = new address[](1);
        targets[0] = address(changeLog);
        bytes[] memory data = new bytes[](1);
        data[0] = abi.encodeCall(AccountChangeLog.record, (nonce + 41));
        PackedUserOperation memory op = _op(account, nonce, "", _batch(targets, data));
        op.signature = _webAuthnSignature(ROOT_KEY, _signingHash(op));

        vm.expectEmit(true, true, false, true, address(changeLog));
        emit AccountChangeLog.AccountChanged(account, nonce + 41);
        _submit(op);
    }

    // ==================== Gas ====================

    /// @dev What the record adds to a change, measured on the same state with and without it:
    ///      the account's call (a cold address, a three-topic log) and its calldata, which the
    ///      transaction pays at 4 gas a zero byte and 16 a non-zero one.
    function testTheRecordAddsLittleGasToAChange() public {
        uint256 nonce = _rootNonce(0, true);

        // A batch that grows by one call: removing a device.
        _logRecordGas("device removal", _deviceRemoval(), nonce);
        // A single call that becomes a batch of two: the burn alone.
        _logRecordGas("burn-only cancel", _recoveryNonceBurn(), nonce);
    }

    // ==================== Helpers ====================

    struct Call {
        address target;
        bytes data;
    }

    /// @dev Logs, and bounds, what the same root-signed change takes with its record over without.
    function _logRecordGas(string memory change, Call[] memory calls, uint256 nonce) private {
        PackedUserOperation memory without = _signedByRoot(_op(account, nonce, "", _calls(calls, false, nonce)));
        PackedUserOperation memory withRecord = _signedByRoot(_op(account, nonce, "", _calls(calls, true, nonce)));

        uint256 initial = vm.snapshotState();
        uint256 plain = _submissionGas(without);
        vm.revertToState(initial);
        // The same operation costs the same again: the revert restored cold accesses too.
        assertEq(_submissionGas(without), plain);
        vm.revertToState(initial);
        uint256 execution = _submissionGas(withRecord) - plain;
        vm.revertToState(initial);
        uint256 callData = _calldataGas(withRecord) - _calldataGas(without);

        emit log_named_uint(string.concat(change, ": execution gas added"), execution);
        emit log_named_uint(string.concat(change, ": calldata gas added"), callData);
        emit log_named_uint(
            string.concat(change, ": calldata bytes added"), withRecord.callData.length - without.callData.length
        );
        assertLt(execution + callData, 10_000);
    }

    /// @dev The gas `handleOps` itself used, as the EVM counted it for that call.
    function _submissionGas(PackedUserOperation memory op) private returns (uint256) {
        _submit(op);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _calldataGas(PackedUserOperation memory op) private view returns (uint256 gas) {
        bytes memory data = _handleOps(op);
        for (uint256 i = 0; i < data.length; i++) {
            gas += data[i] == 0 ? 4 : 16;
        }
    }

    function _handleOps(PackedUserOperation memory op) private view returns (bytes memory) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        return abi.encodeCall(IEntryPoint.handleOps, (ops, payable(submitter)));
    }

    /// @dev A change's calldata: its calls, then the account's record of the operation's nonce.
    ///      Without the record (for the comparisons only), one call is a single execution.
    function _calls(Call[] memory calls, bool record, uint256 nonce) private view returns (bytes memory) {
        if (!record && calls.length == 1) return _single(calls[0].target, 0, calls[0].data);
        uint256 count = calls.length + (record ? 1 : 0);
        address[] memory targets = new address[](count);
        bytes[] memory data = new bytes[](count);
        for (uint256 i = 0; i < calls.length; i++) {
            targets[i] = calls[i].target;
            data[i] = calls[i].data;
        }
        if (record) {
            targets[calls.length] = address(changeLog);
            data[calls.length] = abi.encodeCall(AccountChangeLog.record, (nonce));
        }
        return _batch(targets, data);
    }

    /// @dev Uninstalls the device permission as Kernel requires: its policy, then its signer.
    function _deviceRemoval() private view returns (Call[] memory calls) {
        KernelInstall memory policy = _policyInstall(DEVICE_ID, address(sudoPolicy), "");
        KernelInstall memory signer =
            _signerInstall(DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(DEVICE_KEY));
        calls = new Call[](2);
        calls[0] = Call(account, _uninstall(policy));
        calls[1] = Call(account, _uninstall(signer));
    }

    function _uninstall(KernelInstall memory install) private pure returns (bytes memory) {
        return abi.encodeCall(
            IKernelV4Modules.uninstallModule,
            (install.moduleType, install.module, abi.encode(install.moduleData, install.internalData))
        );
    }

    function _recoveryKey() private pure returns (uint192) {
        return uint192(_permissionNonce(RECOVERY_ID, 0, true) >> 64);
    }

    function _recoveryNonceBurn() private pure returns (Call[] memory calls) {
        calls = new Call[](1);
        calls[0] = Call(address(ENTRY_POINT), abi.encodeCall(INonceManager.incrementNonce, (_recoveryKey())));
    }

    function _rootChange(uint256 nonce, Call[] memory calls) private view returns (PackedUserOperation memory) {
        return _signedByRoot(_op(account, nonce, "", _calls(calls, true, nonce)));
    }

    function _signedByRoot(PackedUserOperation memory op) private view returns (PackedUserOperation memory) {
        op.signature = _webAuthnSignature(ROOT_KEY, _signingHash(op));
        return op;
    }

    function _deviceChange(uint256 nonce, Call[] memory calls) private view returns (PackedUserOperation memory op) {
        op = _op(account, nonce, "", _calls(calls, true, nonce));
        op.signature = _permissionSignature(1, _webAuthnSignature(DEVICE_KEY, _signingHash(op)));
    }

    function _countFrom(Vm.Log[] memory logs, address emitter) private pure returns (uint256 count) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == emitter) count++;
        }
    }

    /// @dev The change log emitted once: `AccountChanged(account, nonce)`.
    function _assertRecorded(Vm.Log[] memory logs, uint256 nonce) private view {
        assertEq(_countFrom(logs, address(changeLog)), 1);
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != address(changeLog)) continue;
            assertEq(logs[i].topics.length, 3);
            assertEq(logs[i].topics[0], AccountChangeLog.AccountChanged.selector);
            assertEq(logs[i].topics[1], bytes32(uint256(uint160(account))));
            assertEq(logs[i].topics[2], bytes32(nonce));
            assertEq(logs[i].data.length, 0);
        }
    }
}
