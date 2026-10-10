// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, Vm} from "forge-std/Test.sol";
import {AccountChangeLog} from "../../src/registries/AccountChangeLog.sol";

contract AccountChangeLogTest is Test {
    AccountChangeLog internal changeLog;

    address internal account = makeAddr("account");
    address internal otherAccount = makeAddr("other account");

    function setUp() public {
        changeLog = new AccountChangeLog();
    }

    function testRecordNamesTheCallerAndItsNonce(address caller, uint256 nonce) public {
        vm.expectEmit(true, true, false, true, address(changeLog));
        emit AccountChangeLog.AccountChanged(caller, nonce);
        vm.prank(caller);
        changeLog.record(nonce);
    }

    /// @dev Both fields are indexed: an indexer filters by account or by nonce, and reads no data.
    function testRecordEmitsOneLogOfThreeTopicsAndNoData() public {
        uint256 nonce = uint256(0x40) << 248 | 7;
        vm.recordLogs();
        vm.prank(account);
        changeLog.record(nonce);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(changeLog));
        assertEq(logs[0].topics.length, 3);
        assertEq(logs[0].topics[0], keccak256("AccountChanged(address,uint256)"));
        assertEq(logs[0].topics[1], bytes32(uint256(uint160(account))));
        assertEq(logs[0].topics[2], bytes32(nonce));
        assertEq(logs[0].data.length, 0);
    }

    /// @dev No access control: anyone records, and only ever under its own address.
    function testACallerCanOnlyNameItself() public {
        vm.recordLogs();
        vm.prank(account);
        changeLog.record(1);
        vm.prank(otherAccount);
        changeLog.record(1);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertEq(logs[0].topics[1], bytes32(uint256(uint160(account))));
        assertEq(logs[1].topics[1], bytes32(uint256(uint160(otherAccount))));
    }

    function testRecordTouchesNoStorage() public {
        vm.record();
        vm.prank(account);
        changeLog.record(1);

        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(changeLog));
        assertEq(reads.length, 0);
        assertEq(writes.length, 0);
    }

    function testRecordTakesNoValue() public {
        vm.deal(account, 1 ether);
        vm.prank(account);
        (bool success,) = address(changeLog).call{value: 1}(abi.encodeCall(AccountChangeLog.record, (1)));

        assertFalse(success);
        assertEq(address(changeLog).balance, 0);
    }

    /// @dev `record` is the whole interface: no other selector, no fallback, no receive.
    function testNothingElseIsCallable(bytes4 selector, bytes calldata arguments) public {
        vm.assume(selector != AccountChangeLog.record.selector);
        (bool success,) = address(changeLog).call(abi.encodePacked(selector, arguments));
        assertFalse(success);

        (success,) = address(changeLog).call("");
        assertFalse(success);
    }

    /// @dev What `@slicekit/wallet` encodes and admits, and what an indexer filters on.
    function testSelectorAndEventTopicArePinned() public pure {
        assertEq(AccountChangeLog.record.selector, bytes4(0x2c16cd8a));
        assertEq(
            AccountChangeLog.AccountChanged.selector, 0xa16fade2dee567878e978153f4832a7be269d9d8e6c30891c446fcc647fdf963
        );
    }

    function testRuntimeCodeIsChainInvariant() public {
        vm.chainId(1);
        AccountChangeLog ethereumLog = new AccountChangeLog();

        vm.chainId(8453);
        AccountChangeLog baseLog = new AccountChangeLog();

        assertEq(address(baseLog).codehash, address(ethereumLog).codehash);
        assertEq(address(baseLog).codehash, keccak256(type(AccountChangeLog).runtimeCode));
    }
}
