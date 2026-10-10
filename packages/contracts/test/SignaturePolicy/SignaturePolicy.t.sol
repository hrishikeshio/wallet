// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

contract DenySignaturePolicyTest is Test {
    bytes32 private constant ID = bytes32(bytes4(0xa9910001));
    DenySignaturePolicy private policy;

    function setUp() public { policy = new DenySignaturePolicy(); }

    function testFuzz_TransactionsPassAndMessagesNeverPass(PackedUserOperation calldata op, address requester, bytes32 hash, bytes calldata signature) public {
        policy.onInstall(abi.encodePacked(ID));
        assertTrue(policy.isInitialized(address(this)));
        assertTrue(policy.isModuleType(5));
        assertEq(policy.checkUserOpPolicy(ID, op), 0);
        assertEq(policy.checkSignaturePolicy(ID, requester, hash, signature), 1);
    }

    function testReinstallKeepsMessagesDenied() public {
        policy.onInstall(abi.encodePacked(ID));
        vm.expectRevert(DenySignaturePolicy.AlreadyInstalled.selector);
        policy.onInstall(abi.encodePacked(ID));
        policy.onUninstall(abi.encodePacked(ID));
        assertFalse(policy.isInitialized(address(this)));
        assertEq(policy.checkSignaturePolicy(ID, address(this), bytes32(0), ""), 1);
        policy.onInstall(abi.encodePacked(ID));
        assertTrue(policy.isInitialized(address(this)));
        assertEq(policy.checkSignaturePolicy(ID, address(this), bytes32(0), ""), 1);
    }

    function testConfigurationCannotEnableMessages() public {
        vm.expectRevert(DenySignaturePolicy.InvalidConfiguration.selector);
        policy.onInstall(bytes.concat(ID, abi.encode(address(this))));
    }

    function testTransactionsNeedInstalledAccountAndPermission() public {
        policy.onInstall(abi.encodePacked(ID));
        PackedUserOperation memory op;
        vm.expectRevert(DenySignaturePolicy.NotInstalled.selector);
        policy.checkUserOpPolicy(bytes32(uint256(2)), op);
        vm.prank(address(0xacc0));
        vm.expectRevert(DenySignaturePolicy.NotInstalled.selector);
        policy.checkUserOpPolicy(ID, op);
    }
}
