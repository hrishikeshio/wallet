// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";

/// @dev DenySignaturePolicy gives one answer to every account, permission and caller: it passes a
///      user operation and refuses an ERC-1271 signature. Nothing it is installed with, and
///      nothing done to it since, changes that.
contract DenySignaturePolicyTest is Test {
    uint256 private constant PASSED = 0;
    uint256 private constant REFUSED = 1;

    DenySignaturePolicy private policy;

    function setUp() public {
        policy = new DenySignaturePolicy();
    }

    function testFuzz_ItPassesEveryOperationAndRefusesEverySignature(
        address account,
        bytes32 id,
        PackedUserOperation calldata op,
        address requester,
        bytes32 hash,
        bytes calldata signature
    ) public {
        vm.startPrank(account);

        assertEq(policy.checkUserOpPolicy(id, op), PASSED);
        assertEq(policy.checkSignaturePolicy(id, requester, hash, signature), REFUSED);
    }

    /// @dev An allowlist policy signs for whoever its install data lists. This one reads none.
    function testFuzz_NoInstallDataMakesItSign(bytes32 id, bytes calldata configuration, address requester) public {
        PackedUserOperation memory op;

        policy.onInstall(bytes.concat(id, configuration));
        assertEq(policy.checkSignaturePolicy(id, requester, bytes32(0), ""), REFUSED);
        assertEq(policy.checkUserOpPolicy(id, op), PASSED);

        policy.onUninstall(bytes.concat(id, configuration));
        assertEq(policy.checkSignaturePolicy(id, requester, bytes32(0), ""), REFUSED);
    }

    function testItKeepsNoState() public {
        bytes32 id = bytes32(bytes4(0xa9910001));
        PackedUserOperation memory op;

        vm.record();
        policy.onInstall(bytes.concat(id));
        policy.checkUserOpPolicy(id, op);
        policy.checkSignaturePolicy(id, address(this), bytes32(0), "");
        policy.onUninstall(bytes.concat(id));
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(policy));

        assertEq(reads.length, 0);
        assertEq(writes.length, 0);
    }

    function testItIsAPolicyModule() public view {
        assertTrue(policy.isModuleType(5));
        assertFalse(policy.isModuleType(6));
    }
}
