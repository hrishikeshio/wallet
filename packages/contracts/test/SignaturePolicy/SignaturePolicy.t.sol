// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {
    SignaturePolicy,
    Status
} from "../../src/kernel-7579-plugins-v3/policies/signature-caller/src/SignaturePolicy.sol";
import {PackedUserOperation} from "../../src/kernel-v3/src/interfaces/PackedUserOperation.sol";

/// @dev The vendored SignaturePolicy (kernel-7579-plugins 00746ff5) as Slice installs it on every
///      app grant: with no caller listed. It then passes every user operation and refuses every
///      ERC-1271 signature, whoever asks. Later upstream revisions (CallerPolicy, PR #61) refuse an
///      empty list at install.
contract SignaturePolicyTest is Test {
    bytes32 private constant ID = bytes32(bytes4(0xa9910001));
    uint256 private constant PASSED = 0;
    uint256 private constant REFUSED = 1;

    SignaturePolicy private policy;

    function setUp() public {
        policy = new SignaturePolicy();
    }

    function testItInstallsWithNoCaller() public {
        _install(new address[](0));

        assertEq(uint8(policy.status(ID, address(this))), uint8(Status.Live));
        assertTrue(policy.isInitialized(address(this)));
        assertTrue(policy.isModuleType(5));
    }

    function testFuzz_ItPassesEveryUserOperation(PackedUserOperation calldata op) public {
        _install(new address[](0));

        assertEq(policy.checkUserOpPolicy(ID, op), PASSED);
    }

    function testFuzz_ItRefusesEverySignatureWhoeverAsks(address requester, bytes32 hash, bytes calldata signature)
        public
    {
        _install(new address[](0));

        assertEq(policy.checkSignaturePolicy(ID, requester, hash, signature), REFUSED);
        assertFalse(policy.allowedCaller(ID, requester, address(this)));
    }

    /// @dev Why Slice lists no caller: a listed one gets the permission's signatures.
    function testACallerListedAtInstallIsServed() public {
        address[] memory callers = new address[](1);
        callers[0] = address(0xca11e4);
        _install(callers);

        assertEq(policy.checkSignaturePolicy(ID, callers[0], bytes32(0), ""), PASSED);
        assertEq(policy.checkSignaturePolicy(ID, address(0xbeef), bytes32(0), ""), REFUSED);
    }

    /// @dev Its state is the installing account's, under the permission's id.
    function testItAnswersOnlyTheAccountAndPermissionItWasInstalledFor() public {
        _install(new address[](0));
        PackedUserOperation memory op;

        vm.expectRevert();
        policy.checkUserOpPolicy(bytes32(bytes4(0xa9910002)), op);
        vm.expectRevert();
        policy.checkSignaturePolicy(bytes32(bytes4(0xa9910002)), address(this), bytes32(0), "");

        vm.startPrank(address(0xacc0));
        vm.expectRevert();
        policy.checkUserOpPolicy(ID, op);
        vm.expectRevert();
        policy.checkSignaturePolicy(ID, address(this), bytes32(0), "");
    }

    /// @dev Like the other policies of that commit, an id is installed once: no caller can be
    ///      added to a live permission, or to one that was removed.
    function testAnIdIsInstalledOnce() public {
        bytes memory data = bytes.concat(ID, abi.encode(new address[](0)));
        policy.onInstall(data);

        vm.expectRevert();
        policy.onInstall(data);

        policy.onUninstall(data);
        assertEq(uint8(policy.status(ID, address(this))), uint8(Status.Deprecated));
        assertFalse(policy.isInitialized(address(this)));
        PackedUserOperation memory op;
        vm.expectRevert();
        policy.checkUserOpPolicy(ID, op);
        vm.expectRevert();
        policy.onInstall(data);
    }

    function _install(address[] memory callers) private {
        policy.onInstall(bytes.concat(ID, abi.encode(callers)));
    }
}
