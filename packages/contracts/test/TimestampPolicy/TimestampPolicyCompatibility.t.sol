// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {TimestampPolicy} from "../../src/kernel-7579-plugins-v3/policies/timestamp/src/TimestampPolicy.sol";
import {ValidAfter, ValidUntil} from "../../src/kernel-v3/src/types/Types.sol";

/// @dev The vendored TimestampPolicy (kernel-7579-plugins 00746ff5) reads its window from the
///      first two words of its install data and tolerates the trailer a checkout permission
///      appends: the hash of its spending limits.
contract TimestampPolicyCompatibilityTest is Test {
    function testPolicyAcceptsCheckoutLimitsCommitment() public {
        TimestampPolicy policy = new TimestampPolicy();
        bytes32 permission = bytes32(bytes4(0x12345678));
        bytes32 limits = keccak256(abi.encode(uint128(75_000_000), uint128(250_000_000)));

        policy.onInstall(bytes.concat(permission, abi.encode(uint48(1_900_000_000), uint48(2_000_000_000)), limits));

        // The trailer must not shift the decoded window: read back what was stored.
        (ValidAfter validAfter, ValidUntil validUntil) = policy.timestampPolicyConfig(permission, address(this));
        assertEq(ValidAfter.unwrap(validAfter), 1_900_000_000);
        assertEq(ValidUntil.unwrap(validUntil), 2_000_000_000);
    }
}
