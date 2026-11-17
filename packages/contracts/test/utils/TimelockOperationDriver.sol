// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {_parseValidationData, ValidationData} from "account-abstraction/core/Helpers.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LibERC7579} from "solady/accounts/LibERC7579.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";

/// @dev EntryPoint v0.9's `handleOps` and Kernel v4's part in it, for TimelockPolicy's operations on a local chain that
///      runs neither (the indexer's tests). Its code goes at EntryPoint v0.9's address, the one install data without an
///      EntryPoint selects, and at the Kernel implementation a wallet account's proxy delegates to. The account then
///      calls the policy itself in both phases of one transaction: validation commits a proposal's creation in
///      transient storage, and the account's `createProposal` in execution consumes the commitment.
contract TimelockOperationDriver {
    /// @dev The hash of the operation executing, which `createProposal` reads.
    bytes32 private transient _currentUserOpHash;

    error ValidationFailed(uint256 validationData);

    /// @notice As EntryPoint: validates `userOp` through its account under the permission `id`, then executes it.
    /// @dev A failed execution reverts, where EntryPoint would log it, so a test learns why.
    function handleOp(TimelockPolicy policy, bytes32 id, PackedUserOperation calldata userOp) external {
        uint256 validationData = TimelockOperationDriver(userOp.sender).validateUserOp(policy, id, userOp);
        ValidationData memory data = _parseValidationData(validationData);
        if (data.aggregator != address(0) || block.timestamp < data.validAfter || block.timestamp > data.validUntil) {
            revert ValidationFailed(validationData);
        }
        _currentUserOpHash = policy.getEntryPointUserOpHash(id, userOp.sender, userOp);
        _call(userOp.sender, 0, userOp.callData);
    }

    function getCurrentUserOpHash() external view returns (bytes32) {
        return _currentUserOpHash;
    }

    /// @notice As Kernel, in the account: the policy's check of `userOp` under the permission `id`.
    function validateUserOp(TimelockPolicy policy, bytes32 id, PackedUserOperation calldata userOp)
        external
        returns (uint256)
    {
        return policy.checkUserOpPolicy(id, userOp);
    }

    /// @notice As Kernel, in the account: ERC-7579's `execute` of a single call, the form TimelockPolicy's operations take.
    function execute(bytes32, bytes calldata executionData) external payable {
        (address target, uint256 value, bytes calldata data) = LibERC7579.decodeSingle(executionData);
        _call(target, value, data);
    }

    function _call(address target, uint256 value, bytes memory data) private {
        (bool success, bytes memory reason) = target.call{value: value}(data);
        if (!success) {
            assembly ("memory-safe") {
                revert(add(reason, 0x20), mload(reason))
            }
        }
    }
}
