// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title Account Change Log
/// @notice Where a Slice ID account names itself in every change it makes, so one address lists
/// them all, whichever modules a change touches and whether or not those emit anything.
/// @dev Two limits a reader must allow for:
/// - A change that reverts records nothing. Its operation still uses its nonce, and only
///   EntryPoint shows it.
/// - The log is what an account says. Nothing here checks the caller or the nonce, so a reader
///   must match each event against the operation in its transaction.
contract AccountChangeLog {
    event AccountChanged(address indexed account, uint256 indexed nonce);

    /// @notice Records the caller as an account making a change.
    /// @param nonce The EntryPoint nonce (key and sequence) of the user operation making the call.
    function record(uint256 nonce) external {
        emit AccountChanged(msg.sender, nonce);
    }
}
