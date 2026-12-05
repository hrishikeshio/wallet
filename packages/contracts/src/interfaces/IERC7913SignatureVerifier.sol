// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title IERC7913SignatureVerifier
/// @notice ERC-7913: a contract that verifies signatures of keys with no address of their own.
interface IERC7913SignatureVerifier {
    /// @notice Returns this function's selector if `signature` is `key`'s of `hash`, and anything else, or reverts,
    ///         if not.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}
