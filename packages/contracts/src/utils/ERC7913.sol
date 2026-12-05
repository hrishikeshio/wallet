// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";

/// @title ERC7913
/// @author jacopo.eth
/// @notice Calls an ERC-7913 verifier and reads its answer.
library ERC7913 {
    /// @dev Whether the ERC-7913 contract `verifier` accepts a signature, `verifyCall` being the encoded
    ///      `IERC7913SignatureVerifier.verify` call. Only a call that succeeds and returns one word equal to the
    ///      selector accepts it: no code, a revert, running out of gas or any other answer is a wrong signature. A
    ///      halt can't be told from running out of gas, and a verifier may refuse by halting, so a caller that gives
    ///      too little gas only reads a signature as wrong. No more than the answer's word is copied.
    function verifies(address verifier, bytes memory verifyCall) internal view returns (bool valid) {
        bytes4 magic = IERC7913SignatureVerifier.verify.selector;
        assembly ("memory-safe") {
            valid := staticcall(gas(), verifier, add(verifyCall, 0x20), mload(verifyCall), 0x00, 0x20)
            valid := and(valid, and(eq(returndatasize(), 0x20), eq(mload(0x00), magic)))
        }
    }
}
