// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";
import {ERC7913} from "../utils/ERC7913.sol";

/// @title LeanSphincs
/// @author jacopo.eth
/// @notice Verifies leanSPHINCS signatures through LeanSphincsVerifier, at its address on every chain.
library LeanSphincs {
    /// @dev LeanSphincsVerifier's address: `script/DeployLeanSphincsVerifier.s.sol` deploys it there on any chain.
    address internal constant VERIFIER = 0x911A26244ad217f5992b6540c8171560f86c878b;

    /// @notice Whether `signature` signs `hash` under `publicKey` (`PK.seed(16) ‖ PK.root(16)`). False where the
    ///         verifier isn't deployed.
    function verify(bytes32 publicKey, bytes32 hash, bytes memory signature) internal view returns (bool) {
        return ERC7913.verifies(
            VERIFIER, abi.encodeCall(IERC7913SignatureVerifier.verify, (abi.encodePacked(publicKey), hash, signature))
        );
    }
}
