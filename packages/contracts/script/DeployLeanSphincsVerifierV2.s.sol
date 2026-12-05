// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincsVerifierV2} from "../src/verifiers/LeanSphincsVerifierV2.sol";
import {DeployLeanSphincsVerifierScript} from "./DeployLeanSphincsVerifier.s.sol";

/// @notice Deploys the opt-in leanSPHINCS verifier using the same factory and salt as the original.
contract DeployLeanSphincsVerifierV2Script is DeployLeanSphincsVerifierScript {
    function _creationCode() internal pure override returns (bytes memory) {
        return type(LeanSphincsVerifierV2).creationCode;
    }

    function _runtimeCodeHash() internal pure override returns (bytes32) {
        return keccak256(type(LeanSphincsVerifierV2).runtimeCode);
    }
}
