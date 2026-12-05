// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsVerifierV2} from "../../src/verifiers/LeanSphincsVerifierV2.sol";
import {DeployLeanSphincsVerifierV2Script} from "../../script/DeployLeanSphincsVerifierV2.s.sol";
import {LeanSphincs} from "../../src/verifiers/LeanSphincs.sol";
import {LeanSphincsVerifierTest} from "./LeanSphincsVerifier.t.sol";

contract LeanSphincsVerifierV2Test is LeanSphincsVerifierTest {
    function _deployVerifier() internal override returns (LeanSphincsVerifier) {
        return new LeanSphincsVerifierV2();
    }

    function test_deploysAtItsOwnDeterministicAddress() public {
        DeployLeanSphincsVerifierV2Script deploy = new DeployLeanSphincsVerifierV2Script();
        address predicted = deploy.computeAddress();
        assertEq(predicted, 0x19ed325bA37581455Efdf53108A5b65A2B87522D);
        assertNotEq(predicted, LeanSphincs.VERIFIER);
        assertEq(deploy.run(), predicted);
        assertEq(predicted.codehash, keccak256(type(LeanSphincsVerifierV2).runtimeCode));
        assertEq(deploy.run(), predicted);
    }
}
