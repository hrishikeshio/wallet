// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {GrantSignaturePolicy} from "../src/policies/GrantSignaturePolicy.sol";

contract DeployGrantSignaturePolicyScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.grant-signature-policy.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(GrantSignaturePolicy).creationCode, "GrantSignaturePolicy");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(GrantSignaturePolicy).creationCode), CREATE2_FACTORY);
    }
}
