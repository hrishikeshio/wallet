// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {DomainSignaturePolicy} from "../src/policies/DomainSignaturePolicy.sol";

contract DeployDomainSignaturePolicyScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.domain-signature-policy.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(DomainSignaturePolicy).creationCode, "DomainSignaturePolicy");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(DomainSignaturePolicy).creationCode), CREATE2_FACTORY);
    }
}
