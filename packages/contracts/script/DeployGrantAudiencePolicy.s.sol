// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {GrantAudiencePolicy} from "../src/policies/GrantAudiencePolicy.sol";

contract DeployGrantAudiencePolicyScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.grant-audience-policy.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(GrantAudiencePolicy).creationCode, "GrantAudiencePolicy");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(GrantAudiencePolicy).creationCode), CREATE2_FACTORY);
    }
}
