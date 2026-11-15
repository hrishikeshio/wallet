// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {WeightedSigner} from "../src/signers/WeightedSigner.sol";

contract DeployWeightedSignerScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.weighted-signer.v1");

    function run() external returns (address deployed) {
        return _deployCreate2(SALT, type(WeightedSigner).creationCode, "WeightedSigner");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(WeightedSigner).creationCode), CREATE2_FACTORY);
    }
}
