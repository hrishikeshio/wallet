// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {WeightedP256Signer} from "../src/signers/WeightedP256Signer.sol";

contract DeployWeightedP256SignerScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.weighted-p256-signer.v1");

    function run() external returns (address) {
        return _deployCreate2(SALT, type(WeightedP256Signer).creationCode, "WeightedP256Signer");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(WeightedP256Signer).creationCode), CREATE2_FACTORY);
    }
}
