// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {FasterCheckoutSigner} from "../src/signers/FasterCheckoutSigner.sol";

contract DeployFasterCheckoutSignerScript is CanonicalCreate2Script {
    /// @dev The salt of the deployed signer, from before its rename.
    bytes32 internal constant SALT = keccak256("slice.kernel.weighted-p256-signer.v1");

    function run() external returns (address) {
        return _deployCreate2(SALT, type(FasterCheckoutSigner).creationCode, "FasterCheckoutSigner");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(FasterCheckoutSigner).creationCode), CREATE2_FACTORY);
    }
}
