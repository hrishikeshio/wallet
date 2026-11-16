// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CanonicalCreate2Script} from "./CanonicalCreate2Script.sol";
import {CosignedCheckoutSigner} from "../src/signers/CosignedCheckoutSigner.sol";

contract DeployCosignedCheckoutSignerScript is CanonicalCreate2Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.cosigned-checkout-signer.v1");

    function run() external returns (address) {
        return _deployCreate2(SALT, type(CosignedCheckoutSigner).creationCode, "CosignedCheckoutSigner");
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(CosignedCheckoutSigner).creationCode), CREATE2_FACTORY);
    }
}
