// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";
import {SliceWebAuthnValidator} from "../src/validators/SliceWebAuthnValidator.sol";

contract DeploySliceWebAuthnValidatorScript is Script {
    bytes32 internal constant SALT = keccak256("slice.kernel.slice-webauthn-validator.v1");

    function run() external returns (address deployed) {
        deployed = computeAddress();
        if (deployed.code.length > 0) return deployed;

        vm.broadcast();
        address created = address(new SliceWebAuthnValidator{salt: SALT}());
        require(created == deployed, "SliceWebAuthnValidator deployed to unexpected address");
        deployed = created;
    }

    function computeAddress() public view returns (address) {
        return vm.computeCreate2Address(SALT, keccak256(type(SliceWebAuthnValidator).creationCode));
    }
}
