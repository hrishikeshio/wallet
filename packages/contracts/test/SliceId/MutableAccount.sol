// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @dev Local verifier integration account with real ECDSA authority and mutable ownership.
contract MutableAccount {
    address public owner;

    constructor(address owner_) { owner = owner_; }

    function setOwner(address next) external {
        require(msg.sender == owner);
        owner = next;
    }

    function isValidSignature(bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        address signer = ecrecover(digest, v, r, s);
        return signer != address(0) && signer == owner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

contract MutableAccountFactory {
    function deploy(bytes32 salt, address owner) external returns (address) {
        return address(new MutableAccount{salt: salt}(owner));
    }

    function predict(bytes32 salt, address owner) external view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(
            bytes1(0xff), address(this), salt,
            keccak256(abi.encodePacked(type(MutableAccount).creationCode, abi.encode(owner)))
        )))));
    }
}
