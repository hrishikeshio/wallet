// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

/// @dev An account's ERC-7739 typed messages, and the ERC-1271 envelope in which its permission
///      PERMISSION's owner BOB (a passkey) signs them.
abstract contract SignedMessageFixture is WeightedOwnersFixture {
    struct Message {
        bytes32 hash;
        bytes32 digest;
        bytes preimage;
        bytes trailer;
    }

    address internal account;

    function _message(
        bytes memory description,
        string memory contentsName,
        bytes32 contents,
        bytes32 name,
        bytes32 version,
        address verifying,
        bool replayable
    ) internal view returns (Message memory message) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, name, version, block.chainid, verifying));
        bytes32 nestedType = keccak256(
            abi.encodePacked(
                "TypedDataSign(",
                contentsName,
                replayable
                    ? " contents,string name,string version,address verifyingContract,bytes32 salt)"
                    : " contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)",
                description
            )
        );
        bytes32 nested = replayable
            ? keccak256(abi.encode(nestedType, contents, keccak256("Kernel"), keccak256("0.4.0"), account, bytes32(0)))
            : keccak256(
                abi.encode(
                    nestedType, contents, keccak256("Kernel"), keccak256("0.4.0"), block.chainid, account, bytes32(0)
                )
            );
        message.hash = _typedDataHash(domain, contents);
        message.digest = _typedDataHash(domain, nested);
        message.preimage = abi.encode(uint256(0), nestedType, contents, replayable);
        message.trailer = abi.encodePacked(domain, contents, description, uint16(description.length));
    }

    function _signature(Message memory message) internal view returns (bytes memory) {
        return _signature(message, _one(BOB, 1, _permissionMessage(ID, message.digest, _configHash(BOB, 1))));
    }

    function _signature(Message memory message, bytes memory approvals) internal pure returns (bytes memory) {
        bytes[] memory signatures = new bytes[](2);
        signatures[0] = message.preimage;
        signatures[1] = approvals;
        return abi.encodePacked(bytes1(0x02), PERMISSION, abi.encode(signatures), message.trailer);
    }
}
