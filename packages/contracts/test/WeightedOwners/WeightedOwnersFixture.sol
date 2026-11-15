// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Base64} from "solady/utils/Base64.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

/// @dev Test encoders follow the documented wire format and hash definitions independently.
abstract contract WeightedOwnersFixture is KernelV4Harness {
    uint256 internal constant ALICE = 0xA11CE;
    uint256 internal constant BOB = 0xB0B;
    uint256 internal constant CAROL = 0xCA201;
    bytes4 internal constant PERMISSION = 0xa1100001;
    bytes32 internal constant ID = bytes32(PERMISSION);
    bytes4 internal constant MAGIC = 0x1626ba7e;
    bytes4 internal constant INVALID = 0xffffffff;
    WeightedValidator internal validator;
    WeightedSigner internal signer;

    function _owners() internal {
        validator = new WeightedValidator();
        signer = new WeightedSigner();
    }

    function _owner(uint256 key, uint8 kind) internal pure returns (address) {
        if (kind == 0) return vm.addr(key);
        (uint256 x, uint256 y) = vm.publicKeyP256(key);
        return address(uint160(uint256(keccak256(abi.encode(x, y)))));
    }

    function _config(uint256 key, uint8 kind) internal pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        uint24[] memory weights = new uint24[](1);
        owners[0] = _owner(key, kind);
        weights[0] = 1;
        return abi.encode(owners, weights, uint24(1));
    }

    function _mixedConfig(uint24 threshold) internal pure returns (bytes memory) {
        address[] memory owners = new address[](3);
        uint24[] memory weights = new uint24[](3);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 1);
        owners[2] = _owner(CAROL, 2);
        weights[0] = 1;
        weights[1] = 1;
        weights[2] = 1;
        return abi.encode(owners, weights, threshold);
    }

    function _approval(uint256 key, uint8 kind, bytes32 digest) internal pure returns (bytes memory) {
        if (kind == 0) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
            return abi.encodePacked(kind, r, s, v);
        }
        if (kind == 1) return _passkeyApproval(key, digest, _authenticatorData(), _clientDataTail());
        (bytes32 p256R, bytes32 p256S) = vm.signP256(key, sha256(abi.encodePacked(digest)));
        if (uint256(p256S) > P256_N / 2) p256S = bytes32(P256_N - uint256(p256S));
        return abi.encodePacked(kind, _compressedKey(key), p256R, p256S);
    }

    /// @dev A passkey approval: the client data after the challenge rides along, and the
    ///      validator rebuilds the JSON's start from the hash it checks.
    function _passkeyApproval(uint256 key, bytes32 digest, bytes memory authenticatorData, bytes memory tail)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory clientDataJSON = bytes.concat(
            '{"type":"webauthn.get","challenge":"', bytes(Base64.encode(abi.encodePacked(digest), true, true)), tail
        );
        bytes32 message = sha256(abi.encodePacked(authenticatorData, sha256(clientDataJSON)));
        (bytes32 r, bytes32 s) = vm.signP256(key, message);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        return abi.encodePacked(
            uint8(1),
            _compressedKey(key),
            r,
            s,
            uint16(authenticatorData.length),
            authenticatorData,
            uint16(tail.length),
            tail
        );
    }

    function _authenticatorData() internal pure returns (bytes memory) {
        return abi.encodePacked(sha256("id.slice.so"), bytes1(0x05), bytes4(0));
    }

    function _clientDataTail() internal pure returns (bytes memory) {
        return bytes('","origin":"https://id.slice.so","crossOrigin":false}');
    }

    function _compressedKey(uint256 key) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(key);
        return abi.encodePacked(uint8(2 + (y & 1)), x);
    }

    function _one(uint256 key, uint8 kind, bytes32 digest) internal pure returns (bytes memory) {
        return _approval(key, kind, digest);
    }

    function _two(uint256 first, uint8 firstKind, uint256 last, uint8 lastKind, bytes32 proposal, bytes32 finalHash)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(_approval(first, firstKind, proposal), _approval(last, lastKind, finalHash));
    }

    function _domain(address module, bool permission, bool replayable) internal view returns (bytes32) {
        bytes32 name = permission ? keccak256("WeightedSigner") : keccak256("WeightedValidator");
        return replayable
            ? keccak256(
                abi.encode(
                    keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
                    name,
                    keccak256("0.0.1"),
                    module
                )
            )
            : keccak256(abi.encode(DOMAIN_TYPEHASH, name, keccak256("0.0.1"), block.chainid, module));
    }

    function _finalDigest(address module, bool permission, bytes32 hash, uint256 nonce, uint256 epoch)
        internal
        view
        returns (bytes32)
    {
        return _typedDataHash(
            _domain(module, permission, nonce >> 248 & 0x40 != 0),
            keccak256(
                abi.encode(
                    keccak256("WeightedUserOperation(bytes32 userOpHash,uint256 configurationEpoch)"), hash, epoch
                )
            )
        );
    }

    function _proposal(address module, bool permission, PackedUserOperation memory op, bytes32 id, uint256 epoch)
        internal
        view
        returns (bytes32)
    {
        return _typedDataHash(
            _domain(module, permission, op.nonce >> 248 & 0x40 != 0),
            keccak256(
                abi.encode(
                    keccak256(
                        "Proposal(address account,bytes32 id,bytes callData,uint256 nonce,uint256 configurationEpoch)"
                    ),
                    op.sender,
                    id,
                    keccak256(op.callData),
                    op.nonce,
                    epoch
                )
            )
        );
    }

    /// @dev What root owners sign for a message or Kernel install approval: Kernel's hash and the
    ///      configuration epoch, in the validator's chain-agnostic domain.
    function _rootMessage(bytes32 hash, uint256 epoch) internal view returns (bytes32) {
        return _typedDataHash(
            _domain(address(validator), false, true),
            keccak256(abi.encode(keccak256("WeightedMessage(bytes32 hash,uint256 configurationEpoch)"), hash, epoch))
        );
    }

    /// @dev What a permission's owners sign for a message: Kernel's hash, the permission id and its
    ///      configuration epoch, in the signer's chain-agnostic domain.
    function _permissionMessage(bytes32 id, bytes32 hash, uint256 epoch) internal view returns (bytes32) {
        return _typedDataHash(
            _domain(address(signer), true, true),
            keccak256(
                abi.encode(
                    keccak256("WeightedMessage(bytes32 id,bytes32 hash,uint256 configurationEpoch)"), id, hash, epoch
                )
            )
        );
    }

    function _rootSignature(PackedUserOperation memory op, uint256 key, uint8 kind, uint256 epoch)
        internal
        view
        returns (bytes memory)
    {
        return _one(key, kind, _finalDigest(address(validator), false, _signingHash(op), op.nonce, epoch));
    }
}
