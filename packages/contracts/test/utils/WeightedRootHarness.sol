// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Base64} from "solady/utils/Base64.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

interface IWeightedRoot {
    function addOwner(address owner, uint24 weight) external;
    function installHash(address account) external view returns (bytes32);
    function owners(address owner, address account)
        external
        view
        returns (uint24 weight, address nextOwner, bool removed);
    function weightedStorage(address account)
        external
        view
        returns (uint24 totalWeight, uint24 threshold, address firstOwner, uint16 ownerCount);
}

/// @dev The weighted root's encoders: one-passkey install data, its EIP-712 domains, and passkey
///      approvals of operations, messages and install digests. KernelV4Harness supplies the hash
///      Kernel hands its validators.
abstract contract WeightedRootHarness is Test {
    uint256 internal constant REPLAYABLE_MODE = 0x40;
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    function _signingHash(PackedUserOperation memory op) internal view virtual returns (bytes32);

    function _typedDataHash(bytes32 domainSeparator, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, structHash));
    }

    /// @dev WeightedValidator's install data for the root Slice ID creates: one passkey owner,
    ///      weight 1, threshold 1, salt zero.
    function _passkeyRootData(uint256 privateKey) internal pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        uint24[] memory weights = new uint24[](1);
        owners[0] = _passkeyOwner(privateKey);
        weights[0] = 1;
        return abi.encode(owners, weights, uint24(1), bytes32(0));
    }

    /// @dev A P-256 owner's address in the weighted modules: the low 20 bytes of keccak(x, y).
    function _passkeyOwner(uint256 privateKey) internal pure returns (address) {
        (uint256 x, uint256 y) = vm.publicKeyP256(privateKey);
        return address(uint160(uint256(keccak256(abi.encode(x, y)))));
    }

    /// @dev The weighted modules' EIP-712 domain, without the chain for replayable hashes.
    function _weightedDomain(address module, bool permission, bool replayable) internal view returns (bytes32) {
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

    /// @dev The install hash an approval for `account` signs: the root's installed one, or, for an
    ///      account its operation's `initCode` creates, that of `key`'s one-passkey root.
    function _rootConfiguration(address root, address account, uint256 key)
        internal
        view
        returns (bytes32 configuration)
    {
        configuration = IWeightedRoot(root).installHash(account);
        if (configuration == bytes32(0)) configuration = keccak256(_passkeyRootData(key));
    }

    /// @dev Whether `key`'s passkey is the root's only owner.
    function _rootIsPasskey(address root, address account, uint256 key) internal view returns (bool) {
        (uint24 weight,,) = IWeightedRoot(root).owners(_passkeyOwner(key), account);
        (uint24 totalWeight,,,) = IWeightedRoot(root).weightedStorage(account);
        return weight != 0 && weight == totalWeight;
    }

    /// @dev Whether `key`'s passkey is one of the root's owners.
    function _rootHoldsPasskey(address root, address account, uint256 key) internal view returns (bool) {
        (uint24 weight,,) = IWeightedRoot(root).owners(_passkeyOwner(key), account);
        return weight != 0;
    }

    /// @dev Adds `key`'s passkey to `account`'s root at weight 1, as the account's own call to the
    ///      validator: a passkey added after the account's creation. The install hash, which
    ///      every owner's approvals sign, stays the creation's.
    function _addPasskeyOwner(address root, address account, uint256 key) internal {
        vm.prank(account);
        IWeightedRoot(root).addOwner(_passkeyOwner(key), 1);
    }

    function _passkeyRootSignature(address root, PackedUserOperation memory op, uint256 privateKey)
        internal
        view
        returns (bytes memory)
    {
        return _passkeyRootSignature(root, op, privateKey, _rootConfiguration(root, op.sender, privateKey));
    }

    function _passkeyRootMessageSignature(address root, address account, bytes32 hash, uint256 privateKey)
        internal
        view
        returns (bytes memory)
    {
        return _passkeyRootMessageSignature(root, hash, privateKey, _rootConfiguration(root, account, privateKey));
    }

    /// @dev A one-passkey root's approval of `op`: `WeightedUserOperation(userOpHash, installHash)`.
    function _passkeyRootSignature(
        address root,
        PackedUserOperation memory op,
        uint256 privateKey,
        bytes32 configuration
    ) internal view returns (bytes memory) {
        bytes32 digest = _typedDataHash(
            _weightedDomain(root, false, op.nonce >> 248 & REPLAYABLE_MODE != 0),
            keccak256(
                abi.encode(
                    keccak256("WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)"),
                    _signingHash(op),
                    configuration
                )
            )
        );
        return _passkeyApproval(privateKey, digest, _authenticatorData(), _clientDataTail());
    }

    /// @dev A one-passkey root's approval of a Kernel hash, an ERC-1271 message or an install
    ///      digest: `WeightedMessage(hash, installHash)` in the validator's chain-agnostic domain.
    function _passkeyRootMessageSignature(address root, bytes32 hash, uint256 privateKey, bytes32 configuration)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = _typedDataHash(
            _weightedDomain(root, false, true),
            keccak256(abi.encode(keccak256("WeightedMessage(bytes32 hash,bytes32 installHash)"), hash, configuration))
        );
        return _passkeyApproval(privateKey, digest, _authenticatorData(), _clientDataTail());
    }

    /// @dev A packed passkey approval (type 1): the client data after the challenge rides along,
    ///      and the weighted modules rebuild the JSON's start from the hash they check.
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
}
