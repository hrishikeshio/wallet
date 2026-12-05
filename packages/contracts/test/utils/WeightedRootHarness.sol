// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Base64} from "solady/utils/Base64.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {CompositeKeyVerifier} from "../../src/verifiers/CompositeKeyVerifier.sol";
import {P256KeyVerifier} from "../../src/verifiers/P256KeyVerifier.sol";
import {LeanSphincsTestSigner} from "./LeanSphincsTestSigner.sol";

/// @dev The verifiers' addresses in `deployments/addresses.json`, which ManifestAddresses.t.sol checks.
address constant P256_KEY_VERIFIER_ADDRESS = 0x9081FB14d46a9502Dc06705524dA1881080eD6fb;
address constant COMPOSITE_KEY_VERIFIER_ADDRESS = 0xDFe90F3f030a9DD289DfdbE4a7431B7b56313E3E;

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

/// @dev The weighted root's encoders: one-passkey install data, its EIP-712 domains, passkey
///      approvals of operations, messages and install digests, and composite keys, a device's
///      among them. KernelV4Harness supplies the hash Kernel hands its validators.
abstract contract WeightedRootHarness is Test {
    uint256 internal constant REPLAYABLE_MODE = 0x40;
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    /// @dev The length of a leanSPHINCS signature.
    uint256 internal constant LEAN_SPHINCS_SIGNATURE_LENGTH = 7740;

    address internal constant P256_KEY_VERIFIER = P256_KEY_VERIFIER_ADDRESS;
    address internal constant COMPOSITE_KEY_VERIFIER = COMPOSITE_KEY_VERIFIER_ADDRESS;

    constructor() {
        vm.etch(P256_KEY_VERIFIER, type(P256KeyVerifier).runtimeCode);
        vm.etch(COMPOSITE_KEY_VERIFIER, type(CompositeKeyVerifier).runtimeCode);
    }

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

    /// @dev A P-256 key's id in the weighted modules, a passkey's and a browser key's alike.
    function _passkeyOwner(uint256 privateKey) internal pure returns (address) {
        return _keyId(P256_KEY_VERIFIER, _p256Key(privateKey));
    }

    /// @dev A key's id: the low 20 bytes of the hash of its ERC-7913 signer.
    function _keyId(address verifier, bytes memory key) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(verifier, key)))));
    }

    /// @dev A key's approval (kind 1), which its verifier checks.
    function _keyApproval(address verifier, bytes memory key, bytes memory signature)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(uint8(1), uint16(20 + key.length), verifier, key, uint16(signature.length), signature);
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

    /// @dev A passkey's approval: the client data after the challenge rides along, and the verifier
    ///      rebuilds the JSON's start from the hash it checks.
    function _passkeyApproval(uint256 key, bytes32 digest, bytes memory authenticatorData, bytes memory tail)
        internal
        pure
        returns (bytes memory)
    {
        return _keyApproval(P256_KEY_VERIFIER, _p256Key(key), _passkeySignature(key, digest, authenticatorData, tail));
    }

    function _passkeySignature(uint256 key, bytes32 digest, bytes memory authenticatorData, bytes memory tail)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory clientDataJSON = bytes.concat(
            '{"type":"webauthn.get","challenge":"', bytes(Base64.encode(abi.encodePacked(digest), true, true)), tail
        );
        return abi.encodePacked(
            _p256Signature(key, sha256(abi.encodePacked(authenticatorData, sha256(clientDataJSON)))),
            uint16(authenticatorData.length),
            authenticatorData,
            tail
        );
    }

    /// @dev r(32) s(32), with a low s.
    function _p256Signature(uint256 key, bytes32 message) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = vm.signP256(key, message);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        return abi.encodePacked(r, s);
    }

    function _authenticatorData() internal pure returns (bytes memory) {
        return abi.encodePacked(sha256("id.slice.so"), bytes1(0x05), bytes4(0));
    }

    function _clientDataTail() internal pure returns (bytes memory) {
        return bytes('","origin":"https://id.slice.so","crossOrigin":false}');
    }

    /// @dev A P-256 public key: x(32) y(32).
    function _p256Key(uint256 key) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(key);
        return abi.encodePacked(x, y);
    }

    // ==================== Composite keys ====================

    /// @dev A composite key: `threshold(1) ‖ count(1) ‖ count × (length(2) ‖ member) ‖ salt`.
    function _compositeKey(uint8 threshold, bytes[] memory members, bytes memory salt)
        internal
        pure
        returns (bytes memory key)
    {
        key = abi.encodePacked(threshold, uint8(members.length));
        for (uint256 i; i < members.length; i++) {
            key = bytes.concat(key, abi.encodePacked(uint16(members[i].length), members[i]));
        }
        key = bytes.concat(key, salt);
    }

    /// @dev What a composite key's members sign for `hash`, under the composite verifier at `verifier`: the EIP-712
    ///      hash of `CompositeKeyApproval(bytes32 hash)` in the domain `CompositeKeyVerifier`, version `1`, the
    ///      verifier's address and no chain id. It doesn't name the key: every composite key holding the same members
    ///      takes the same approval.
    function _compositeDigest(address verifier, bytes32 hash) internal pure returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
                keccak256("CompositeKeyVerifier"),
                keccak256("1"),
                verifier
            )
        );
        return _typedDataHash(domain, keccak256(abi.encode(keccak256("CompositeKeyApproval(bytes32 hash)"), hash)));
    }

    /// @dev A signing member's entry in a composite signature: `index(1) ‖ length(2) ‖ signature`.
    function _compositeEntry(uint256 index, bytes memory signature) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(index), uint16(signature.length), signature);
    }

    /// @dev A composite key's id in the weighted modules.
    function _compositeId(bytes memory key) internal pure returns (address) {
        return _keyId(COMPOSITE_KEY_VERIFIER, key);
    }

    /// @dev A P-256 key as a composite key's member: P256KeyVerifier, then the key.
    function _passkeyMember(uint256 key) internal pure returns (bytes memory) {
        return abi.encodePacked(P256_KEY_VERIFIER, _p256Key(key));
    }

    /// @dev A leanSPHINCS key as a composite key's member: its verifier, then the 32-byte key.
    function _leanSphincsMember(address verifier, bytes32 key) internal pure returns (bytes memory) {
        return abi.encodePacked(verifier, key);
    }

    /// @dev A device: its passkey and its leanSPHINCS key, both needed (2 of 2), the passkey first, no salt.
    function _deviceKey(uint256 passkey, address leanVerifier, bytes32 leanSphincsKey)
        internal
        pure
        returns (bytes memory)
    {
        bytes[] memory members = new bytes[](2);
        (members[0], members[1]) = (_passkeyMember(passkey), _leanSphincsMember(leanVerifier, leanSphincsKey));
        return _compositeKey(2, members, "");
    }

    function _deviceOwner(uint256 passkey, address leanVerifier, bytes32 leanSphincsKey)
        internal
        pure
        returns (address)
    {
        return _compositeId(_deviceKey(passkey, leanVerifier, leanSphincsKey));
    }

    /// @dev A device's signature of `hash` under its composite key: both keys sign the composite digest, the
    ///      passkey's signature first.
    function _deviceSignature(uint256 passkey, address leanVerifier, LeanSphincsTestSigner leanSphincs, bytes32 hash)
        internal
        returns (bytes memory)
    {
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, hash);
        return bytes.concat(
            _compositeEntry(0, _passkeySignature(passkey, digest, _authenticatorData(), _clientDataTail())),
            _compositeEntry(1, _leanSphincsSignature(leanSphincs, digest))
        );
    }

    /// @dev A device's approval (kind 1) of `hash`: one approval, whose signature holds both keys'.
    function _deviceApproval(uint256 passkey, address leanVerifier, LeanSphincsTestSigner leanSphincs, bytes32 hash)
        internal
        returns (bytes memory)
    {
        return _keyApproval(
            COMPOSITE_KEY_VERIFIER,
            _deviceKey(passkey, leanVerifier, leanSphincs.publicKey()),
            _deviceSignature(passkey, leanVerifier, leanSphincs, hash)
        );
    }

    /// @dev A leanSPHINCS signature of `hash`. Signing is the owner's work, half a million hashes: none of it is
    ///      the test's gas.
    function _leanSphincsSignature(LeanSphincsTestSigner key, bytes32 hash)
        internal
        virtual
        returns (bytes memory signature)
    {
        vm.pauseGasMetering();
        signature = key.sign(hash);
        vm.resumeGasMetering();
    }

    /// @dev A leanSPHINCS test key from `secret`, made without metering.
    function _leanSphincsKey(bytes32 secret) internal returns (LeanSphincsTestSigner key) {
        vm.pauseGasMetering();
        key = new LeanSphincsTestSigner(secret);
        vm.resumeGasMetering();
    }
}
