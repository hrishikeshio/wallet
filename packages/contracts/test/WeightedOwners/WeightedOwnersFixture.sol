// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {Permission, ParamRule, CallType} from "../../src/policies/ScopedCallPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IWeightedMessageAccount {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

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
        return kind == 0 ? vm.addr(key) : _passkeyOwner(key);
    }

    function _config(uint256 key, uint8 kind) internal pure returns (bytes memory) {
        return _config(key, kind, bytes32(0));
    }

    /// @dev WeightedSigner's stateless data, which carries no salt: one owner at weight 1 and
    ///      threshold 1.
    function _unsaltedConfig(uint256 key, uint8 kind) internal pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        uint24[] memory weights = new uint24[](1);
        owners[0] = _owner(key, kind);
        weights[0] = 1;
        return abi.encode(owners, weights, uint24(1));
    }

    /// @dev The configuration hash of `_config(key, kind)`, which every approval under it signs.
    function _configHash(uint256 key, uint8 kind) internal pure returns (bytes32) {
        return keccak256(_config(key, kind));
    }

    /// @dev One owner at weight 1 and threshold 1, under `salt`.
    function _config(uint256 key, uint8 kind, bytes32 salt) internal pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        uint24[] memory weights = new uint24[](1);
        owners[0] = _owner(key, kind);
        weights[0] = 1;
        return abi.encode(owners, weights, uint24(1), salt);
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
        return abi.encode(owners, weights, threshold, bytes32(0));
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

    function _finalDigest(address module, bool permission, bytes32 hash, uint256 nonce, bytes32 configuration)
        internal
        view
        returns (bytes32)
    {
        return _typedDataHash(
            _weightedDomain(module, permission, nonce >> 248 & 0x40 != 0),
            keccak256(
                abi.encode(
                    permission
                        ? keccak256("WeightedUserOperation(bytes32 userOpHash,bytes32 configurationHash)")
                        : keccak256("WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)"),
                    hash,
                    configuration
                )
            )
        );
    }

    function _proposal(
        address module,
        bool permission,
        PackedUserOperation memory op,
        bytes32 id,
        bytes32 configuration
    ) internal view returns (bytes32) {
        return _typedDataHash(
            _weightedDomain(module, permission, op.nonce >> 248 & 0x40 != 0),
            keccak256(
                abi.encode(
                    permission
                        ? keccak256(
                            "Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 configurationHash)"
                        )
                        : keccak256(
                            "Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 installHash)"
                        ),
                    op.sender,
                    id,
                    keccak256(op.callData),
                    op.nonce,
                    configuration
                )
            )
        );
    }

    /// @dev What root owners sign for a message or Kernel install approval: Kernel's hash and the
    ///      install hash, in the validator's chain-agnostic domain.
    function _rootMessage(bytes32 hash, bytes32 configuration) internal view returns (bytes32) {
        return _typedDataHash(
            _weightedDomain(address(validator), false, true),
            keccak256(abi.encode(keccak256("WeightedMessage(bytes32 hash,bytes32 installHash)"), hash, configuration))
        );
    }

    /// @dev What a permission's owners sign for a message: Kernel's hash, the permission id and its
    ///      configuration hash, in the signer's chain-agnostic domain.
    function _permissionMessage(bytes32 id, bytes32 hash, bytes32 configuration) internal view returns (bytes32) {
        return _typedDataHash(
            _weightedDomain(address(signer), true, true),
            keccak256(
                abi.encode(
                    keccak256("WeightedMessage(bytes32 id,bytes32 hash,bytes32 configurationHash)"),
                    id,
                    hash,
                    configuration
                )
            )
        );
    }

    function _rootSignature(PackedUserOperation memory op, uint256 key, uint8 kind, bytes32 configuration)
        internal
        view
        returns (bytes memory)
    {
        return _one(key, kind, _finalDigest(address(validator), false, _signingHash(op), op.nonce, configuration));
    }

    /// @dev A recovery method under PERMISSION: call rules for the proposal and the root's rotation,
    ///      a 3-day timelock with a 30-day window and no guardian, and the guardians' signer.
    function _recoveryPackages(
        address callPolicy,
        address timelock,
        address guardianSigner,
        bytes memory guardianConfig
    ) internal view returns (KernelInstall[3] memory packages) {
        Permission[] memory rules = new Permission[](3);
        rules[0] = _allow(timelock, TimelockPolicy.createProposal.selector);
        rules[1] = _allow(address(validator), WeightedValidator.onUninstall.selector);
        rules[2] = _allow(address(validator), WeightedValidator.onInstall.selector);
        packages[0] = _policyInstall(PERMISSION, callPolicy, abi.encode(rules));
        packages[1] = _policyInstall(PERMISSION, timelock, abi.encode(uint48(3 days), uint48(30 days), address(0)));
        packages[2] = _signerInstall(PERMISSION, guardianSigner, guardianConfig);
    }

    function _allow(address target, bytes4 selector) internal pure returns (Permission memory) {
        return Permission(CallType.wrap(0), target, selector, 0, new ParamRule[](0));
    }
}
