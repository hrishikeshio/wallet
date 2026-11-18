// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";

/// @dev The guardian approvals WeightedSigner accepts for Slice ID's recovery permission, rendered
/// here from its EIP-712 definitions rather than through the contract, so the tests check the
/// module against the scheme instead of against itself.
///
/// Guardians are Ethereum keys: each approval is key type 0, then `r || s || v`. A user operation
/// carries the M-1 approvals first, each over the `Proposal` digest and in ascending signer order,
/// then one final approval over the `WeightedUserOperation` digest, which binds the whole operation
/// (gas included). Both bind the configuration hash, the keccak of the install data. Kernel's
/// replayable mode (nonce bit 0x40) drops the chain id from the domain; with Kernel's
/// chain-agnostic user operation hash, one approval then verifies on every chain.
library GuardianSignatures {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant DOMAIN_TYPEHASH_SANS_CHAIN_ID =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");
    bytes32 internal constant PROPOSAL_TYPEHASH =
        keccak256("Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 configurationHash)");
    bytes32 internal constant USER_OP_TYPEHASH =
        keccak256("WeightedUserOperation(bytes32 userOpHash,bytes32 configurationHash)");
    uint256 internal constant REPLAYABLE_MODE_MASK = uint256(0x40) << 248;

    function isReplayable(uint256 nonce) internal pure returns (bool) {
        return nonce & REPLAYABLE_MODE_MASK != 0;
    }

    /// @dev The install data of a recovery's guardians: their keys' addresses, weights, the
    ///      threshold and the salt, which the wallet SDK takes from the setup's generation.
    function config(address[] memory guardians, uint24[] memory weights, uint24 threshold, bytes32 salt)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(guardians, weights, threshold, salt);
    }

    function domainSeparator(address signerModule, bool replayable) internal view returns (bytes32) {
        bytes32 name = keccak256("WeightedSigner");
        bytes32 version = keccak256("0.0.1");
        return replayable
            ? keccak256(abi.encode(DOMAIN_TYPEHASH_SANS_CHAIN_ID, name, version, signerModule))
            : keccak256(abi.encode(DOMAIN_TYPEHASH, name, version, block.chainid, signerModule));
    }

    function proposalDigest(
        address signerModule,
        address account,
        bytes32 id,
        bytes memory callData,
        uint256 nonce,
        bytes32 configuration
    ) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(PROPOSAL_TYPEHASH, account, id, keccak256(callData), nonce, configuration)
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(signerModule, isReplayable(nonce)), structHash));
    }

    function finalDigest(address signerModule, bytes32 userOpHash, bytes32 configuration, bool replayable)
        internal
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash, configuration));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(signerModule, replayable), structHash));
    }

    /// @dev An Ethereum key's approval: key type 0, then its signature.
    function sign(uint256 privateKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = VM.sign(privateKey, digest);
        return abi.encodePacked(uint8(0), r, s, v);
    }

    /// @dev Approvals sorted by signer address, then the final approval.
    function encode(uint256[] memory approverKeys, bytes32 proposal, uint256 finalizerKey, bytes32 finalHash)
        internal
        pure
        returns (bytes memory signature)
    {
        uint256[] memory sorted = sortByAddress(approverKeys);
        for (uint256 i = 0; i < sorted.length; i++) {
            signature = bytes.concat(signature, sign(sorted[i], proposal));
        }
        signature = bytes.concat(signature, sign(finalizerKey, finalHash));
    }

    function sortByAddress(uint256[] memory keys) internal pure returns (uint256[] memory sorted) {
        sorted = new uint256[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) {
            sorted[i] = keys[i];
        }
        for (uint256 i = 1; i < sorted.length; i++) {
            uint256 key = sorted[i];
            uint256 j = i;
            while (j > 0 && VM.addr(sorted[j - 1]) > VM.addr(key)) {
                sorted[j] = sorted[j - 1];
                j--;
            }
            sorted[j] = key;
        }
    }
}
