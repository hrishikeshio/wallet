// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DelegationVerifier} from "../../src/verification/DelegationVerifier.sol";

/// @dev The ERC-8395 grant type, DelegationVerifier's address on every chain, and a grant's EIP-712
///      words as GrantSignaturePolicy's slot carries them.
abstract contract GrantWords {
    bytes internal constant GRANT_TYPE =
        "Delegation(string issuer,string delegate,AudienceScope[] audienceScopes,bytes32 id,uint64 epoch,uint64 validAfter,uint64 validUntil,uint32 maxRequestValiditySeconds,uint32 remainingDelegations,string delegateProfile,string[] requiredComponents,bytes32 parentGrantHash)AudienceScope(string audience,string[] scopes)";
    address internal constant DELEGATION_VERIFIER = 0x1414dC8A04a403aa24794e515d9b5F25ed83b44e;

    /// @dev The grant's EIP-712 words, as the policy slot carries them.
    function _grantWords(DelegationVerifier.Delegation memory grant)
        internal
        pure
        returns (bytes32[11] memory fields, bytes32[] memory entries)
    {
        bytes memory components;
        for (uint256 i; i < grant.requiredComponents.length; i++) {
            components = bytes.concat(components, keccak256(bytes(grant.requiredComponents[i])));
        }
        fields = [
            keccak256(bytes(grant.issuer)),
            keccak256(bytes(grant.delegate)),
            grant.id,
            bytes32(uint256(grant.epoch)),
            bytes32(uint256(grant.validAfter)),
            bytes32(uint256(grant.validUntil)),
            bytes32(uint256(grant.maxRequestValiditySeconds)),
            bytes32(uint256(grant.remainingDelegations)),
            keccak256(bytes(grant.delegateProfile)),
            keccak256(components),
            grant.parentGrantHash
        ];
        uint256 length;
        for (uint256 i; i < grant.audienceScopes.length; i++) {
            length += 2 + grant.audienceScopes[i].scopes.length;
        }
        entries = new bytes32[](length);
        uint256 cursor;
        for (uint256 i; i < grant.audienceScopes.length; i++) {
            entries[cursor++] = keccak256(bytes(grant.audienceScopes[i].audience));
            entries[cursor++] = bytes32(grant.audienceScopes[i].scopes.length);
            for (uint256 j; j < grant.audienceScopes[i].scopes.length; j++) {
                entries[cursor++] = keccak256(bytes(grant.audienceScopes[i].scopes[j]));
            }
        }
    }
}
