// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {SIG_VALIDATION_FAILED_UINT} from "../kernel-7579-plugins/src/types/Constants.sol";
import {DelegationVerifier} from "../verification/DelegationVerifier.sol";
import {DomainSignaturePolicy, SignatureDomain} from "./DomainSignaturePolicy.sol";

/// @title GrantAudiencePolicy
/// @author jacopo.eth
/// @notice An expiring permission to sign ERC-8395 grants for chosen audiences only: a sign-in owner
///         that may create sessions on these websites and nowhere else. It refuses operations.
/// @dev DomainSignaturePolicy with its one domain fixed to the grant domain, whose verifying contract is
///      DelegationVerifier, and an allowlist of audiences. The policy slot carries the grant itself,
///      hashed here with DelegationVerifier, so the digest checked commits to every audience the grant
///      names, and each must be allowed. Audiences match exactly, as their keccak256.
contract GrantAudiencePolicy is DomainSignaturePolicy {
    /// @notice DelegationVerifier at its CREATE2 address, the same on every chain.
    DelegationVerifier public constant DELEGATION_VERIFIER =
        DelegationVerifier(0x1414dC8A04a403aa24794e515d9b5F25ed83b44e);
    uint256 private constant MAX_AUDIENCES = 8;

    mapping(uint256 index => mapping(bytes32 id => mapping(address account => bytes32))) public audiences;
    mapping(bytes32 id => mapping(address account => uint256)) public audienceCount;

    event AudiencesInstalled(bytes32 indexed id, address indexed account, bytes32[] audiences);

    /// @dev Install data is abi.encode(uint48 validUntil, bytes32[] audiences), each audience as the
    ///      keccak256 of its string.
    function _policyOninstall(bytes32 id, bytes calldata data) internal override {
        (uint48 validUntil, bytes32[] memory allowed) = abi.decode(data, (uint48, bytes32[]));
        if (allowed.length == 0 || allowed.length > MAX_AUDIENCES) revert InvalidConfiguration();
        SignatureDomain[] memory grantDomain = new SignatureDomain[](1);
        grantDomain[0] = SignatureDomain(keccak256("ERC-8128 Delegation"), keccak256("1"), address(DELEGATION_VERIFIER));
        _configure(id, validUntil, grantDomain);
        for (uint256 i; i < allowed.length; i++) {
            audiences[i][id][msg.sender] = allowed[i];
        }
        audienceCount[id][msg.sender] = allowed.length;
        emit AudiencesInstalled(id, msg.sender, allowed);
    }

    function _policyOnUninstall(bytes32 id, bytes calldata data) internal override {
        super._policyOnUninstall(id, data);
        uint256 length = audienceCount[id][msg.sender];
        for (uint256 i; i < length; i++) {
            delete audiences[i][id][msg.sender];
        }
        delete audienceCount[id][msg.sender];
    }

    /// @dev The policy slot is abi.encode(bytes32 nestedTypeHash, DelegationVerifier.Delegation grant,
    ///      bool replayable).
    function checkSignaturePolicy(bytes32 id, address, bytes32 hash, bytes calldata sig)
        external
        view
        override
        returns (uint256)
    {
        (bytes32 nestedTypeHash, DelegationVerifier.Delegation memory grant, bool replayable) =
            abi.decode(sig, (bytes32, DelegationVerifier.Delegation, bool));
        uint256 scopes = grant.audienceScopes.length;
        if (scopes == 0) return SIG_VALIDATION_FAILED_UINT;
        for (uint256 i; i < scopes; i++) {
            if (!_allowed(id, keccak256(bytes(grant.audienceScopes[i].audience)))) return SIG_VALIDATION_FAILED_UINT;
        }
        return _checkMessage(id, hash, 0, nestedTypeHash, DELEGATION_VERIFIER.hashGrantStruct(grant), replayable);
    }

    function _allowed(bytes32 id, bytes32 audience) private view returns (bool) {
        uint256 length = audienceCount[id][msg.sender];
        for (uint256 i; i < length; i++) {
            if (audiences[i][id][msg.sender] == audience) return true;
        }
        return false;
    }
}
