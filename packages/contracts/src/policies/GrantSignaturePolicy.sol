// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {SIG_VALIDATION_FAILED_UINT} from "../kernel-7579-plugins/src/types/Constants.sol";
import {DelegationVerifier} from "../verification/DelegationVerifier.sol";
import {DomainSignaturePolicy, SignatureDomain} from "./DomainSignaturePolicy.sol";

/// @notice The ERC-8395 grants a permission may sign. Audiences and scopes are the keccak256 of their
///         strings; an empty list, or one holding keccak256("*"), allows any. `maxSessionSeconds` bounds
///         validUntil - validAfter, zero leaving only the permission's own expiry.
struct GrantLimits {
    bytes32[] audiences;
    bytes32[] scopes;
    uint64 maxSessionSeconds;
    uint32 maxRequestValiditySeconds;
    uint32 maxRemainingDelegations;
}

/// @title GrantSignaturePolicy
/// @author jacopo.eth
/// @notice An expiring permission to sign ERC-8395 grants within limits: the audiences (websites) and
///         scopes a session may hold, how long it lasts, how long each request stays valid and how far
///         it may be passed on. A grant never outlives the permission. It refuses every other message
///         and every operation.
/// @dev DomainSignaturePolicy with its one domain fixed to the grant domain, whose verifying contract
///      is DelegationVerifier. The policy slot is abi.encode(bytes32 nestedTypeHash, bool replayable,
///      bytes32[11] fields, bytes32[] audienceScopes): `fields` are the grant's members other than
///      audienceScopes, in order, as EIP-712 encodes them (strings and string arrays as hashes), and
///      `audienceScopes` lists each entry as its audience hash, its scope count and its scope hashes.
///      The policy rebuilds the grant's struct hash from them, so the digest it checks commits to every
///      value it limits.
contract GrantSignaturePolicy is DomainSignaturePolicy {
    /// @notice DelegationVerifier at its CREATE2 address, the same on every chain.
    DelegationVerifier public constant DELEGATION_VERIFIER =
        DelegationVerifier(0x1414dC8A04a403aa24794e515d9b5F25ed83b44e);
    /// @dev DelegationVerifier's DELEGATION_TYPEHASH and AUDIENCE_SCOPE_TYPEHASH.
    bytes32 private constant DELEGATION_TYPEHASH = keccak256(
        "Delegation(string issuer,string delegate,AudienceScope[] audienceScopes,bytes32 id,uint64 epoch,uint64 validAfter,uint64 validUntil,uint32 maxRequestValiditySeconds,uint32 remainingDelegations,string delegateProfile,string[] requiredComponents,bytes32 parentGrantHash)AudienceScope(string audience,string[] scopes)"
    );
    bytes32 private constant AUDIENCE_SCOPE_TYPEHASH = keccak256("AudienceScope(string audience,string[] scopes)");
    bytes32 private constant ANY = keccak256("*");
    uint256 private constant MAX_LISTED = 8;

    struct Limits {
        uint64 maxSessionSeconds;
        uint32 maxRequestValiditySeconds;
        uint32 maxRemainingDelegations;
        uint8 audienceCount;
        uint8 scopeCount;
    }

    /// @notice Per permission: the limits, and the listed audiences and scopes (a count of zero allows any).
    mapping(bytes32 id => mapping(address account => Limits)) public limits;
    mapping(uint256 index => mapping(bytes32 id => mapping(address account => bytes32))) public audiences;
    mapping(uint256 index => mapping(bytes32 id => mapping(address account => bytes32))) public scopes;

    event GrantLimitsInstalled(bytes32 indexed id, address indexed account, GrantLimits limits);

    /// @dev Install data is abi.encode(uint48 validUntil, GrantLimits limits).
    function _policyOninstall(bytes32 id, bytes calldata data) internal override {
        (uint48 validUntil, GrantLimits memory config) = abi.decode(data, (uint48, GrantLimits));
        if (config.audiences.length > MAX_LISTED || config.scopes.length > MAX_LISTED) {
            revert InvalidConfiguration();
        }
        SignatureDomain[] memory grantDomain = new SignatureDomain[](1);
        grantDomain[0] = SignatureDomain(keccak256("ERC-8128 Delegation"), keccak256("1"), address(DELEGATION_VERIFIER));
        _configure(id, validUntil, grantDomain);
        limits[id][msg.sender] = Limits(
            config.maxSessionSeconds,
            config.maxRequestValiditySeconds,
            config.maxRemainingDelegations,
            _list(audiences, id, config.audiences),
            _list(scopes, id, config.scopes)
        );
        emit GrantLimitsInstalled(id, msg.sender, config);
    }

    function _policyOnUninstall(bytes32 id, bytes calldata data) internal override {
        super._policyOnUninstall(id, data);
        Limits memory config = limits[id][msg.sender];
        for (uint256 i; i < config.audienceCount; i++) {
            delete audiences[i][id][msg.sender];
        }
        for (uint256 i; i < config.scopeCount; i++) {
            delete scopes[i][id][msg.sender];
        }
        delete limits[id][msg.sender];
    }

    function checkSignaturePolicy(bytes32 id, address, bytes32 hash, bytes calldata sig)
        external
        view
        override
        returns (uint256)
    {
        (bytes32 nestedTypeHash, bool replayable, bytes32[11] memory fields, bytes32[] memory entries) =
            abi.decode(sig, (bytes32, bool, bytes32[11], bytes32[]));
        (bool allowed, bytes32 audienceScopes) = _audienceScopes(id, entries);
        if (!allowed || !_withinLimits(id, fields)) return SIG_VALIDATION_FAILED_UINT;
        // The struct hash DelegationVerifier.hashGrantStruct gives the grant these words encode.
        bytes32[13] memory words;
        words[0] = DELEGATION_TYPEHASH;
        words[1] = fields[0];
        words[2] = fields[1];
        words[3] = audienceScopes;
        for (uint256 i = 2; i < 11; i++) {
            words[i + 2] = fields[i];
        }
        return _checkMessage(id, hash, 0, nestedTypeHash, keccak256(abi.encode(words)), replayable);
    }

    /// @dev Stores `values` as the listed entries, unless they allow any (empty, or holding "*"):
    ///      returns how many were stored.
    function _list(
        mapping(uint256 => mapping(bytes32 => mapping(address => bytes32))) storage listed,
        bytes32 id,
        bytes32[] memory values
    ) private returns (uint8) {
        for (uint256 i; i < values.length; i++) {
            if (values[i] == ANY) return 0;
        }
        for (uint256 i; i < values.length; i++) {
            listed[i][id][msg.sender] = values[i];
        }
        return uint8(values.length);
    }

    function _isListed(
        mapping(uint256 => mapping(bytes32 => mapping(address => bytes32))) storage listed,
        bytes32 id,
        uint256 count,
        bytes32 value
    ) private view returns (bool) {
        if (count == 0) return true;
        for (uint256 i; i < count; i++) {
            if (listed[i][id][msg.sender] == value) return true;
        }
        return false;
    }

    /// @dev The grant's audienceScopes hash, and whether it names at least one audience and only listed
    ///      audiences and scopes.
    function _audienceScopes(bytes32 id, bytes32[] memory entries) private view returns (bool, bytes32) {
        Limits memory config = limits[id][msg.sender];
        uint256 length = entries.length;
        if (length == 0) return (false, 0);
        bytes memory entryHashes;
        uint256 i;
        while (i < length) {
            if (length - i < 2 || uint256(entries[i + 1]) > length - i - 2) return (false, 0);
            bytes32 audience = entries[i];
            uint256 count = uint256(entries[i + 1]);
            if (!_isListed(audiences, id, config.audienceCount, audience)) return (false, 0);
            bytes memory scopeHashes;
            for (uint256 j; j < count; j++) {
                bytes32 scope = entries[i + 2 + j];
                if (!_isListed(scopes, id, config.scopeCount, scope)) return (false, 0);
                scopeHashes = bytes.concat(scopeHashes, scope);
            }
            entryHashes = bytes.concat(
                entryHashes, keccak256(abi.encode(AUDIENCE_SCOPE_TYPEHASH, audience, keccak256(scopeHashes)))
            );
            i += 2 + count;
        }
        return (true, keccak256(entryHashes));
    }

    /// @dev fields: issuer, delegate, id, epoch, validAfter, validUntil, maxRequestValiditySeconds,
    ///      remainingDelegations, delegateProfile, requiredComponents, parentGrantHash.
    function _withinLimits(bytes32 id, bytes32[11] memory fields) private view returns (bool) {
        Limits memory config = limits[id][msg.sender];
        uint256 validAfter = uint256(fields[4]);
        uint256 validUntil = uint256(fields[5]);
        if (validUntil > configuration[id][msg.sender].validUntil) return false;
        if (config.maxSessionSeconds != 0) {
            if (validUntil < validAfter || validUntil - validAfter > config.maxSessionSeconds) return false;
        }
        return
            uint256(fields[6]) <= config.maxRequestValiditySeconds
                && uint256(fields[7]) <= config.maxRemainingDelegations;
    }
}
