// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {SIG_VALIDATION_FAILED_UINT} from "../kernel-7579-plugins/src/types/Constants.sol";
import {DelegationVerifier} from "../verification/DelegationVerifier.sol";
import {DomainSignaturePolicy, SignatureDomain} from "./DomainSignaturePolicy.sol";
import {SliceAccount} from "src/utils/SliceAccount.sol";

/// @notice The ERC-8395 grants a permission may sign. Audiences and scopes are the keccak256 of their
///         strings, as many as needed. `anyAudience` allows every audience, with an empty list; without
///         it the list must name at least one. `anyScope` allows every scope, with an empty list;
///         without it only listed scopes pass, and an empty list allows none: sign-in only, as an empty
///         scope list means in a grant. `maxSessionSeconds` bounds validUntil - validAfter, zero leaving
///         only the permission's own expiry. `maxRequestValiditySeconds` must be at least 1.
struct GrantLimits {
    bool anyAudience;
    bytes32[] audiences;
    bool anyScope;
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

    struct Limits {
        uint64 maxSessionSeconds;
        uint32 maxRequestValiditySeconds;
        uint32 maxRemainingDelegations;
        bool anyAudience;
        bool anyScope;
    }

    /// @notice Per permission: the limits, and the sets of allowed audiences and scopes, by hash. The
    ///         sets aren't cleared on uninstall: the id is retired and never signs again.
    mapping(bytes32 id => mapping(address account => Limits)) public limits;
    mapping(bytes32 audience => mapping(bytes32 id => mapping(address account => bool))) public allowedAudience;
    mapping(bytes32 scope => mapping(bytes32 id => mapping(address account => bool))) public allowedScope;

    event GrantLimitsInstalled(bytes32 indexed id, address indexed account, GrantLimits limits);

    /// @dev Install data is abi.encode(uint48 validUntil, GrantLimits limits).
    function _policyOninstall(bytes32 id, bytes calldata data) internal override {
        (uint48 validUntil, GrantLimits memory config) = abi.decode(data, (uint48, GrantLimits));
        // A flag and a list never both say which audiences or scopes pass, a permission names at least
        // one audience, and grant verifiers refuse a zero request window.
        if (
            (config.anyAudience ? config.audiences.length != 0 : config.audiences.length == 0)
                || (config.anyScope && config.scopes.length != 0) || config.maxRequestValiditySeconds == 0
        ) revert InvalidConfiguration();
        SignatureDomain[] memory grantDomain = new SignatureDomain[](1);
        grantDomain[0] = SignatureDomain(keccak256("ERC-8128 Delegation"), keccak256("1"), address(DELEGATION_VERIFIER));
        _configure(id, validUntil, grantDomain);
        limits[id][msg.sender] = Limits(
            config.maxSessionSeconds,
            config.maxRequestValiditySeconds,
            config.maxRemainingDelegations,
            config.anyAudience,
            config.anyScope
        );
        _allow(allowedAudience, id, config.audiences);
        _allow(allowedScope, id, config.scopes);
        if (SliceAccount.isProxy(msg.sender)) emit GrantLimitsInstalled(id, msg.sender, config);
    }

    function _policyOnUninstall(bytes32 id, bytes calldata data) internal override {
        super._policyOnUninstall(id, data);
        delete limits[id][msg.sender];
    }

    function checkSignaturePolicy(bytes32 id, address, bytes32 hash, bytes calldata sig)
        external
        view
        override
        returns (uint256)
    {
        if (!_isWellFormed(sig)) return SIG_VALIDATION_FAILED_UINT;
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

    function _allow(
        mapping(bytes32 => mapping(bytes32 => mapping(address => bool))) storage set,
        bytes32 id,
        bytes32[] memory values
    ) private {
        for (uint256 i; i < values.length; i++) {
            set[values[i]][id][msg.sender] = true;
        }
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
            if (!config.anyAudience && !allowedAudience[audience][id][msg.sender]) return (false, 0);
            bytes memory scopeHashes;
            for (uint256 j; j < count; j++) {
                bytes32 scope = entries[i + 2 + j];
                if (!config.anyScope && !allowedScope[scope][id][msg.sender]) return (false, 0);
                scopeHashes = bytes.concat(scopeHashes, scope);
            }
            entryHashes = bytes.concat(
                entryHashes, keccak256(abi.encode(AUDIENCE_SCOPE_TYPEHASH, audience, keccak256(scopeHashes)))
            );
            i += 2 + count;
        }
        return (true, keccak256(entryHashes));
    }

    /// @dev Whether `sig` is exactly the slot's canonical ABI encoding, so decoding it can't revert: a
    ///      malformed slot fails like a wrong signature.
    function _isWellFormed(bytes calldata sig) private pure returns (bool) {
        // nestedTypeHash, replayable, 11 fields, the entries' offset and length: 15 words.
        if (sig.length < 480) return false;
        if (uint256(bytes32(sig[32:64])) > 1 || uint256(bytes32(sig[416:448])) != 448) return false;
        uint256 count = uint256(bytes32(sig[448:480]));
        return count <= (sig.length - 480) / 32 && sig.length == 480 + 32 * count;
    }

    /// @dev fields: issuer, delegate, id, epoch, validAfter, validUntil, maxRequestValiditySeconds,
    ///      remainingDelegations, delegateProfile, requiredComponents, parentGrantHash. Every value is
    ///      held to its EIP-712 type, as grant verifiers decode it, and a grant ends after it starts.
    function _withinLimits(bytes32 id, bytes32[11] memory fields) private view returns (bool) {
        Limits memory config = limits[id][msg.sender];
        uint256 validAfter = uint256(fields[4]);
        uint256 validUntil = uint256(fields[5]);
        if (uint256(fields[3]) > type(uint64).max || validAfter > type(uint64).max) return false;
        if (validUntil <= validAfter || validUntil > configuration[id][msg.sender].validUntil) return false;
        if (config.maxSessionSeconds != 0 && validUntil - validAfter > config.maxSessionSeconds) return false;
        return
            uint256(fields[6]) <= config.maxRequestValiditySeconds
                && uint256(fields[7]) <= config.maxRemainingDelegations;
    }
}
