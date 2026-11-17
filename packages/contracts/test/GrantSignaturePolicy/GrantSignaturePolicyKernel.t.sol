// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DomainSignaturePolicy} from "../../src/policies/DomainSignaturePolicy.sol";
import {GrantSignaturePolicy, GrantLimits} from "../../src/policies/GrantSignaturePolicy.sol";
import {DelegationVerifier} from "../../src/verification/DelegationVerifier.sol";
import {SignedMessageFixture} from "../DomainSignaturePolicy/SignedMessageFixture.sol";
import {IWeightedMessageAccount} from "../WeightedOwners/WeightedOwnersFixture.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";
import {GrantWords} from "./GrantWords.sol";

/// @dev A sign-in owner that signs grants within limits: GrantSignaturePolicy and a one-owner
///      WeightedSigner as an account's permission, on Kernel v4 under a three-owner root.
contract GrantSignaturePolicyKernelTest is SignedMessageFixture, GrantWords {
    uint48 private expiry;

    function setUp() public {
        _deployKernelV4();
        _owners();
        vm.warp(1_800_000_000);
        expiry = uint48(block.timestamp + 7 days);
    }

    function testGrantPolicySignsGrantsOnlyForItsAudiencesAndScopes() public {
        _grantPolicyAccount(
            _limits(false, _two("https://shop.example", "https://dashboard.example"), false, _one("erc8128:request"))
        );

        DelegationVerifier.Delegation memory grant = _audienceGrant("https://shop.example", "");
        assertEq(_isValidGrant(grant, grant, false), MAGIC);
        grant = _audienceGrant("https://shop.example", "https://dashboard.example");
        assertEq(_isValidGrant(grant, grant, true), MAGIC);

        grant = _audienceGrant("https://other.example", "");
        assertEq(_isValidGrant(grant, grant, false), INVALID);
        grant = _audienceGrant("https://shop.example", "https://other.example");
        assertEq(_isValidGrant(grant, grant, false), INVALID);
        grant = _audienceGrant("", "");
        assertEq(_isValidGrant(grant, grant, false), INVALID);
        grant = _audienceGrant("https://shop.example", "");
        grant.audienceScopes[0].scopes[0] = "erc8128:payments";
        assertEq(_isValidGrant(grant, grant, false), INVALID);

        grant = _audienceGrant("https://shop.example", "");
        vm.warp(expiry + 1);
        assertEq(_isValidGrant(grant, grant, false), INVALID);
    }

    /// @dev anyAudience lets one permission sign in everywhere; without anyScope and with no scopes
    ///      listed, its grants confer no application scopes.
    function testGrantPolicyFlagsAllowEveryAudienceOrScope() public {
        uint256 initial = vm.snapshotState();
        _grantPolicyAccount(_limits(true, new bytes32[](0), true, new bytes32[](0)));
        DelegationVerifier.Delegation memory grant = _audienceGrant("https://any.example", "https://else.example");
        grant.audienceScopes[1].scopes[0] = "erc8128:payments";
        assertEq(_isValidGrant(grant, grant, false), MAGIC);
        grant = _audienceGrant("", "");
        assertEq(_isValidGrant(grant, grant, false), INVALID);

        vm.revertToState(initial);
        _grantPolicyAccount(_limits(true, new bytes32[](0), false, new bytes32[](0)));
        grant = _audienceGrant("https://any.example", "");
        assertEq(_isValidGrant(grant, grant, false), INVALID);
        grant.audienceScopes[0].scopes = new string[](0);
        assertEq(_isValidGrant(grant, grant, false), MAGIC);
    }

    /// @dev A grant never outlives the permission, its session stays within the length allowed, and
    ///      its request window and redelegation stay within their caps.
    function testGrantPolicyBoundsSessionsRequestsAndRedelegation() public {
        GrantLimits memory limits = _limits(true, new bytes32[](0), true, new bytes32[](0));
        limits.maxSessionSeconds = 1 days;
        limits.maxRequestValiditySeconds = 60;
        limits.maxRemainingDelegations = 1;
        _grantPolicyAccount(limits);

        DelegationVerifier.Delegation memory grant = _audienceGrant("https://shop.example", "");
        grant.validUntil = uint64(block.timestamp + 1 days);
        grant.remainingDelegations = 1;
        assertEq(_isValidGrant(grant, grant, false), MAGIC);
        grant.validUntil = uint64(block.timestamp + 1 days + 1);
        assertEq(_isValidGrant(grant, grant, false), INVALID);

        grant = _audienceGrant("https://shop.example", "");
        grant.validAfter = uint64(expiry - 1 hours);
        grant.validUntil = uint64(expiry + 1);
        assertEq(_isValidGrant(grant, grant, false), INVALID);

        grant = _audienceGrant("https://shop.example", "");
        grant.validUntil = uint64(block.timestamp + 1 hours);
        grant.maxRequestValiditySeconds = 61;
        assertEq(_isValidGrant(grant, grant, false), INVALID);
        grant.maxRequestValiditySeconds = 60;
        grant.remainingDelegations = 2;
        assertEq(_isValidGrant(grant, grant, false), INVALID);
    }

    /// @dev The words must encode the grant the owner signed: presenting an allowed grant for a signed
    ///      one that names another audience fails, and so does any message that isn't a grant, or a
    ///      malformed entry list.
    function testGrantPolicyChecksTheGrantThatWasSigned() public {
        _grantPolicyAccount(_limits(false, _one("https://shop.example"), true, new bytes32[](0)));
        DelegationVerifier.Delegation memory presented = _audienceGrant("https://shop.example", "");
        DelegationVerifier.Delegation memory signed = _audienceGrant("https://other.example", "");
        assertEq(_isValidGrant(signed, presented, false), INVALID);

        Message memory message = _grantMessage(presented, false);
        (, bytes32 nestedType,,) = abi.decode(message.preimage, (uint256, bytes32, bytes32, bool));
        (bytes32[11] memory fields, bytes32[] memory entries) = _grantWords(presented);
        entries[1] = bytes32(uint256(5));
        message.preimage = abi.encode(nestedType, false, fields, entries);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message)), INVALID);

        Message memory permit = _message(
            "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)",
            "Permit",
            keccak256("permit"),
            keccak256("ERC-8128 Delegation"),
            keccak256("1"),
            DELEGATION_VERIFIER,
            false
        );
        assertEq(IWeightedMessageAccount(account).isValidSignature(permit.hash, _signature(permit)), INVALID);
    }

    function testGrantPolicyInstallsItsLimitsOnce() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        vm.startPrank(wallet);
        GrantSignaturePolicy grantPolicy = new GrantSignaturePolicy();
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        grantPolicy.onInstall(
            bytes.concat(ID, abi.encode(expiry, _limits(true, _one("https://shop.example"), true, new bytes32[](0))))
        );

        GrantLimits memory limits = _limits(false, _one("https://shop.example"), true, new bytes32[](0));
        vm.expectEmit(address(grantPolicy));
        emit GrantSignaturePolicy.GrantLimitsInstalled(ID, wallet, limits);
        grantPolicy.onInstall(bytes.concat(ID, abi.encode(expiry, limits)));
        (bytes32 name, bytes32 version, address verifying) = grantPolicy.domains(0, ID, wallet);
        assertEq(name, keccak256("ERC-8128 Delegation"));
        assertEq(version, keccak256("1"));
        assertEq(verifying, DELEGATION_VERIFIER);
        (,,, bool anyAudience, bool anyScope) = grantPolicy.limits(ID, wallet);
        assertFalse(anyAudience);
        assertTrue(anyScope);
        assertTrue(grantPolicy.allowedAudience(keccak256("https://shop.example"), ID, wallet));

        grantPolicy.onUninstall(bytes.concat(ID));
        (,,, anyAudience, anyScope) = grantPolicy.limits(ID, wallet);
        assertFalse(anyScope);
        vm.expectRevert(abi.encodeWithSelector(DomainSignaturePolicy.RetiredId.selector, ID, wallet));
        grantPolicy.onInstall(bytes.concat(ID, abi.encode(expiry, limits)));
        vm.stopPrank();
    }

    /// @dev No cap on the allowlists: each check is one lookup, whatever their length.
    function testGrantPolicyAllowsLongAllowlists() public {
        bytes32[] memory audiences = new bytes32[](40);
        for (uint256 i; i < audiences.length; i++) {
            audiences[i] = keccak256(bytes(string.concat("https://site", vm.toString(i), ".example")));
        }
        _grantPolicyAccount(_limits(false, audiences, false, _one("erc8128:request")));
        DelegationVerifier.Delegation memory grant = _audienceGrant("https://site39.example", "https://site0.example");
        assertEq(_isValidGrant(grant, grant, false), MAGIC);
        grant = _audienceGrant("https://site40.example", "");
        assertEq(_isValidGrant(grant, grant, false), INVALID);
    }

    function testGrantPolicySignatureSize() public {
        _grantPolicyAccount(_limits(false, _one("https://shop.example"), true, new bytes32[](0)));
        DelegationVerifier.Delegation memory grant = _audienceGrant("https://shop.example", "");
        Message memory message = _grantMessage(grant, false);
        (, bytes32 nestedType,,) = abi.decode(message.preimage, (uint256, bytes32, bytes32, bool));
        (bytes32[11] memory fields, bytes32[] memory entries) = _grantWords(grant);
        message.preimage = abi.encode(nestedType, false, fields, entries);
        bytes memory signature = _signature(message);
        emit log_named_uint("limited WebAuthn grant ERC-1271 envelope bytes", signature.length);
        assertEq(signature.length, 1345);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, signature), MAGIC);
    }

    function _grantPolicyAccount(GrantLimits memory limits) private {
        vm.etch(DELEGATION_VERIFIER, address(new DelegationVerifier()).code);
        GrantSignaturePolicy grantPolicy = new GrantSignaturePolicy();
        KernelInstall[] memory packages = new KernelInstall[](3);
        packages[0] = _rootInstall(address(validator), _mixedConfig(2));
        packages[1] = _policyInstall(PERMISSION, address(grantPolicy), abi.encode(expiry, limits));
        packages[2] = _signerInstall(PERMISSION, address(signer), _config(BOB, 1));
        account = kernelFactory.deploy(packages, 1);
    }

    function _limits(bool anyAudience, bytes32[] memory audiences, bool anyScope, bytes32[] memory scopes)
        private
        view
        returns (GrantLimits memory)
    {
        return GrantLimits(anyAudience, audiences, anyScope, scopes, uint64(expiry - block.timestamp), 60, 0);
    }

    function _one(string memory value) private pure returns (bytes32[] memory values) {
        values = new bytes32[](1);
        values[0] = keccak256(bytes(value));
    }

    function _two(string memory first, string memory second) private pure returns (bytes32[] memory values) {
        values = new bytes32[](2);
        values[0] = keccak256(bytes(first));
        values[1] = keccak256(bytes(second));
    }

    /// @dev A grant naming up to two audiences with one scope each; an empty string leaves that one out.
    function _audienceGrant(string memory first, string memory second)
        private
        view
        returns (DelegationVerifier.Delegation memory grant)
    {
        uint256 count = bytes(first).length == 0 ? 0 : bytes(second).length == 0 ? 1 : 2;
        grant.audienceScopes = new DelegationVerifier.AudienceScope[](count);
        for (uint256 i; i < count; i++) {
            string[] memory scopes = new string[](1);
            scopes[0] = "erc8128:request";
            grant.audienceScopes[i] = DelegationVerifier.AudienceScope(i == 0 ? first : second, scopes);
        }
        grant.issuer = string.concat("eip155:", vm.toString(block.chainid), ":", vm.toString(account));
        grant.delegate = "eip155:1:0x0000000000000000000000000000000000000001";
        grant.id = bytes32(uint256(1));
        grant.validAfter = uint64(block.timestamp);
        grant.validUntil = uint64(expiry);
        grant.maxRequestValiditySeconds = 60;
        grant.delegateProfile = "erc8128-p256";
        grant.requiredComponents = new string[](1);
        grant.requiredComponents[0] = "@method";
    }

    /// @dev The account's ERC-7739 message for `grant`, hashed as DelegationVerifier hashes it.
    function _grantMessage(DelegationVerifier.Delegation memory grant, bool replayable)
        private
        view
        returns (Message memory)
    {
        return _message(
            GRANT_TYPE,
            "Delegation",
            DelegationVerifier(DELEGATION_VERIFIER).hashGrantStruct(grant),
            keccak256("ERC-8128 Delegation"),
            keccak256("1"),
            DELEGATION_VERIFIER,
            replayable
        );
    }

    /// @dev The remembered owner signs `signed`; the policy slot presents `presented`'s words. Any
    ///      grant that validates shows the policy rebuilt DelegationVerifier's struct hash.
    function _isValidGrant(
        DelegationVerifier.Delegation memory signed,
        DelegationVerifier.Delegation memory presented,
        bool replayable
    ) private view returns (bytes4) {
        Message memory message = _grantMessage(signed, replayable);
        (, bytes32 nestedType,,) = abi.decode(message.preimage, (uint256, bytes32, bytes32, bool));
        (bytes32[11] memory fields, bytes32[] memory entries) = _grantWords(presented);
        message.preimage = abi.encode(nestedType, replayable, fields, entries);
        return IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message));
    }
}
