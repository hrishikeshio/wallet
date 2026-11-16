// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DomainSignaturePolicy, SignatureDomain} from "../../src/policies/DomainSignaturePolicy.sol";
import {GrantSignaturePolicy, GrantLimits} from "../../src/policies/GrantSignaturePolicy.sol";
import {DelegationVerifier} from "../../src/verification/DelegationVerifier.sol";
import {IKernelV4Modules} from "../AppGrant/AppGrantFixture.sol";
import {IWeightedMessageAccount} from "../WeightedOwners/WeightedOwnersKernel.t.sol";
import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

contract DomainSignaturePolicyKernelTest is WeightedOwnersFixture {
    bytes private constant GRANT_TYPE =
        "Delegation(string issuer,string delegate,AudienceScope[] audienceScopes,bytes32 id,uint64 epoch,uint64 validAfter,uint64 validUntil,uint32 maxRequestValiditySeconds,uint32 remainingDelegations,string delegateProfile,string[] requiredComponents,bytes32 parentGrantHash)AudienceScope(string audience,string[] scopes)";
    address private constant VERIFIER = address(0xD311);
    DomainSignaturePolicy private policy;
    address private account;
    uint48 private expiry;

    struct Message {
        bytes32 hash;
        bytes32 digest;
        bytes preimage;
        bytes trailer;
    }

    function setUp() public {
        _deployKernelV4();
        _owners();
        vm.warp(1_800_000_000);
        expiry = uint48(block.timestamp + 7 days);
        policy = new DomainSignaturePolicy();
        SignatureDomain[] memory domains = new SignatureDomain[](1);
        domains[0] = SignatureDomain(keccak256("ERC-8128 Delegation"), keccak256("1"), VERIFIER);
        KernelInstall[] memory packages = new KernelInstall[](3);
        packages[0] = _rootInstall(address(validator), _mixedConfig(2));
        packages[1] = _policyInstall(PERMISSION, address(policy), abi.encode(expiry, domains));
        packages[2] = _signerInstall(PERMISSION, address(signer), _config(BOB, 1));
        account = kernelFactory.deploy(packages, 0);
    }

    function testRememberedOwnerSignsDelegationWithoutOtherRootOwnersAndExpires() public {
        Message memory message = _grant(false);
        bytes memory signature = _signature(message);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, signature), MAGIC);
        vm.warp(expiry + 1);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, signature), INVALID);
    }

    function testReplayableNestedMessageStillBindsCheckingChainDomain() public {
        Message memory message = _grant(true);
        bytes memory signature = _signature(message);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, signature), MAGIC);
        vm.chainId(block.chainid + 1);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, signature), INVALID);
    }

    function testMixedECDSAAndPasskeyMessagesReachReplayableFallback() public {
        // Put ECDSA first: a signature for the other digest recovers a non-guardian,
        // rather than WebAuthn simply returning an invalid signature before it is reached.
        uint256 key = 1;
        while (key < 256 && _owner(key, 0) >= _owner(BOB, 1)) key++;
        assertLt(key, 256);
        bytes32 configuration = _reinstallBoth(key);

        Message memory ordinary = _grant(false);
        Message memory replayable = _grant(true);
        // Both modules were reinstalled above, so permission and root approvals sign its hash.
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _permissionMessage(ID, replayable.digest, configuration));
        address wrongSigner = ecrecover(_permissionMessage(ID, ordinary.digest, configuration), v, r, s);
        assertTrue(wrongSigner != address(0) && wrongSigner != _owner(key, 0) && wrongSigner != _owner(BOB, 1));

        for (uint256 i; i < 2; i++) {
            Message memory message = i == 0 ? ordinary : replayable;
            bytes32 permissionDigest = _permissionMessage(ID, message.digest, configuration);
            bytes32 rootDigest = _rootMessage(message.digest, configuration);
            bytes memory approvals = _two(key, 0, BOB, 1, permissionDigest, permissionDigest);
            assertEq(
                IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message, approvals)), MAGIC
            );
            approvals = _two(key, 0, BOB, 1, rootDigest, rootDigest);
            assertEq(
                IWeightedMessageAccount(account)
                    .isValidSignature(message.hash, bytes.concat(hex"00", approvals, message.trailer)),
                MAGIC
            );
            approvals = _one(key, 0, permissionDigest);
            assertEq(
                IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message, approvals)), INVALID
            );
            approvals = _one(key, 0, rootDigest);
            assertEq(
                IWeightedMessageAccount(account)
                    .isValidSignature(message.hash, bytes.concat(hex"00", approvals, message.trailer)),
                INVALID
            );
        }
    }

    /// @dev Reinstalls the root and the permission as `key` (ECDSA) and BOB at 2-of-2 under a new
    ///      salt, and returns the configuration's hash.
    function _reinstallBoth(uint256 key) private returns (bytes32) {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(key, 0);
        owners[1] = _owner(BOB, 1);
        weights[0] = 1;
        weights[1] = 1;
        bytes memory config = abi.encode(owners, weights, uint24(2), bytes32(uint256(1)));
        vm.startPrank(account);
        signer.onUninstall(bytes.concat(ID));
        signer.onInstall(bytes.concat(ID, config));
        validator.onUninstall("");
        validator.onInstall(config);
        vm.stopPrank();
        return keccak256(config);
    }

    function testRejectsPermitEvenWhenRememberedOwnerSignsIt() public {
        bytes memory description = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)";
        bytes32 contents = keccak256(
            abi.encode(keccak256(description), account, address(this), uint256(100), uint256(0), uint256(expiry))
        );
        Message memory permit =
            _message(description, "Permit", contents, keccak256("Token"), keccak256("1"), address(0x70), false);
        assertEq(IWeightedMessageAccount(account).isValidSignature(permit.hash, _signature(permit)), INVALID);
    }

    function testDomainFieldsCannotBeSubstituted() public {
        for (uint256 field; field < 3; field++) {
            Message memory message = _message(
                GRANT_TYPE,
                "Delegation",
                _contents(),
                field == 0 ? keccak256("Other") : keccak256("ERC-8128 Delegation"),
                field == 1 ? keccak256("2") : keccak256("1"),
                field == 2 ? address(0xBAD) : VERIFIER,
                false
            );
            assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message)), INVALID);
        }
    }

    function testClaimingAnAllowedDomainDoesNotAuthorizeADifferentMessage() public {
        Message memory message = _grant(false);
        Message memory other =
            _message(GRANT_TYPE, "Delegation", _contents(), keccak256("Other"), keccak256("1"), VERIFIER, false);
        other.preimage = message.preimage;
        assertEq(IWeightedMessageAccount(account).isValidSignature(other.hash, _signature(other)), INVALID);
    }

    function testRefusesPersonalSignAndEveryUserOperation() public {
        bytes32 hash = keccak256("personal sign");
        bytes32 digest = _typedDataHash(
            _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), hash))
        );
        Message memory message = _grant(false);
        bytes[] memory signatures = new bytes[](2);
        signatures[0] = message.preimage;
        signatures[1] = _one(BOB, 1, _permissionMessage(ID, digest, _configHash(BOB, 1)));
        assertEq(
            IWeightedMessageAccount(account)
                .isValidSignature(hash, abi.encodePacked(bytes1(0x02), PERMISSION, abi.encode(signatures))),
            INVALID
        );

        PackedUserOperation memory op =
            _op(account, _permissionNonce(PERMISSION, 0, false), "", _single(address(0xBEEF), 0, ""));
        signatures[1] =
            _one(BOB, 1, _finalDigest(address(signer), true, _signingHash(op), op.nonce, _configHash(BOB, 1)));
        op.signature = abi.encode(signatures);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
    }

    function testUninstallClearsExpiryAndDomainsAndRetiresTheId() public {
        vm.expectEmit(address(policy));
        emit DomainSignaturePolicy.ConfigurationRemoved(ID, account);
        vm.prank(account);
        policy.onUninstall(bytes.concat(ID));
        (uint48 validUntil, uint8 count, bool retired) = policy.configuration(ID, account);
        assertEq(validUntil, 0);
        assertEq(count, 0);
        assertTrue(retired);
        (bytes32 name, bytes32 version, address verifying) = policy.domains(0, ID, account);
        assertEq(name, 0);
        assertEq(version, 0);
        assertEq(verifying, address(0));
        Message memory message = _grant(false);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message)), INVALID);
    }

    function testRootAtomicallyRevokesPolicyAndSigner() public {
        Message memory message = _grant(false);
        bytes memory signature = _signature(message);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, signature), MAGIC);
        address[] memory targets = new address[](2);
        targets[0] = account;
        targets[1] = account;
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(
            IKernelV4Modules.uninstallModule,
            (5, address(policy), abi.encode(bytes.concat(ID), abi.encodePacked(PERMISSION)))
        );
        calls[1] = abi.encodeCall(
            IKernelV4Modules.uninstallModule,
            (6, address(signer), abi.encode(bytes.concat(ID), abi.encodePacked(PERMISSION)))
        );
        PackedUserOperation memory op = _op(account, 0, "", _batch(targets, calls));
        op.signature = _two(
            BOB,
            1,
            CAROL,
            2,
            _proposal(address(validator), false, op, 0, keccak256(_mixedConfig(2))),
            _finalDigest(address(validator), false, _signingHash(op), 0, keccak256(_mixedConfig(2)))
        );
        _submit(op);
        bytes21 validationId = bytes21(abi.encodePacked(bytes1(0x02), PERMISSION));
        assertFalse(IKernelV4Modules(account).validationInfo(validationId).installed);
        (uint48 validUntil, uint8 count, bool retired) = policy.configuration(ID, account);
        assertEq(validUntil, 0);
        assertEq(count, 0);
        assertTrue(retired);
        (uint24 total, uint24 threshold,) = signer.weightedStorage(ID, account);
        assertEq(total, 0);
        assertEq(threshold, 0);
        vm.expectRevert(abi.encodeWithSelector(IKernelV4Modules.InvalidVid.selector, validationId));
        IWeightedMessageAccount(account).isValidSignature(message.hash, signature);
    }

    function testInstallRequiresFiniteExpiryAndOneToEightDomains() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        vm.startPrank(wallet);
        SignatureDomain[] memory domains = new SignatureDomain[](1);
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        policy.onInstall(bytes.concat(ID, abi.encode(uint48(0), domains)));
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        policy.onInstall(bytes.concat(ID, abi.encode(expiry, new SignatureDomain[](0))));
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        policy.onInstall(bytes.concat(ID, abi.encode(expiry, new SignatureDomain[](9))));
        SignatureDomain[] memory eight = new SignatureDomain[](8);
        vm.expectEmit(address(policy));
        emit DomainSignaturePolicy.ConfigurationInstalled(ID, wallet, expiry, eight);
        policy.onInstall(bytes.concat(ID, abi.encode(expiry, eight)));
        (uint48 validUntil, uint8 count, bool retired) = policy.configuration(ID, wallet);
        assertEq(validUntil, expiry);
        assertEq(count, 8);
        assertFalse(retired);
        vm.stopPrank();
    }

    function testRetiredIdCannotBeInstalledAgainButANewIdCan() public {
        SignatureDomain[] memory domains = new SignatureDomain[](1);
        domains[0] = SignatureDomain(keccak256("ERC-8128 Delegation"), keccak256("1"), VERIFIER);
        vm.startPrank(account);
        policy.onUninstall(bytes.concat(ID));
        vm.expectRevert(abi.encodeWithSelector(DomainSignaturePolicy.RetiredId.selector, ID, account));
        policy.onInstall(bytes.concat(ID, abi.encode(expiry, domains)));
        bytes32 renewal = bytes32(bytes4(0xa1100002));
        policy.onInstall(bytes.concat(renewal, abi.encode(expiry, domains)));
        vm.stopPrank();
        (uint48 validUntil,,) = policy.configuration(renewal, account);
        assertEq(validUntil, expiry);
    }

    /// @dev Two root approvals of the same sign-in owner permission, one spent: once the root
    ///      revokes the permission, the unspent approval no longer brings it back.
    function testRevokedPermissionStaysRevokedAgainstAnUnspentRootApproval() public {
        bytes4 permission = 0xa1100003;
        SignatureDomain[] memory domains = new SignatureDomain[](1);
        domains[0] = SignatureDomain(keccak256("ERC-8128 Delegation"), keccak256("1"), VERIFIER);
        KernelInstall[] memory grant = new KernelInstall[](2);
        grant[0] = _policyInstall(permission, address(policy), abi.encode(expiry, domains));
        grant[1] = _signerInstall(permission, address(signer), _config(CAROL, 2));
        uint256 first = IKernelV4Modules(account).nonce(7);
        uint256 second = IKernelV4Modules(account).nonce(8);
        bytes memory firstApproval = _grantApproval(first, grant);
        bytes memory secondApproval = _grantApproval(second, grant);
        vm.prank(address(0x51A9));
        IKernelV4Modules(account).installModule(false, first, grant, firstApproval);
        bytes21 validationId = bytes21(abi.encodePacked(bytes1(0x02), permission));
        assertTrue(IKernelV4Modules(account).validationInfo(validationId).installed);

        address[] memory targets = new address[](2);
        targets[0] = account;
        targets[1] = account;
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(
            IKernelV4Modules.uninstallModule,
            (5, address(policy), abi.encode(bytes.concat(bytes32(permission)), abi.encodePacked(permission)))
        );
        calls[1] = abi.encodeCall(
            IKernelV4Modules.uninstallModule,
            (6, address(signer), abi.encode(bytes.concat(bytes32(permission)), abi.encodePacked(permission)))
        );
        PackedUserOperation memory op = _op(account, 0, "", _batch(targets, calls));
        op.signature = _two(
            BOB,
            1,
            CAROL,
            2,
            _proposal(address(validator), false, op, 0, keccak256(_mixedConfig(2))),
            _finalDigest(address(validator), false, _signingHash(op), 0, keccak256(_mixedConfig(2)))
        );
        _submit(op);
        assertFalse(IKernelV4Modules(account).validationInfo(validationId).installed);

        vm.expectRevert(IKernelV4Modules.ModuleInstallFailed.selector);
        vm.prank(address(0x51A9));
        IKernelV4Modules(account).installModule(false, second, grant, secondApproval);
        assertFalse(IKernelV4Modules(account).validationInfo(validationId).installed);
        assertEq(IKernelV4Modules(account).nonce(8), second);
    }

    function testSignaturePreimageAndWebAuthnGrantSizes() public {
        Message memory message = _grant(false);
        emit log_named_uint("domain preimage bytes", message.preimage.length);
        emit log_named_uint("WebAuthn delegation ERC-1271 envelope bytes", _signature(message).length);
        assertEq(message.preimage.length, 128);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message)), MAGIC);
    }

    function _grant(bool replayable) private view returns (Message memory) {
        return _message(
            GRANT_TYPE,
            "Delegation",
            _contents(),
            keccak256("ERC-8128 Delegation"),
            keccak256("1"),
            VERIFIER,
            replayable
        );
    }

    function _contents() private view returns (bytes32) {
        bytes32[] memory scopes = new bytes32[](1);
        scopes[0] = keccak256("base");
        bytes32 audience = keccak256(
            abi.encode(
                keccak256("AudienceScope(string audience,string[] scopes)"),
                keccak256("https://example.test"),
                keccak256(abi.encodePacked(scopes))
            )
        );
        return keccak256(
            abi.encode(
                keccak256(GRANT_TYPE),
                keccak256(bytes(string.concat("eip155:", vm.toString(block.chainid), ":", vm.toString(account)))),
                keccak256("eip155:1:0x0000000000000000000000000000000000000001"),
                keccak256(abi.encodePacked(audience)),
                bytes32(uint256(1)),
                uint64(0),
                uint64(block.timestamp),
                uint64(expiry),
                uint32(60),
                uint32(0),
                keccak256(""),
                keccak256(""),
                bytes32(0)
            )
        );
    }

    function _message(
        bytes memory description,
        string memory contentsName,
        bytes32 contents,
        bytes32 name,
        bytes32 version,
        address verifying,
        bool replayable
    ) private view returns (Message memory message) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, name, version, block.chainid, verifying));
        bytes32 nestedType = keccak256(
            abi.encodePacked(
                "TypedDataSign(",
                contentsName,
                replayable
                    ? " contents,string name,string version,address verifyingContract,bytes32 salt)"
                    : " contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)",
                description
            )
        );
        bytes32 nested = replayable
            ? keccak256(abi.encode(nestedType, contents, keccak256("Kernel"), keccak256("0.4.0"), account, bytes32(0)))
            : keccak256(
                abi.encode(
                    nestedType, contents, keccak256("Kernel"), keccak256("0.4.0"), block.chainid, account, bytes32(0)
                )
            );
        message.hash = _typedDataHash(domain, contents);
        message.digest = _typedDataHash(domain, nested);
        message.preimage = abi.encode(uint256(0), nestedType, contents, replayable);
        message.trailer = abi.encodePacked(domain, contents, description, uint16(description.length));
    }

    // ==================== Grants within limits ====================

    address private constant DELEGATION_VERIFIER = 0x1414dC8A04a403aa24794e515d9b5F25ed83b44e;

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
        (bool ok, bytes memory result) = account.staticcall(
            abi.encodeCall(IWeightedMessageAccount.isValidSignature, (permit.hash, _signature(permit)))
        );
        assertTrue(!ok || abi.decode(result, (bytes4)) != MAGIC);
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
        emit log_named_uint("domain-only WebAuthn grant ERC-1271 envelope bytes", _signature(_grant(false)).length);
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

    /// @dev The grant's EIP-712 words, as the policy slot carries them.
    function _grantWords(DelegationVerifier.Delegation memory grant)
        private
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

    function _grantApproval(uint256 installNonce, KernelInstall[] memory grant) private view returns (bytes memory) {
        bytes32 message = _rootMessage(_installDigest(account, installNonce, grant), keccak256(_mixedConfig(2)));
        bytes memory alice = _approval(ALICE, 0, message);
        bytes memory bob = _approval(BOB, 1, message);
        return _owner(ALICE, 0) < _owner(BOB, 1) ? bytes.concat(alice, bob) : bytes.concat(bob, alice);
    }

    function _signature(Message memory message) private view returns (bytes memory) {
        return _signature(message, _one(BOB, 1, _permissionMessage(ID, message.digest, _configHash(BOB, 1))));
    }

    function _signature(Message memory message, bytes memory approvals) private pure returns (bytes memory) {
        bytes[] memory signatures = new bytes[](2);
        signatures[0] = message.preimage;
        signatures[1] = approvals;
        return abi.encodePacked(bytes1(0x02), PERMISSION, abi.encode(signatures), message.trailer);
    }
}
