// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DomainSignaturePolicy, SignatureDomain} from "../../src/policies/DomainSignaturePolicy.sol";
import {GrantAudiencePolicy} from "../../src/policies/GrantAudiencePolicy.sol";
import {DelegationVerifier} from "../../src/verification/DelegationVerifier.sol";
import {IKernelV4Modules} from "../AppGrant/AppGrantFixture.sol";
import {IWeightedMessageAccount} from "../WeightedOwners/WeightedOwnersKernel.t.sol";
import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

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
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(key, 0);
        owners[1] = _owner(BOB, 1);
        weights[0] = 1;
        weights[1] = 1;
        bytes memory config = abi.encode(owners, weights, uint24(2));
        vm.startPrank(account);
        signer.onUninstall(bytes.concat(ID));
        signer.onInstall(bytes.concat(ID, config));
        validator.onUninstall("");
        validator.onInstall(config);
        vm.stopPrank();

        Message memory ordinary = _grant(false);
        Message memory replayable = _grant(true);
        // Both modules were reinstalled above, so permission and root approvals sign at epoch 2.
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _permissionMessage(ID, replayable.digest, 2));
        address wrongSigner = ecrecover(_permissionMessage(ID, ordinary.digest, 2), v, r, s);
        assertTrue(wrongSigner != address(0) && wrongSigner != owners[0] && wrongSigner != owners[1]);

        for (uint256 i; i < 2; i++) {
            Message memory message = i == 0 ? ordinary : replayable;
            bytes32 permissionDigest = _permissionMessage(ID, message.digest, 2);
            bytes32 rootDigest = _rootMessage(message.digest, 2);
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
        signatures[1] = _one(BOB, 1, _permissionMessage(ID, digest, 1));
        assertEq(
            IWeightedMessageAccount(account)
                .isValidSignature(hash, abi.encodePacked(bytes1(0x02), PERMISSION, abi.encode(signatures))),
            INVALID
        );

        PackedUserOperation memory op =
            _op(account, _permissionNonce(PERMISSION, 0, false), "", _single(address(0xBEEF), 0, ""));
        signatures[1] = _one(BOB, 1, _finalDigest(address(signer), true, _signingHash(op), op.nonce, 1));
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
            _proposal(address(validator), false, op, 0, 1),
            _finalDigest(address(validator), false, _signingHash(op), 0, 1)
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
        SignatureDomain[] memory domains = new SignatureDomain[](1);
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        policy.onInstall(bytes.concat(ID, abi.encode(uint48(0), domains)));
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        policy.onInstall(bytes.concat(ID, abi.encode(expiry, new SignatureDomain[](0))));
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        policy.onInstall(bytes.concat(ID, abi.encode(expiry, new SignatureDomain[](9))));
        SignatureDomain[] memory eight = new SignatureDomain[](8);
        vm.expectEmit(address(policy));
        emit DomainSignaturePolicy.ConfigurationInstalled(ID, address(this), expiry, eight);
        policy.onInstall(bytes.concat(ID, abi.encode(expiry, eight)));
        (uint48 validUntil, uint8 count, bool retired) = policy.configuration(ID, address(this));
        assertEq(validUntil, expiry);
        assertEq(count, 8);
        assertFalse(retired);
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
            _proposal(address(validator), false, op, 0, 1),
            _finalDigest(address(validator), false, _signingHash(op), 0, 1)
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

    // ==================== Grants for chosen audiences ====================

    address private constant DELEGATION_VERIFIER = 0x1414dC8A04a403aa24794e515d9b5F25ed83b44e;

    function testGrantPolicySignsGrantsOnlyForItsAudiences() public {
        bytes32[] memory allowed = new bytes32[](2);
        allowed[0] = keccak256("https://shop.example");
        allowed[1] = keccak256("https://dashboard.example");
        _grantPolicyAccount(allowed);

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
        vm.warp(expiry + 1);
        assertEq(_isValidGrant(grant, grant, false), INVALID);
    }

    /// @dev The slot must carry the grant the owner signed: presenting an allowed grant for a signed
    ///      one that names another audience fails, and so does any message that isn't a grant.
    function testGrantPolicyChecksTheGrantThatWasSigned() public {
        bytes32[] memory allowed = new bytes32[](1);
        allowed[0] = keccak256("https://shop.example");
        _grantPolicyAccount(allowed);
        DelegationVerifier.Delegation memory presented = _audienceGrant("https://shop.example", "");
        DelegationVerifier.Delegation memory signed = _audienceGrant("https://other.example", "");
        assertEq(_isValidGrant(signed, presented, false), INVALID);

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

    function testGrantPolicyInstallsOneToEightAudiencesOnce() public {
        GrantAudiencePolicy grantPolicy = new GrantAudiencePolicy();
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        grantPolicy.onInstall(bytes.concat(ID, abi.encode(expiry, new bytes32[](0))));
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        grantPolicy.onInstall(bytes.concat(ID, abi.encode(expiry, new bytes32[](9))));
        bytes32[] memory allowed = new bytes32[](1);
        allowed[0] = keccak256("https://shop.example");
        vm.expectEmit(address(grantPolicy));
        emit GrantAudiencePolicy.AudiencesInstalled(ID, address(this), allowed);
        grantPolicy.onInstall(bytes.concat(ID, abi.encode(expiry, allowed)));
        (bytes32 name, bytes32 version, address verifying) = grantPolicy.domains(0, ID, address(this));
        assertEq(name, keccak256("ERC-8128 Delegation"));
        assertEq(version, keccak256("1"));
        assertEq(verifying, DELEGATION_VERIFIER);
        assertEq(grantPolicy.audiences(0, ID, address(this)), allowed[0]);

        grantPolicy.onUninstall(bytes.concat(ID));
        assertEq(grantPolicy.audienceCount(ID, address(this)), 0);
        assertEq(grantPolicy.audiences(0, ID, address(this)), bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(DomainSignaturePolicy.RetiredId.selector, ID, address(this)));
        grantPolicy.onInstall(bytes.concat(ID, abi.encode(expiry, allowed)));
    }

    function testGrantPolicySignatureSize() public {
        bytes32[] memory allowed = new bytes32[](1);
        allowed[0] = keccak256("https://shop.example");
        _grantPolicyAccount(allowed);
        DelegationVerifier.Delegation memory grant = _audienceGrant("https://shop.example", "");
        Message memory message = _message(
            GRANT_TYPE,
            "Delegation",
            DelegationVerifier(DELEGATION_VERIFIER).hashGrantStruct(grant),
            keccak256("ERC-8128 Delegation"),
            keccak256("1"),
            DELEGATION_VERIFIER,
            false
        );
        (, bytes32 nestedType,,) = abi.decode(message.preimage, (uint256, bytes32, bytes32, bool));
        message.preimage = abi.encode(nestedType, grant, false);
        bytes memory signature = _signature(message);
        emit log_named_uint("audience-limited WebAuthn grant ERC-1271 envelope bytes", signature.length);
        emit log_named_uint("domain-only WebAuthn grant ERC-1271 envelope bytes", _signature(_grant(false)).length);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, signature), MAGIC);
    }

    function _grantPolicyAccount(bytes32[] memory allowed) private {
        vm.etch(DELEGATION_VERIFIER, address(new DelegationVerifier()).code);
        GrantAudiencePolicy grantPolicy = new GrantAudiencePolicy();
        KernelInstall[] memory packages = new KernelInstall[](3);
        packages[0] = _rootInstall(address(validator), _mixedConfig(2));
        packages[1] = _policyInstall(PERMISSION, address(grantPolicy), abi.encode(expiry, allowed));
        packages[2] = _signerInstall(PERMISSION, address(signer), _config(BOB, 1));
        account = kernelFactory.deploy(packages, 1);
    }

    /// @dev A grant naming up to two audiences; an empty string leaves that one out.
    function _audienceGrant(string memory first, string memory second)
        private
        view
        returns (DelegationVerifier.Delegation memory grant)
    {
        uint256 count = bytes(first).length == 0 ? 0 : bytes(second).length == 0 ? 1 : 2;
        string[] memory scopes = new string[](1);
        scopes[0] = "erc8128:request";
        grant.audienceScopes = new DelegationVerifier.AudienceScope[](count);
        if (count > 0) grant.audienceScopes[0] = DelegationVerifier.AudienceScope(first, scopes);
        if (count > 1) grant.audienceScopes[1] = DelegationVerifier.AudienceScope(second, scopes);
        grant.issuer = string.concat("eip155:", vm.toString(block.chainid), ":", vm.toString(account));
        grant.delegate = "eip155:1:0x0000000000000000000000000000000000000001";
        grant.id = bytes32(uint256(1));
        grant.validAfter = uint64(block.timestamp);
        grant.validUntil = uint64(expiry);
        grant.maxRequestValiditySeconds = 60;
    }

    /// @dev The remembered owner signs `signed`; the policy slot presents `presented`.
    function _isValidGrant(
        DelegationVerifier.Delegation memory signed,
        DelegationVerifier.Delegation memory presented,
        bool replayable
    ) private view returns (bytes4) {
        Message memory message = _message(
            GRANT_TYPE,
            "Delegation",
            DelegationVerifier(DELEGATION_VERIFIER).hashGrantStruct(signed),
            keccak256("ERC-8128 Delegation"),
            keccak256("1"),
            DELEGATION_VERIFIER,
            replayable
        );
        (, bytes32 nestedType,,) = abi.decode(message.preimage, (uint256, bytes32, bytes32, bool));
        message.preimage = abi.encode(nestedType, presented, replayable);
        return IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message));
    }

    function _grantApproval(uint256 installNonce, KernelInstall[] memory grant) private view returns (bytes memory) {
        bytes32 message = _rootMessage(_installDigest(account, installNonce, grant), 1);
        bytes memory alice = _approval(ALICE, 0, message);
        bytes memory bob = _approval(BOB, 1, message);
        return _owner(ALICE, 0) < _owner(BOB, 1) ? bytes.concat(alice, bob) : bytes.concat(bob, alice);
    }

    function _signature(Message memory message) private view returns (bytes memory) {
        return _signature(message, _one(BOB, 1, _permissionMessage(ID, message.digest, 1)));
    }

    function _signature(Message memory message, bytes memory approvals) private pure returns (bytes memory) {
        bytes[] memory signatures = new bytes[](2);
        signatures[0] = message.preimage;
        signatures[1] = approvals;
        return abi.encodePacked(bytes1(0x02), PERMISSION, abi.encode(signatures), message.trailer);
    }
}
