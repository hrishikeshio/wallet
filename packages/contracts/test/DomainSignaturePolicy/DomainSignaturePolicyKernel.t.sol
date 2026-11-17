// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {IModule} from "../../src/kernel-7579-plugins/src/interfaces/IERC7579Modules.sol";
import {DomainSignaturePolicy, SignatureDomain} from "../../src/policies/DomainSignaturePolicy.sol";
import {IKernelV4Modules} from "../AppGrant/AppGrantFixture.sol";
import {GrantWords} from "../GrantSignaturePolicy/GrantWords.sol";
import {IWeightedMessageAccount} from "../WeightedOwners/WeightedOwnersFixture.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";
import {SignedMessageFixture} from "./SignedMessageFixture.sol";

/// @dev DomainSignaturePolicy and a one-owner WeightedSigner as an account's permission, on Kernel v4
///      under a three-owner root. GrantSignaturePolicy's Kernel compositions are in
///      GrantSignaturePolicyKernel.t.sol.
contract DomainSignaturePolicyKernelTest is SignedMessageFixture, GrantWords {
    address private constant VERIFIER = address(0xD311);
    DomainSignaturePolicy private policy;
    uint48 private expiry;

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

    /// @dev A slot that isn't exactly abi.encode(uint256, bytes32, bytes32, bool) fails the ERC-1271
    ///      check like a wrong signature instead of reverting it.
    function testMalformedSlotsSoftFail() public {
        Message memory message = _grant(false);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message)), MAGIC);
        (uint256 index, bytes32 nestedType, bytes32 contents,) =
            abi.decode(message.preimage, (uint256, bytes32, bytes32, bool));
        bytes[4] memory slots;
        slots[0] = "";
        slots[1] = abi.encodePacked(message.preimage, bytes32(0)); // a trailing word
        slots[2] = abi.encode(index, nestedType, contents, uint256(2)); // bool word 2
        slots[3] = abi.encode(index, nestedType, contents, type(uint256).max);
        for (uint256 i; i < slots.length; i++) {
            message.preimage = slots[i];
            assertEq(
                IWeightedMessageAccount(account).isValidSignature(message.hash, _signature(message)),
                INVALID,
                vm.toString(i)
            );
        }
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

    function testAnIdInstallsOnceAndUninstallsOnlyWhileLive() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        SignatureDomain[] memory domains = new SignatureDomain[](1);
        domains[0] = SignatureDomain(keccak256("ERC-8128 Delegation"), keccak256("1"), VERIFIER);
        bytes memory install = bytes.concat(ID, abi.encode(expiry, domains));
        vm.startPrank(wallet);
        vm.expectRevert(abi.encodeWithSelector(IModule.NotInitialized.selector, wallet));
        policy.onUninstall(bytes.concat(ID));
        policy.onInstall(install);
        vm.expectRevert(abi.encodeWithSelector(IModule.AlreadyInitialized.selector, wallet));
        policy.onInstall(install);
        policy.onUninstall(bytes.concat(ID));
        vm.expectRevert(abi.encodeWithSelector(IModule.NotInitialized.selector, wallet));
        policy.onUninstall(bytes.concat(ID));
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
        assertEq(_signature(message).length, 897);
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

    function _grantApproval(uint256 installNonce, KernelInstall[] memory grant) private view returns (bytes memory) {
        bytes32 message = _rootMessage(_installDigest(account, installNonce, grant), keccak256(_mixedConfig(2)));
        bytes memory alice = _approval(ALICE, 0, message);
        bytes memory bob = _approval(BOB, 1, message);
        return _owner(ALICE, 0) < _owner(BOB, 1) ? bytes.concat(alice, bob) : bytes.concat(bob, alice);
    }
}
