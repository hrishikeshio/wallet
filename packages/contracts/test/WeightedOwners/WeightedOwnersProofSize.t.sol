// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Base64} from "solady/utils/Base64.sol";
import {LibZip} from "solady/utils/LibZip.sol";
import {Erc6492BootstrapFactory, KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {WeightedECDSASigner} from "../../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {
    CallPolicy,
    Permission,
    ParamRule,
    CallType
} from "../../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {ViemVerificationBytecode} from "../utils/ViemVerificationBytecode.sol";
import {WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";

/// @dev The largest sign-in proof a root grant carries: an undeployed account created with a
///      recovery method, its ERC-6492 wrapper holding the compressed creation, signing a grant
///      through ERC-7739 with the widest passkey assertion the SDK budget was measured with
///      (175 bytes of authenticator data, a 267-byte top origin, Chrome's padding member and
///      an unknown client member).
contract WeightedOwnersProofSizeTest is WeightedOwnersFixture {
    bytes private constant GRANT_TYPE =
        "Delegation(string issuer,string delegate,AudienceScope[] audienceScopes,bytes32 id,uint64 epoch,uint64 validAfter,uint64 validUntil,uint32 maxRequestValiditySeconds,uint32 remainingDelegations,string delegateProfile,string[] requiredComponents,bytes32 parentGrantHash)AudienceScope(string audience,string[] scopes)";
    bytes32 private constant ERC6492_MAGIC = 0x6492649264926492649264926492649264926492649264926492649264926492;
    /// @dev What a root grant reserves for its issuer's signature.
    uint256 private constant SIGNATURE_BUDGET = 4_096;

    KernelInstall[] private packages;
    Erc6492BootstrapFactory private bootstrap;
    address private account;

    function setUp() public {
        _deployKernelV4();
        _owners();
        bootstrap = new Erc6492BootstrapFactory();
        TimelockPolicy timelock = new TimelockPolicy();
        Permission[] memory rules = new Permission[](3);
        rules[0] = _allow(address(timelock), TimelockPolicy.createProposal.selector);
        rules[1] = _allow(address(validator), WeightedValidator.onUninstall.selector);
        rules[2] = _allow(address(validator), WeightedValidator.onInstall.selector);
        packages.push(_rootInstall(address(validator), _config(BOB, 1)));
        packages.push(_policyInstall(PERMISSION, address(new CallPolicy()), abi.encode(rules)));
        packages.push(
            _policyInstall(PERMISSION, address(timelock), abi.encode(uint48(3 days), uint48(30 days), address(0)))
        );
        packages.push(_signerInstall(PERMISSION, address(new WeightedECDSASigner()), _config(ALICE, 0)));
        account = _accountAddress(packages, 0);
    }

    function testUndeployedSignInProofWithRecoveryFitsTheBudget() public {
        bytes memory typical = _proof(_authenticatorData(), _clientDataTail());
        bytes memory widest = _proof(_widestAuthenticatorData(), _widestClientDataTail());
        emit log_named_uint("typical undeployed sign-in proof bytes", typical.length);
        emit log_named_uint("widest undeployed sign-in proof bytes", widest.length);
        assertLe(widest.length, SIGNATURE_BUDGET);
    }

    function testCompactPasskeyApprovalAgainstTheAbiAssertion() public {
        bytes32 digest = keccak256("approval");
        bytes memory compact = _passkeyApproval(BOB, digest, _widestAuthenticatorData(), _widestClientDataTail());
        bytes memory clientDataJSON = bytes.concat(
            '{"type":"webauthn.get","challenge":"',
            bytes(Base64.encode(abi.encodePacked(digest), true, true)),
            _widestClientDataTail()
        );
        (uint256 x, uint256 y) = vm.publicKeyP256(BOB);
        bytes memory abiAssertion =
            abi.encode(_widestAuthenticatorData(), string(clientDataJSON), uint256(1), uint256(1), uint256(1), false);
        // The same assertion as the vendored WebAuthn modules' ABI form, with the key alongside.
        uint256 abiForm = abi.encodePacked(uint8(1), x, y, abiAssertion).length;
        emit log_named_uint("widest compact passkey approval bytes", compact.length);
        emit log_named_uint("widest ABI passkey approval bytes", abiForm);
        assertLt(compact.length + 200, abiForm);
    }

    function testCreationCompressionChoice() public {
        bytes memory creation = abi.encodeCall(bootstrap.deploy, (packages, 0));
        uint256 zeroRuns = LibZip.cdCompress(creation).length;
        uint256 lz = LibZip.flzCompress(creation).length;
        emit log_named_uint("creation bytes", creation.length);
        emit log_named_uint("creation run-length compressed bytes", zeroRuns);
        emit log_named_uint("creation LZ compressed bytes", lz);
        // Run-length compression of zero bytes beats LZ on creation data, so the bootstrap
        // factory keeps its single expansion path.
        assertLe(zeroRuns, lz);
    }

    /// @dev The ERC-6492 wrapper a verifier receives, after checking it validates.
    function _proof(bytes memory authenticatorData, bytes memory tail) private returns (bytes memory wrapped) {
        (bytes32 hash, bytes32 digest, bytes memory trailer) = _grant();
        bytes memory signature =
            bytes.concat(hex"00", _passkeyApproval(BOB, _rootMessage(digest, 1), authenticatorData, tail), trailer);
        wrapped = bytes.concat(
            abi.encode(
                address(bootstrap), LibZip.cdCompress(abi.encodeCall(bootstrap.deploy, (packages, 0))), signature
            ),
            ERC6492_MAGIC
        );
        uint256 before = vm.snapshotState();
        bytes memory initCode =
            bytes.concat(ViemVerificationBytecode.ERC6492_SIGNATURE_VALIDATOR, abi.encode(account, hash, wrapped));
        address answer;
        assembly ("memory-safe") {
            answer := create(0, add(initCode, 0x20), mload(initCode))
        }
        assertTrue(answer != address(0) && answer.code.length == 1 && answer.code[0] == 0x01);
        vm.revertToState(before);
    }

    /// @dev A sign-in grant's hash, the ERC-7739 digest the root signs, and the trailer Kernel reads.
    function _grant() private view returns (bytes32 hash, bytes32 digest, bytes memory trailer) {
        bytes32 domain = keccak256(
            abi.encode(
                DOMAIN_TYPEHASH, keccak256("ERC-8128 Delegation"), keccak256("1"), block.chainid, address(0xD311)
            )
        );
        bytes32 contents = keccak256(abi.encode(keccak256(GRANT_TYPE), keccak256("sign in")));
        bytes32 nestedType = keccak256(
            abi.encodePacked(
                "TypedDataSign(Delegation contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)",
                GRANT_TYPE
            )
        );
        bytes32 nested = keccak256(
            abi.encode(
                nestedType, contents, keccak256("Kernel"), keccak256("0.4.0"), block.chainid, account, bytes32(0)
            )
        );
        hash = _typedDataHash(domain, contents);
        digest = _typedDataHash(domain, nested);
        trailer = abi.encodePacked(domain, contents, GRANT_TYPE, uint16(GRANT_TYPE.length));
    }

    function _widestAuthenticatorData() private pure returns (bytes memory) {
        bytes memory extensions = new bytes(175 - 37);
        for (uint256 i; i < extensions.length; i++) {
            extensions[i] = 0xab;
        }
        return abi.encodePacked(sha256("id.slice.so"), bytes1(0x05), bytes4(0), extensions);
    }

    function _widestClientDataTail() private pure returns (bytes memory) {
        bytes memory host = new bytes(267 - 8);
        for (uint256 i; i < host.length; i++) {
            host[i] = "a";
        }
        return bytes.concat(
            '","origin":"https://id.slice.so","crossOrigin":true,"topOrigin":"https://',
            host,
            '","other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex","unknownClientMember":"an-unknown-member-a-client-may-add"}'
        );
    }

    function _allow(address target, bytes4 selector) private pure returns (Permission memory) {
        return Permission(CallType.wrap(0), target, selector, 0, new ParamRule[](0));
    }
}
