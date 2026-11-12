// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Base64} from "solady/utils/Base64.sol";
import {LibString} from "solady/utils/LibString.sol";
import {DelegationVerifier} from "../../src/verification/DelegationVerifier.sol";
import {DeployDelegationVerifierScript} from "../../script/DeployDelegationVerifier.s.sol";
import {Mock1271} from "../AuthorizationRevocationRegistry/Mock1271.sol";

contract CounterfactualFactory {
    function deploy(bytes32 digest, bytes calldata signature) external returns (address account) {
        Mock1271 wallet = new Mock1271{salt: bytes32(0)}();
        wallet.configure(digest, signature, true);
        return address(wallet);
    }

    function predicted() external view returns (address) {
        return address(
            uint160(
                uint256(
                    keccak256(
                        abi.encodePacked(hex"ff", address(this), bytes32(0), keccak256(type(Mock1271).creationCode))
                    )
                )
            )
        );
    }
}

contract SpoofingFactory {
    error ProofResult(bool valid);

    function deploy() external pure {
        revert ProofResult(true);
    }
}

contract DelegationVerifierTest is Test {
    DelegationVerifier verifier;
    address constant PINNED = 0x1414dC8A04a403aa24794e515d9b5F25ed83b44e;
    bytes32 constant CREATION_CODE_HASH = 0x3818217dd613e7cf5e06610f235b42d4fb0f3c25620838ca8fbbe6ee2c06c96c;
    bytes32 constant RUNTIME_CODE_HASH = 0x38029aa988e61d6481d38247260be946e1b969170fdb3f3a5fb78d4d9d2d220e;
    // Computed independently by the TypeScript SDK (viem EIP-712) for grant(vm.addr(2)).
    bytes32 constant STRUCT_HASH_G0 = 0xd60bfb138406e0673d769f70717e5f12f73d5997ec7306c3979096278d671719;
    bytes32 constant DIGEST_G0 = 0xbfc6a0fa843eaddb4413f6bddf428811e0436fa9bfd7a34d44d85b2407a63768;
    bytes32 constant STRUCT_HASH_EMPTY_ENTRY = 0xe5fd3c3678ae87995e1df719b5d8b17cdb0f6596704ee314558705be4f57f455;
    // Further g0 mutations from the ERC-8395 test vectors, also pinned by the TypeScript SDK.
    bytes32 constant STRUCT_HASH_THREE_ENTRIES = 0x018de96d287fb69bceb36af5e036cc26f2197c2b0fb08729d1b60ec83decdbfa;
    bytes32 constant STRUCT_HASH_ROTATED_ENTRIES = 0xd162b8a7771411c2812611962927b6470a4a26af0c74f0e64d76daf79a25e040;
    bytes32 constant STRUCT_HASH_SWAPPED_TOKENS = 0xc79f17170275bafc31451dc93291afc0af37e4d3d2e61eb7bd35206e2c318c4e;
    bytes32 constant STRUCT_HASH_EMPTY_STRINGS = 0x29468a4e4bfbf28cf19a524ccf2da4b7d915ab20d591ae346c8cea01d392c53d;
    bytes32 constant STRUCT_HASH_NO_COMPONENTS = 0x0b25fa16ad2d962b3e5f818ca0363dc37efa40697336c51dfbab7346a2454c37;
    bytes32 constant SUFFIX = 0x6492649264926492649264926492649264926492649264926492649264926492;

    function setUp() public {
        vm.chainId(1);
        vm.etch(PINNED, type(DelegationVerifier).runtimeCode);
        verifier = DelegationVerifier(PINNED);
    }

    function grant(address issuer) internal view returns (DelegationVerifier.Delegation memory g) {
        g.issuer = string.concat("eip155:", LibString.toString(block.chainid), ":", LibString.toHexString(issuer));
        g.delegate = "eip155:1:0x6813eb9362372eef6200f3b1dbc3f819671cba69";
        g.audienceScopes = new DelegationVerifier.AudienceScope[](2);
        g.audienceScopes[0] = entry("https://api.example", 2);
        g.audienceScopes[0].scopes[0] = "resource:read";
        g.audienceScopes[0].scopes[1] = "resource:write";
        g.audienceScopes[1] = entry("https://backup.example", 1);
        g.audienceScopes[1].scopes[0] = "resource:read";
        g.id = bytes32(uint256(type(uint256).max / 15));
        g.epoch = 7;
        g.validAfter = 1699999000;
        g.validUntil = 1700003600;
        g.maxRequestValiditySeconds = 60;
        g.remainingDelegations = 2;
        g.delegateProfile = "erc8128-eoa";
        g.requiredComponents = new string[](1);
        g.requiredComponents[0] = "@authority";
    }

    function entry(string memory audience, uint256 tokens)
        internal
        pure
        returns (DelegationVerifier.AudienceScope memory e)
    {
        e.audience = audience;
        e.scopes = new string[](tokens);
    }

    function sign(DelegationVerifier.Delegation memory g) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(2, verifier.hashGrant(g));
        return abi.encodePacked(r, s, v);
    }

    function testPinnedDeploymentAndChainInvariantCode() public {
        DeployDelegationVerifierScript deployer = new DeployDelegationVerifierScript();
        assertEq(deployer.computeAddress(), PINNED);
        assertEq(keccak256(type(DelegationVerifier).creationCode), CREATION_CODE_HASH);
        assertEq(PINNED.codehash, RUNTIME_CODE_HASH);
        bytes32 domain = verifier.domainSeparator();
        vm.chainId(31337);
        assertEq(deployer.computeAddress(), PINNED);
        assertNotEq(verifier.domainSeparator(), domain);
        DelegationVerifier another = new DelegationVerifier();
        assertEq(address(another).codehash, PINNED.codehash);
    }

    function testIndependentTypescriptVector() public view {
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_G0);
        assertEq(verifier.hashGrant(g), DIGEST_G0);
        assertEq(verifier.proofMessage(g).length, 66);
        // An Audience entry without tokens hashes its empty array as keccak256("").
        g.audienceScopes[1].scopes = new string[](0);
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_EMPTY_ENTRY);
    }

    function testIndependentEntryOrderAndEmptyValueVectors() public view {
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        DelegationVerifier.AudienceScope[] memory three = new DelegationVerifier.AudienceScope[](3);
        three[0] = g.audienceScopes[0];
        three[1] = g.audienceScopes[1];
        three[2] = entry("https://third.example", 0);
        g.audienceScopes = three;
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_THREE_ENTRIES);

        // Entry order is signed: the same three entries rotated hash differently.
        DelegationVerifier.AudienceScope[] memory rotated = new DelegationVerifier.AudienceScope[](3);
        (rotated[0], rotated[1], rotated[2]) = (three[2], three[0], three[1]);
        g.audienceScopes = rotated;
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_ROTATED_ENTRIES);

        // Token order within an entry is signed as well.
        g = grant(vm.addr(2));
        string[] memory tokens = g.audienceScopes[0].scopes;
        (tokens[0], tokens[1]) = (tokens[1], tokens[0]);
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_SWAPPED_TOKENS);

        // An empty string is one keccak256("") element, unlike an empty array.
        g = grant(vm.addr(2));
        DelegationVerifier.AudienceScope[] memory blank = new DelegationVerifier.AudienceScope[](1);
        blank[0] = entry("", 1);
        blank[0].scopes[0] = "";
        g.audienceScopes = blank;
        g.requiredComponents[0] = "";
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_EMPTY_STRINGS);

        g = grant(vm.addr(2));
        g.requiredComponents = new string[](0);
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_NO_COMPONENTS);
    }

    function testTypeHashesEncodeTheNestedAudienceScopeType() public view {
        assertEq(
            verifier.DELEGATION_TYPEHASH(),
            keccak256(
                "Delegation(string issuer,string delegate,AudienceScope[] audienceScopes,bytes32 id,uint64 epoch,uint64 validAfter,uint64 validUntil,uint32 maxRequestValiditySeconds,uint32 remainingDelegations,string delegateProfile,string[] requiredComponents,bytes32 parentGrantHash)AudienceScope(string audience,string[] scopes)"
            )
        );
        assertEq(verifier.AUDIENCE_SCOPE_TYPEHASH(), keccak256("AudienceScope(string audience,string[] scopes)"));
    }

    function testDeploymentRejectsDifferentRuntimeAtPinnedAddress() public {
        DeployDelegationVerifierScript deployer = new DeployDelegationVerifierScript();
        vm.etch(PINNED, hex"60006000fd");
        vm.expectRevert("Unexpected verifier code");
        deployer.run();
    }

    function testRejectsNonCanonicalEoaAndOtherVerifierDomain() public {
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(2, verifier.hashGrant(g));
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        assertFalse(
            verifier.verifyEthereumGrant(
                g, vm.addr(2), abi.encodePacked(r, bytes32(n - uint256(s)), uint8(v == 27 ? 28 : 27)), false
            )
        );
        assertFalse(verifier.verifyEthereumGrant(g, vm.addr(2), abi.encodePacked(r, s, uint8(v - 27)), false));
        assertFalse(verifier.verifyEthereumGrant(g, vm.addr(2), abi.encodePacked(r, s), false));
        DelegationVerifier other = new DelegationVerifier();
        assertFalse(other.verifyEthereumGrant(g, vm.addr(2), abi.encodePacked(r, s, v), false));
    }

    function testEoaAndEverySignedFieldBound() public {
        DelegationVerifier.Delegation memory original = grant(vm.addr(2));
        bytes memory signature = sign(original);
        assertTrue(verifier.verifyEthereumGrant(original, vm.addr(2), signature, false));
        assertTrue(verifier.verifyEthereumGrant(original, vm.addr(2), signature, true));
        for (uint256 i; i < 16; ++i) {
            DelegationVerifier.Delegation memory g = grant(vm.addr(2));
            if (i == 0) g.issuer = "eip155:10:0x2b5ad5c4795c026514f8317c7a215e218dccd6cf";
            if (i == 1) g.delegate = "different";
            if (i == 2) g.audienceScopes[0].audience = "https://evil.example";
            if (i == 3) g.id = bytes32(uint256(2));
            if (i == 4) ++g.epoch;
            if (i == 5) ++g.validAfter;
            if (i == 6) ++g.validUntil;
            if (i == 7) ++g.maxRequestValiditySeconds;
            if (i == 8) ++g.remainingDelegations;
            if (i == 9) g.delegateProfile = "erc8128";
            if (i == 10) g.requiredComponents[0] = "@method";
            if (i == 11) g.audienceScopes[1].scopes[0] = "resource:write";
            if (i == 12) g.parentGrantHash = bytes32(uint256(1));
            // Each token is bound to its Audience and position, and every entry is signed.
            if (i == 13) {
                (g.audienceScopes[0], g.audienceScopes[1]) = (g.audienceScopes[1], g.audienceScopes[0]);
            }
            if (i == 14) g.audienceScopes[1].scopes = new string[](0);
            if (i == 15) {
                DelegationVerifier.AudienceScope[] memory first = new DelegationVerifier.AudienceScope[](1);
                first[0] = g.audienceScopes[0];
                g.audienceScopes = first;
            }
            assertFalse(verifier.verifyEthereumGrant(g, vm.addr(2), signature, false));
        }
        assertFalse(verifier.verifyEthereumGrant(original, vm.addr(3), signature, false));
        assertFalse(verifier.verifyEthereumGrant(original, vm.addr(2), hex"00", false));
        vm.chainId(10);
        assertFalse(verifier.verifyEthereumGrant(original, vm.addr(2), signature, false));
    }

    function testContractAndStrictEoaProfiles() public {
        Mock1271 account = new Mock1271();
        DelegationVerifier.Delegation memory g = grant(address(account));
        account.configure(verifier.hashGrant(g), hex"1234", true);
        assertTrue(verifier.verifyEthereumGrant(g, address(account), hex"1234", false));
        assertFalse(verifier.verifyEthereumGrant(g, address(account), hex"1234", true));
        account.configure(bytes32(0), hex"1234", true);
        assertFalse(verifier.verifyEthereumGrant(g, address(account), hex"1234", false));
        g = grant(vm.addr(2));
        bytes memory signature = sign(g);
        vm.etch(vm.addr(2), type(Mock1271).runtimeCode);
        assertTrue(verifier.verifyEthereumGrant(g, vm.addr(2), signature, true));
        assertFalse(verifier.verifyEthereumGrant(g, vm.addr(2), signature, false));
    }

    function testCounterfactualLeavesNoDeployment() public {
        CounterfactualFactory factory = new CounterfactualFactory();
        address account = factory.predicted();
        DelegationVerifier.Delegation memory g = grant(account);
        bytes memory wrapper = abi.encodePacked(
            abi.encode(address(factory), abi.encodeCall(factory.deploy, (verifier.hashGrant(g), hex"1234")), hex"1234"),
            SUFFIX
        );
        assertTrue(verifier.verifyEthereumGrant(g, account, wrapper, false));
        assertEq(account.code.length, 0);
        assertTrue(verifier.verifyEthereumGrant(g, account, wrapper, false));
        assertEq(account.code.length, 0);
        assertFalse(verifier.verifyEthereumGrant(g, account, wrapper, true));
        vm.expectRevert(DelegationVerifier.OnlySelf.selector);
        verifier.checkCounterfactual(account, bytes32(0), wrapper);
    }

    function testCounterfactualCannotSpoofSuccessfulResult() public {
        SpoofingFactory factory = new SpoofingFactory();
        DelegationVerifier.Delegation memory g = grant(address(0x1234));
        bytes memory wrapper =
            abi.encodePacked(abi.encode(address(factory), abi.encodeCall(factory.deploy, ()), hex""), SUFFIX);
        assertFalse(verifier.verifyEthereumGrant(g, address(0x1234), wrapper, false));
        assertFalse(verifier.verifyEthereumGrant(g, address(0x1234), abi.encodePacked(SUFFIX), false));
    }

    function testP256SignsSha256OfBAndBindsIssuerKey() public view {
        (uint256 x, uint256 y) = vm.publicKeyP256(6);
        bytes memory jwk = abi.encodePacked(
            '{"crv":"P-256","kty":"EC","x":"',
            Base64.encode(abi.encodePacked(x), true, true),
            '","y":"',
            Base64.encode(abi.encodePacked(y), true, true),
            '"}'
        );
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        g.issuer = string.concat(
            "urn:ietf:params:oauth:jwk-thumbprint:sha-256:", Base64.encode(abi.encodePacked(sha256(jwk)), true, true)
        );
        (bytes32 r, bytes32 s) = vm.signP256(6, sha256(verifier.proofMessage(g)));
        assertTrue(verifier.verifyP256Grant(g, bytes32(x), bytes32(y), abi.encodePacked(r, s)));
        uint256 n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
        assertTrue(verifier.verifyP256Grant(g, bytes32(x), bytes32(y), abi.encodePacked(r, bytes32(n - uint256(s)))));
        assertFalse(verifier.verifyP256Grant(g, bytes32(x + 1), bytes32(y), abi.encodePacked(r, s)));
        (r, s) = vm.signP256(6, verifier.hashGrant(g));
        assertFalse(verifier.verifyP256Grant(g, bytes32(x), bytes32(y), abi.encodePacked(r, s)));
    }
}
