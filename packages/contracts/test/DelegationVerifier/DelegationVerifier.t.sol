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
    address constant PINNED = 0x977fb719008a0f1194Dd74ABC8dcD72AD0Ea4f16;
    bytes32 constant CREATION_CODE_HASH = 0x4730ede211adbc226df3bbd38e91abb22f40aa3c7f70cab41e758ee8ca24a97f;
    bytes32 constant RUNTIME_CODE_HASH = 0xee37f2af66e3fa9c710992b451b4ae8f907d27c0022d4ca5f09dc5bede35dd17;
    // Computed independently by the TypeScript SDK (viem EIP-712) for grant(vm.addr(2)).
    bytes32 constant STRUCT_HASH_G0 = 0xf0d6cbe894222e9e0eca4a7a3ad0ba3dbe6bdf6ee96adb4d9f2bbbf7c69512fd;
    bytes32 constant DIGEST_G0 = 0xc0f5891552ee5ec8c223728ecfeccc709640745a5c949c9d3882db63adb12a08;
    // The same grant signed for signing chain 8453, as an EOA on Base signs it.
    bytes32 constant DIGEST_G0_SIGNING_CHAIN_8453 = 0xe1d79bcfdb115c353be69a88a6d486c9242661e3821a7057836627c8a63ee9ad;
    bytes32 constant STRUCT_HASH_EMPTY_ENTRY = 0x408df08af0f23c454f4e97922778ddbf69a66aea1942de83c77747192280b195;
    // Further g0 mutations from the ERC-8395 test vectors, also pinned by the TypeScript SDK.
    bytes32 constant STRUCT_HASH_THREE_ENTRIES = 0x664fc8f999bbfcc92afaf96d87544357e5998cf8008898705902c6a60d6c9c79;
    bytes32 constant STRUCT_HASH_ROTATED_ENTRIES = 0xb5ff47125c34766915b13fbc64a53bee13f793804113aeb0914c5e73914c95a9;
    bytes32 constant STRUCT_HASH_SWAPPED_TOKENS = 0x8783f3521663d493eaf15c33f442f95863b604a2c33db083237b73608953937d;
    bytes32 constant STRUCT_HASH_EMPTY_STRINGS = 0xcf468d988194435eb9661b71a8fe50346ef80958d2e21d84a77785be8d7974a9;
    bytes32 constant STRUCT_HASH_NO_COMPONENTS = 0x62153881ad68a203c302db25a16f54df664f2b970b10ac374fcc53f482a5ceb5;
    bytes32 constant SUFFIX = 0x6492649264926492649264926492649264926492649264926492649264926492;

    function setUp() public {
        vm.chainId(1);
        vm.etch(PINNED, type(DelegationVerifier).runtimeCode);
        verifier = DelegationVerifier(PINNED);
    }

    function grant(address issuer) internal view returns (DelegationVerifier.Delegation memory g) {
        g.issuer = string.concat("eip155:", LibString.toString(block.chainid), ":", LibString.toHexString(issuer));
        g.delegate = "eip155:1:0x6813eb9362372eef6200f3b1dbc3f819671cba69";
        g.audiencePermissions = new DelegationVerifier.AudiencePermission[](2);
        g.audiencePermissions[0] = entry("https://api.example", 2);
        g.audiencePermissions[0].permissions[0] = "resource:read";
        g.audiencePermissions[0].permissions[1] = "resource:write";
        g.audiencePermissions[1] = entry("https://backup.example", 1);
        g.audiencePermissions[1].permissions[0] = "resource:read";
        g.id = bytes32(uint256(type(uint256).max / 15));
        g.epoch = 7;
        g.validAfter = 1699999000;
        g.validUntil = 1700003600;
        g.maxRequestValiditySeconds = 60;
        g.remainingDelegations = 2;
        g.delegateProfile = "erc8128-eoa";
        g.requireNonReplayable = true;
        g.requiredComponents = new string[](1);
        g.requiredComponents[0] = "@authority";
    }

    function entry(string memory audience, uint256 tokens)
        internal
        pure
        returns (DelegationVerifier.AudiencePermission memory e)
    {
        e.audience = audience;
        e.permissions = new string[](tokens);
    }

    function sign(DelegationVerifier.Delegation memory g) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(2, verifier.hashGrant(g, 0));
        return abi.encodePacked(r, s, v);
    }

    function testPinnedDeploymentAndChainInvariantCode() public {
        DeployDelegationVerifierScript deployer = new DeployDelegationVerifierScript();
        assertEq(deployer.computeAddress(), PINNED);
        assertEq(keccak256(type(DelegationVerifier).creationCode), CREATION_CODE_HASH);
        assertEq(PINNED.codehash, RUNTIME_CODE_HASH);
        bytes32 domain = verifier.domainSeparator(0);
        vm.chainId(31337);
        assertEq(deployer.computeAddress(), PINNED);
        assertNotEq(verifier.domainSeparator(0), domain);
        DelegationVerifier another = new DelegationVerifier();
        assertEq(address(another).codehash, PINNED.codehash);
    }

    function testIndependentTypescriptVector() public view {
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_G0);
        assertEq(verifier.hashGrant(g, 0), DIGEST_G0);
        assertEq(verifier.proofMessage(g, 0).length, 66);
        // An Audience entry without tokens hashes its empty array as keccak256("").
        g.audiencePermissions[1].permissions = new string[](0);
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_EMPTY_ENTRY);
    }

    function testSigningChainIdSelectsOnlyTheDomain() public {
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        assertEq(verifier.domainSeparator(block.chainid), verifier.domainSeparator(0));
        assertEq(verifier.hashGrant(g, 1), DIGEST_G0);
        assertEq(verifier.hashGrant(g, 8453), DIGEST_G0_SIGNING_CHAIN_8453);
        assertEq(verifier.proofMessage(g, 8453).length, 66);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(2, DIGEST_G0_SIGNING_CHAIN_8453);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertTrue(verifier.verifyEthereumGrant(g, 8453, vm.addr(2), signature, false));
        assertTrue(verifier.verifyEthereumGrant(g, 8453, vm.addr(2), signature, true));
        // The signing chain ID is signed through the domain.
        assertFalse(verifier.verifyEthereumGrant(g, 0, vm.addr(2), signature, false));
        assertFalse(verifier.verifyEthereumGrant(g, 10, vm.addr(2), signature, false));
        // It carries no authority: the issuer still names this chain.
        g.issuer = "eip155:8453:0x2b5ad5c4795c026514f8317c7a215e218dccd6cf";
        assertFalse(verifier.verifyEthereumGrant(g, 8453, vm.addr(2), signature, false));
        vm.chainId(8453);
        assertFalse(verifier.verifyEthereumGrant(grant(vm.addr(2)), 8453, vm.addr(2), signature, false));
    }

    function testSigningChainIdForContractAndP256Issuers() public {
        Mock1271 account = new Mock1271();
        DelegationVerifier.Delegation memory g = grant(address(account));
        account.configure(verifier.hashGrant(g, 8453), hex"1234", true);
        assertTrue(verifier.verifyEthereumGrant(g, 8453, address(account), hex"1234", false));
        assertFalse(verifier.verifyEthereumGrant(g, 0, address(account), hex"1234", false));

        (uint256 x, uint256 y) = vm.publicKeyP256(6);
        bytes memory jwk = abi.encodePacked(
            '{"crv":"P-256","kty":"EC","x":"',
            Base64.encode(abi.encodePacked(x), true, true),
            '","y":"',
            Base64.encode(abi.encodePacked(y), true, true),
            '"}'
        );
        g = grant(vm.addr(2));
        g.issuer = string.concat(
            "urn:ietf:params:oauth:jwk-thumbprint:sha-256:", Base64.encode(abi.encodePacked(sha256(jwk)), true, true)
        );
        (bytes32 r, bytes32 s) = vm.signP256(6, sha256(verifier.proofMessage(g, 8453)));
        assertTrue(verifier.verifyP256Grant(g, 8453, bytes32(x), bytes32(y), abi.encodePacked(r, s)));
        assertFalse(verifier.verifyP256Grant(g, 0, bytes32(x), bytes32(y), abi.encodePacked(r, s)));
    }

    function testEip712DomainIsTheDefaultDomain() public {
        (bytes1 fields, string memory name, string memory version, uint256 chainId, address verifyingContract,,) =
            verifier.eip712Domain();
        assertEq(fields, bytes1(0x0f));
        assertEq(name, "ERC-8128 Delegation");
        assertEq(version, "1");
        assertEq(chainId, 1);
        assertEq(verifyingContract, PINNED);
        vm.chainId(8453);
        (,,, chainId,,,) = verifier.eip712Domain();
        assertEq(chainId, 8453);
    }

    function testIndependentEntryOrderAndEmptyValueVectors() public view {
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        DelegationVerifier.AudiencePermission[] memory three = new DelegationVerifier.AudiencePermission[](3);
        three[0] = g.audiencePermissions[0];
        three[1] = g.audiencePermissions[1];
        three[2] = entry("https://third.example", 0);
        g.audiencePermissions = three;
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_THREE_ENTRIES);

        // Entry order is signed: the same three entries rotated hash differently.
        DelegationVerifier.AudiencePermission[] memory rotated = new DelegationVerifier.AudiencePermission[](3);
        (rotated[0], rotated[1], rotated[2]) = (three[2], three[0], three[1]);
        g.audiencePermissions = rotated;
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_ROTATED_ENTRIES);

        // Token order within an entry is signed as well.
        g = grant(vm.addr(2));
        string[] memory tokens = g.audiencePermissions[0].permissions;
        (tokens[0], tokens[1]) = (tokens[1], tokens[0]);
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_SWAPPED_TOKENS);

        // An empty string is one keccak256("") element, unlike an empty array.
        g = grant(vm.addr(2));
        DelegationVerifier.AudiencePermission[] memory blank = new DelegationVerifier.AudiencePermission[](1);
        blank[0] = entry("", 1);
        blank[0].permissions[0] = "";
        g.audiencePermissions = blank;
        g.requiredComponents[0] = "";
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_EMPTY_STRINGS);

        g = grant(vm.addr(2));
        g.requiredComponents = new string[](0);
        assertEq(verifier.hashGrantStruct(g), STRUCT_HASH_NO_COMPONENTS);
    }

    function testTypeHashesEncodeTheNestedAudiencePermissionType() public view {
        assertEq(
            verifier.DELEGATION_TYPEHASH(),
            keccak256(
                "Delegation(string issuer,string delegate,AudiencePermission[] audiencePermissions,bytes32 id,uint64 epoch,uint64 validAfter,uint64 validUntil,uint32 maxRequestValiditySeconds,uint32 remainingDelegations,string delegateProfile,bool requireNonReplayable,string[] requiredComponents,bytes32 parentGrantHash)AudiencePermission(string audience,string[] permissions)"
            )
        );
        assertEq(
            verifier.AUDIENCE_PERMISSION_TYPEHASH(),
            keccak256("AudiencePermission(string audience,string[] permissions)")
        );
    }

    function testDeploymentRejectsDifferentRuntimeAtPinnedAddress() public {
        DeployDelegationVerifierScript deployer = new DeployDelegationVerifierScript();
        vm.etch(PINNED, hex"60006000fd");
        vm.expectRevert("Unexpected verifier code");
        deployer.run();
    }

    function testRejectsNonCanonicalEoaAndOtherVerifierDomain() public {
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(2, verifier.hashGrant(g, 0));
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        assertFalse(
            verifier.verifyEthereumGrant(
                g, 0, vm.addr(2), abi.encodePacked(r, bytes32(n - uint256(s)), uint8(v == 27 ? 28 : 27)), false
            )
        );
        assertFalse(verifier.verifyEthereumGrant(g, 0, vm.addr(2), abi.encodePacked(r, s, uint8(v - 27)), false));
        assertFalse(verifier.verifyEthereumGrant(g, 0, vm.addr(2), abi.encodePacked(r, s), false));
        DelegationVerifier other = new DelegationVerifier();
        assertFalse(other.verifyEthereumGrant(g, 0, vm.addr(2), abi.encodePacked(r, s, v), false));
    }

    function testEoaAndEverySignedFieldBound() public {
        DelegationVerifier.Delegation memory original = grant(vm.addr(2));
        bytes memory signature = sign(original);
        assertTrue(verifier.verifyEthereumGrant(original, 0, vm.addr(2), signature, false));
        assertTrue(verifier.verifyEthereumGrant(original, 0, vm.addr(2), signature, true));
        for (uint256 i; i < 17; ++i) {
            DelegationVerifier.Delegation memory g = grant(vm.addr(2));
            if (i == 0) g.issuer = "eip155:10:0x2b5ad5c4795c026514f8317c7a215e218dccd6cf";
            if (i == 1) g.delegate = "different";
            if (i == 2) g.audiencePermissions[0].audience = "https://evil.example";
            if (i == 3) g.id = bytes32(uint256(2));
            if (i == 4) ++g.epoch;
            if (i == 5) ++g.validAfter;
            if (i == 6) ++g.validUntil;
            if (i == 7) ++g.maxRequestValiditySeconds;
            if (i == 8) ++g.remainingDelegations;
            if (i == 9) g.delegateProfile = "erc8128";
            if (i == 10) g.requireNonReplayable = false;
            if (i == 11) g.requiredComponents[0] = "@method";
            if (i == 12) g.audiencePermissions[1].permissions[0] = "resource:write";
            if (i == 13) g.parentGrantHash = bytes32(uint256(1));
            // Each token is bound to its Audience and position, and every entry is signed.
            if (i == 14) {
                (g.audiencePermissions[0], g.audiencePermissions[1]) =
                (g.audiencePermissions[1], g.audiencePermissions[0]);
            }
            if (i == 15) g.audiencePermissions[1].permissions = new string[](0);
            if (i == 16) {
                DelegationVerifier.AudiencePermission[] memory first = new DelegationVerifier.AudiencePermission[](1);
                first[0] = g.audiencePermissions[0];
                g.audiencePermissions = first;
            }
            assertFalse(verifier.verifyEthereumGrant(g, 0, vm.addr(2), signature, false));
        }
        assertFalse(verifier.verifyEthereumGrant(original, 0, vm.addr(3), signature, false));
        assertFalse(verifier.verifyEthereumGrant(original, 0, vm.addr(2), hex"00", false));
        vm.chainId(10);
        assertFalse(verifier.verifyEthereumGrant(original, 0, vm.addr(2), signature, false));
    }

    function testContractAndStrictEoaProfiles() public {
        Mock1271 account = new Mock1271();
        DelegationVerifier.Delegation memory g = grant(address(account));
        account.configure(verifier.hashGrant(g, 0), hex"1234", true);
        assertTrue(verifier.verifyEthereumGrant(g, 0, address(account), hex"1234", false));
        assertFalse(verifier.verifyEthereumGrant(g, 0, address(account), hex"1234", true));
        account.configure(bytes32(0), hex"1234", true);
        assertFalse(verifier.verifyEthereumGrant(g, 0, address(account), hex"1234", false));
        g = grant(vm.addr(2));
        bytes memory signature = sign(g);
        vm.etch(vm.addr(2), type(Mock1271).runtimeCode);
        assertTrue(verifier.verifyEthereumGrant(g, 0, vm.addr(2), signature, true));
        assertFalse(verifier.verifyEthereumGrant(g, 0, vm.addr(2), signature, false));
    }

    function testCounterfactualLeavesNoDeployment() public {
        CounterfactualFactory factory = new CounterfactualFactory();
        address account = factory.predicted();
        DelegationVerifier.Delegation memory g = grant(account);
        bytes memory wrapper = abi.encodePacked(
            abi.encode(address(factory), abi.encodeCall(factory.deploy, (verifier.hashGrant(g, 0), hex"1234")), hex"1234"),
            SUFFIX
        );
        assertTrue(verifier.verifyEthereumGrant(g, 0, account, wrapper, false));
        assertEq(account.code.length, 0);
        assertTrue(verifier.verifyEthereumGrant(g, 0, account, wrapper, false));
        assertEq(account.code.length, 0);
        assertFalse(verifier.verifyEthereumGrant(g, 0, account, wrapper, true));
        vm.expectRevert(DelegationVerifier.OnlySelf.selector);
        verifier.checkCounterfactual(account, bytes32(0), wrapper);
    }

    function testCounterfactualCannotSpoofSuccessfulResult() public {
        SpoofingFactory factory = new SpoofingFactory();
        DelegationVerifier.Delegation memory g = grant(address(0x1234));
        bytes memory wrapper =
            abi.encodePacked(abi.encode(address(factory), abi.encodeCall(factory.deploy, ()), hex""), SUFFIX);
        assertFalse(verifier.verifyEthereumGrant(g, 0, address(0x1234), wrapper, false));
        assertFalse(verifier.verifyEthereumGrant(g, 0, address(0x1234), abi.encodePacked(SUFFIX), false));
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
        (bytes32 r, bytes32 s) = vm.signP256(6, sha256(verifier.proofMessage(g, 0)));
        assertTrue(verifier.verifyP256Grant(g, 0, bytes32(x), bytes32(y), abi.encodePacked(r, s)));
        uint256 n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
        assertTrue(verifier.verifyP256Grant(g, 0, bytes32(x), bytes32(y), abi.encodePacked(r, bytes32(n - uint256(s)))));
        assertFalse(verifier.verifyP256Grant(g, 0, bytes32(x + 1), bytes32(y), abi.encodePacked(r, s)));
        (r, s) = vm.signP256(6, verifier.hashGrant(g, 0));
        assertFalse(verifier.verifyP256Grant(g, 0, bytes32(x), bytes32(y), abi.encodePacked(r, s)));
    }
}
