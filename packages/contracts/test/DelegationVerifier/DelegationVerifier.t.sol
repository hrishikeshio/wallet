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
    address constant PINNED = 0xE6ea89ebF649325c98E4B7CBc110ff611a1A054A;
    bytes32 constant SUFFIX = 0x6492649264926492649264926492649264926492649264926492649264926492;

    function setUp() public {
        vm.chainId(1);
        vm.etch(PINNED, type(DelegationVerifier).runtimeCode);
        verifier = DelegationVerifier(PINNED);
    }

    function grant(address issuer) internal view returns (DelegationVerifier.Delegation memory g) {
        g.issuer = string.concat("eip155:", LibString.toString(block.chainid), ":", LibString.toHexString(issuer));
        g.delegate = "eip155:1:0x6813eb9362372eef6200f3b1dbc3f819671cba69";
        g.audiences = new string[](2);
        g.audiences[0] = "https://api.example";
        g.audiences[1] = "https://backup.example";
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
        g.permissions = new string[](2);
        g.permissions[0] = "resource:read";
        g.permissions[1] = "resource:write";
    }

    function sign(DelegationVerifier.Delegation memory g) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(2, verifier.hashGrant(g));
        return abi.encodePacked(r, s, v);
    }

    function testPinnedDeploymentAndChainInvariantCode() public {
        DeployDelegationVerifierScript deployer = new DeployDelegationVerifierScript();
        assertEq(deployer.computeAddress(), PINNED);
        assertEq(
            keccak256(type(DelegationVerifier).creationCode),
            0xfa4143ddfa526ebb1143830d64768730e6f9f4a6d120e32d47e66d0f64f94dac
        );
        assertEq(PINNED.codehash, 0xd8f1c0fc6b70496e00c952db214d421e3a67fa4c7cebd3317483b15b890b1c93);
        bytes32 domain = verifier.domainSeparator();
        vm.chainId(31337);
        assertEq(deployer.computeAddress(), PINNED);
        assertNotEq(verifier.domainSeparator(), domain);
        DelegationVerifier another = new DelegationVerifier();
        assertEq(address(another).codehash, PINNED.codehash);
    }

    function testIndependentTypescriptVector() public view {
        DelegationVerifier.Delegation memory g = grant(vm.addr(2));
        assertEq(verifier.hashGrantStruct(g), 0x3fa5b9e054bdc99c0ad54d7e1209a6f7b0620a895b76c52a27d20af75d30412c);
        assertEq(verifier.hashGrant(g), 0xdde6bac3e712164244107986d00cfbd4cccdcbf497adda5728995705e0ac0289);
        assertEq(verifier.proofMessage(g).length, 66);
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
        for (uint256 i; i < 14; ++i) {
            DelegationVerifier.Delegation memory g = grant(vm.addr(2));
            if (i == 0) g.issuer = "eip155:10:0x2b5ad5c4795c026514f8317c7a215e218dccd6cf";
            if (i == 1) g.delegate = "different";
            if (i == 2) g.audiences[0] = "https://evil.example";
            if (i == 3) g.id = bytes32(uint256(2));
            if (i == 4) ++g.epoch;
            if (i == 5) ++g.validAfter;
            if (i == 6) ++g.validUntil;
            if (i == 7) ++g.maxRequestValiditySeconds;
            if (i == 8) ++g.remainingDelegations;
            if (i == 9) g.delegateProfile = "erc8128";
            if (i == 10) g.requireNonReplayable = false;
            if (i == 11) g.requiredComponents[0] = "@method";
            if (i == 12) g.permissions[0] = "admin";
            if (i == 13) g.parentGrantHash = bytes32(uint256(1));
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
