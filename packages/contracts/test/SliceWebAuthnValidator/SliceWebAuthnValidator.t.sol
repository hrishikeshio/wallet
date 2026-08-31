// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {Base64} from "solady/utils/Base64.sol";
import {DeploySliceWebAuthnValidatorScript} from "../../script/DeploySliceWebAuthnValidator.s.sol";
import {PackedUserOperation} from "../../src/account-abstraction/interfaces/PackedUserOperation.sol";
import {SliceWebAuthnDevelopmentValidator} from "../../src/validators/SliceWebAuthnDevelopmentValidator.sol";
import {SliceWebAuthnValidator, WebAuthnValidatorData} from "../../src/validators/SliceWebAuthnValidator.sol";
import {P256VerifierEtcher} from "../utils/P256VerifierEtcher.sol";

contract SliceWebAuthnValidatorTest is Test {
    using P256VerifierEtcher for Vm;

    uint256 private constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 private constant P256_HALF_N = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;
    uint256 private constant ROOT_PRIVATE_KEY = 0xA11CE;
    address private constant KERNEL = address(0x1234);
    bytes32 private constant USER_OP_HASH = keccak256("slice-root-user-operation");
    bytes4 private constant ERC1271_INVALID = 0xffffffff;
    address private constant PINNED_CREATE2_ADDRESS = 0xc96B40eD8a6371B7F10F2a173840a90528139a27;

    SliceWebAuthnDevelopmentValidator private developmentValidator;
    SliceWebAuthnValidator private validator;
    uint256 private rootX;
    uint256 private rootY;

    function setUp() public {
        vm.etch();
        developmentValidator = new SliceWebAuthnDevelopmentValidator();
        validator = new SliceWebAuthnValidator();
        (rootX, rootY) = vm.publicKeyP256(ROOT_PRIVATE_KEY);
        vm.prank(KERNEL);
        validator.onInstall(abi.encode(WebAuthnValidatorData(rootX, rootY), bytes32(uint256(1))));
        vm.prank(KERNEL);
        developmentValidator.onInstall(abi.encode(WebAuthnValidatorData(rootX, rootY), bytes32(uint256(1))));
    }

    function testAcceptsProductionWebAuthnUserOperation() public {
        bytes memory signature = assertion("webauthn.get", "https://id.slice.so", "id.slice.so", 0x05);
        vm.prank(KERNEL);
        assertEq(validator.validateUserOp(userOperation(signature), USER_OP_HASH), 0);
    }

    function testAcceptsProductionSecurePaymentUserOperation() public {
        bytes memory signature = assertion("payment.get", "https://id.slice.so", "id.slice.so", 0x05);
        vm.prank(KERNEL);
        assertEq(validator.validateUserOp(userOperation(signature), USER_OP_HASH), 0);
    }

    function testAcceptsStagingAndLoopbackPairs() public {
        string[3] memory origins = ["https://staging-id.slice.so", "http://localhost:3001", "http://127.0.0.1:3001"];
        string[3] memory rpIds = ["staging-id.slice.so", "localhost", "127.0.0.1"];
        for (uint256 i = 0; i < origins.length; i++) {
            bytes memory signature = assertion("payment.get", origins[i], rpIds[i], 0x05);
            vm.prank(KERNEL);
            assertEq(developmentValidator.validateUserOp(userOperation(signature), USER_OP_HASH), 0);
        }
    }

    function testProductionRejectsNonProductionOriginsAndOriginRpMismatch() public {
        bytes[] memory signatures = new bytes[](5);
        signatures[0] = assertion("payment.get", "https://merchant.example", "id.slice.so", 0x05);
        signatures[1] = assertion("payment.get", "https://id.slice.so", "staging-id.slice.so", 0x05);
        signatures[2] = assertion("payment.get", "https://staging-id.slice.so", "id.slice.so", 0x05);
        signatures[3] = assertion("payment.get", "http://localhost:3001", "localhost", 0x05);
        signatures[4] = assertion("payment.get", "http://127.0.0.1:3001", "127.0.0.1", 0x05);
        for (uint256 i = 0; i < signatures.length; i++) {
            vm.prank(KERNEL);
            assertEq(validator.validateUserOp(userOperation(signatures[i]), USER_OP_HASH), 1);
        }
    }

    function testDevelopmentRejectsProductionOrigin() public {
        bytes memory signature = assertion("payment.get", "https://id.slice.so", "id.slice.so", 0x05);
        vm.prank(KERNEL);
        assertEq(developmentValidator.validateUserOp(userOperation(signature), USER_OP_HASH), 1);
    }

    function testProductionRuntimeExcludesNonProductionOrigins() public {
        bytes memory runtimeCode = type(SliceWebAuthnValidator).runtimeCode;
        assertFalse(contains(runtimeCode, bytes("https://staging-id.slice.so")));
        assertFalse(contains(runtimeCode, bytes("http://localhost")));
        assertFalse(contains(runtimeCode, bytes("http://127.0.0.1")));
        assertTrue(contains(runtimeCode, bytes("https://id.slice.so")));
    }

    function testRejectsPaymentAssertionForErc1271() public {
        bytes memory signature = assertion("payment.get", "https://id.slice.so", "id.slice.so", 0x05);
        vm.prank(KERNEL);
        assertEq(validator.isValidSignatureWithSender(address(0xbeef), USER_OP_HASH, signature), ERC1271_INVALID);
    }

    function testAcceptsOrdinaryWebAuthnForErc1271() public {
        bytes memory signature = assertion("webauthn.get", "https://id.slice.so", "id.slice.so", 0x05);
        vm.prank(KERNEL);
        assertEq(validator.isValidSignatureWithSender(address(0xbeef), USER_OP_HASH, signature), bytes4(0x1626ba7e));
    }

    function testRejectsMissingUserVerificationAndInvalidBackupFlags() public {
        for (uint256 i = 0; i < 2; i++) {
            bytes memory signature =
                assertion("webauthn.get", "https://id.slice.so", "id.slice.so", i == 0 ? uint8(0x01) : uint8(0x15));
            vm.prank(KERNEL);
            assertEq(validator.validateUserOp(userOperation(signature), USER_OP_HASH), 1);
        }
    }

    function testLifecycleAndModuleType() public {
        assertTrue(validator.isInitialized(KERNEL));
        assertTrue(validator.isModuleType(1));
        assertFalse(validator.isModuleType(6));

        vm.expectRevert(abi.encodeWithSelector(SliceWebAuthnValidator.AlreadyInitialized.selector, KERNEL));
        vm.prank(KERNEL);
        validator.onInstall(abi.encode(WebAuthnValidatorData(rootX, rootY), bytes32(uint256(1))));

        vm.prank(KERNEL);
        validator.onUninstall("");
        assertFalse(validator.isInitialized(KERNEL));
    }

    function testRejectsInvalidPublicKey() public {
        vm.expectRevert(SliceWebAuthnValidator.InvalidPublicKey.selector);
        vm.prank(address(0xbeef));
        validator.onInstall(abi.encode(WebAuthnValidatorData(1, 1), bytes32(uint256(1))));
    }

    function testCreate2AddressIsPinned() public {
        DeploySliceWebAuthnValidatorScript deployer = new DeploySliceWebAuthnValidatorScript();
        assertEq(deployer.computeAddress(), PINNED_CREATE2_ADDRESS);
    }

    function assertion(string memory assertionType, string memory origin, string memory rpId, uint8 flags)
        private
        returns (bytes memory)
    {
        string memory clientDataJSON = string.concat(
            '{"type":"',
            assertionType,
            "\",\"challenge\":\"",
            Base64.encode(abi.encodePacked(USER_OP_HASH), true, true),
            "\",\"origin\":\"",
            origin,
            "\",\"crossOrigin\":",
            keccak256(bytes(assertionType)) == keccak256("payment.get") ? "true" : "false",
            keccak256(bytes(assertionType)) == keccak256("payment.get") ? ',"payment":{}}' : "}"
        );
        bytes memory authenticatorData = abi.encodePacked(sha256(bytes(rpId)), bytes1(flags), bytes4(0));
        bytes32 digest = sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON))));
        (bytes32 r, bytes32 s) = vm.signP256(ROOT_PRIVATE_KEY, digest);
        uint256 normalizedS = uint256(s) > P256_HALF_N ? P256_N - uint256(s) : uint256(s);
        vm.allow(digest, r, bytes32(normalizedS), rootX, rootY);
        return abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), normalizedS, false);
    }

    function userOperation(bytes memory signature) private pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: KERNEL,
            nonce: 0,
            initCode: "",
            callData: hex"1234",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: signature
        });
    }

    function contains(bytes memory input, bytes memory expected) private pure returns (bool) {
        if (expected.length > input.length) return false;
        for (uint256 i = 0; i <= input.length - expected.length; i++) {
            bool matches = true;
            for (uint256 j = 0; j < expected.length; j++) {
                if (input[i + j] != expected[j]) {
                    matches = false;
                    break;
                }
            }
            if (matches) return true;
        }
        return false;
    }
}
