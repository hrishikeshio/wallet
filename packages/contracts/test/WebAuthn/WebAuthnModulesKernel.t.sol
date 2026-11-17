// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DevicePolicy} from "../../src/policies/DevicePolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {CallRecorder, KernelV4Harness} from "../utils/KernelV4Harness.sol";
import {LibClone} from "solady/utils/LibClone.sol";

/// @dev kernel-7579-plugins PR #61's WebAuthnSigner on Kernel v4 (c960b42) through EntryPoint
///      v0.9 `handleOps`: a device permission of DevicePolicy and WebAuthnSigner, as Slice ID installs
///      it, under a one-passkey WeightedValidator root (whose own tests are in test/WeightedOwners).
contract WebAuthnModulesKernelTest is KernelV4Harness {
    bytes4 private constant DEVICE_ID = 0xde71ce01;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant DEVICE_KEY = 0xDE71CE;

    WeightedValidator private rootValidator;
    WebAuthnSigner private webAuthnSigner;
    DevicePolicy private devicePolicy;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        webAuthnSigner = new WebAuthnSigner();
        devicePolicy = new DevicePolicy();
        recorder = new CallRecorder();

        packages.push(_rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY)));
        packages.push(_policyInstall(DEVICE_ID, address(devicePolicy), ""));
        packages.push(_signerInstall(DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(DEVICE_KEY)));
        account = _accountAddress(packages, 0);
    }

    // ==================== Logs for the indexer ====================

    /// @dev KernelFactory deploys every account behind Solady's ERC-1967 proxy before it initializes
    ///      it, and that code is what modules log for (src/utils/SliceAccount.sol): the account's
    ///      creation logs its root and its device.
    function testAnAccountsCreationLogsItsRootAndDevice() public {
        vm.expectEmit(address(rootValidator));
        emit WeightedValidator.ConfigurationInstalled(account, keccak256(_passkeyRootData(ROOT_KEY)), 1, 1);
        vm.expectEmit(address(devicePolicy));
        emit DevicePolicy.DeviceInstalled(bytes32(DEVICE_ID), account);
        _deploy();
        assertEq(account.codehash, LibClone.ERC1967_CODE_HASH);
    }

    // ==================== Device permission ====================

    function testTheDevicePasskeySignsThroughItsDevicePermission() public {
        _deploy();
        PackedUserOperation memory op = _op(account, _permissionNonce(DEVICE_ID, 0, false), "", _recordCall());
        op.signature = _permissionSignature(1, _webAuthnSignature(DEVICE_KEY, _signingHash(op)));

        _submit(op);

        assertEq(recorder.callCount(), 1);
        (uint256 x,) = webAuthnSigner.webAuthnSignerStorage(bytes32(DEVICE_ID), account);
        (uint256 deviceX,) = _webAuthnKey(DEVICE_KEY);
        assertEq(x, deviceX);
    }

    function testOnlyTheDevicePasskeySignsForItsPermission() public {
        _deploy();
        PackedUserOperation memory op = _op(account, _permissionNonce(DEVICE_ID, 0, false), "", _recordCall());
        op.signature = _permissionSignature(1, _webAuthnSignature(ROOT_KEY, _signingHash(op)));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
    }

    // ==================== Gas estimation ====================

    /// @dev `@slicekit/wallet` estimates WebAuthn operations with a stub assertion over another
    ///      challenge (`sliceWalletWebAuthnDummySignature`). The signer rejects it without reverting,
    ///      so estimating a device operation doesn't fail.
    function testTheSdkStubAssertionFailsWithoutReverting() public {
        webAuthnSigner.onInstall(bytes.concat(bytes32(DEVICE_ID), _webAuthnInstallData(DEVICE_KEY)));
        bytes32 userOpHash = keccak256("operation");
        PackedUserOperation memory op = _op(address(this), 0, "", "");

        op.signature = _webAuthnSignature(DEVICE_KEY, userOpHash);
        assertEq(webAuthnSigner.checkUserOpSignature(bytes32(DEVICE_ID), op, userOpHash), 0);

        op.signature = abi.encode(
            abi.encodePacked(
                bytes32(0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4), bytes1(0x1d), bytes4(0)
            ),
            '{"type":"webauthn.get","challenge":"tbxXNFS9X_4Byr1cMwqKrIGB-_30a0QhZ6y7ucM0BOE","origin":"https://id.slice.so","crossOrigin":false}',
            uint256(1),
            uint256(44941127272049826721201904734628716258498742255959991581049806490182030242267),
            uint256(9910254599581058084911561569808925251374718953855182016200087235935345969636),
            false
        );
        assertEq(webAuthnSigner.checkUserOpSignature(bytes32(DEVICE_ID), op, userOpHash), 1);
    }

    /// @dev The root's estimation approval (`getSliceWalletRootDummySignature`), for production and
    ///      development origins: a packed passkey approval from a key on the curve whose signature
    ///      fails. The validator rejects it without reverting, and it is as long as a real approval
    ///      with the same authenticator data and client data, so it is parsed and verified.
    function testTheSdkRootStubApprovalFailsWithoutReverting() public {
        rootValidator.onInstall(_passkeyRootData(ROOT_KEY));
        bytes32 userOpHash = keccak256("operation");
        PackedUserOperation memory op = _op(address(this), 0, "", "");
        bytes32[2] memory rpIdHashes = [
            bytes32(0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4),
            bytes32(0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763)
        ];
        string[2] memory origins = ["https://id.slice.so", "http://localhost"];
        for (uint256 i; i < 2; i++) {
            bytes memory authenticatorData = abi.encodePacked(rpIdHashes[i], bytes1(0x1d), bytes4(0));
            bytes memory tail = bytes(string.concat('","origin":"', origins[i], '","crossOrigin":false}'));
            op.signature = abi.encodePacked(
                uint8(1),
                hex"036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                uint256(44941127272049826721201904734628716258498742255959991581049806490182030242267),
                uint256(9910254599581058084911561569808925251374718953855182016200087235935345969636),
                uint16(37),
                authenticatorData,
                uint16(tail.length),
                tail
            );
            assertEq(rootValidator.validateUserOp(op, userOpHash), 1);
            assertEq(op.signature.length, _passkeyApproval(ROOT_KEY, userOpHash, authenticatorData, tail).length);
        }
    }

    // ==================== Installation ====================

    /// @dev ToB plugins #19: keys must be points on P-256.
    function testOffCurveKeysAreNotInstalled() public {
        bytes memory offCurve = abi.encode(uint256(1), uint256(2), bytes32(0));

        vm.expectRevert(WebAuthnSigner.InvalidPublicKey.selector);
        webAuthnSigner.onInstall(bytes.concat(bytes32(DEVICE_ID), offCurve));
    }

    // ==================== Helpers ====================

    function _recordCall() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }

    function _deploy() private {
        kernelFactory.deploy(packages, 0);
    }
}
