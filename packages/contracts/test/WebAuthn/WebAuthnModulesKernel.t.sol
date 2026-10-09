// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {IModule} from "../../src/kernel-7579-plugins/src/interfaces/IERC7579Modules.sol";
import {SudoPolicy} from "../../src/kernel-7579-plugins/src/policies/SudoPolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WebAuthnValidator} from "../../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {CallRecorder, KernelV4Harness} from "../utils/KernelV4Harness.sol";

/// @dev kernel-7579-plugins PR #61's WebAuthn modules on Kernel v4 (c960b42) through EntryPoint
///      v0.9 `handleOps`: the WebAuthnValidator as the account's root, and a device permission of
///      SudoPolicy and WebAuthnSigner, as Slice ID installs them.
contract WebAuthnModulesKernelTest is KernelV4Harness {
    bytes4 private constant DEVICE_ID = 0xde71ce01;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant DEVICE_KEY = 0xDE71CE;
    uint256 private constant OTHER_KEY = 0xBAD;

    WebAuthnValidator private rootValidator;
    WebAuthnSigner private webAuthnSigner;
    SudoPolicy private sudoPolicy;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WebAuthnValidator();
        webAuthnSigner = new WebAuthnSigner();
        sudoPolicy = new SudoPolicy();
        recorder = new CallRecorder();

        packages.push(_rootInstall(address(rootValidator), _webAuthnInstallData(ROOT_KEY)));
        packages.push(_policyInstall(DEVICE_ID, address(sudoPolicy), ""));
        packages.push(_signerInstall(DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(DEVICE_KEY)));
        account = _accountAddress(packages, 0);
    }

    // ==================== Root validator ====================

    function testTheRootPasskeyDeploysTheAccountAndExecutes() public {
        PackedUserOperation memory op = _op(account, _rootNonce(0, false), _initCode(packages, 0), _recordCall());
        op.signature = _webAuthnSignature(ROOT_KEY, _signingHash(op));

        _submit(op);

        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
        (uint256 x, uint256 y) = rootValidator.webAuthnValidatorStorage(account);
        (uint256 rootX, uint256 rootY) = _webAuthnKey(ROOT_KEY);
        assertEq(x, rootX);
        assertEq(y, rootY);
    }

    function testAnotherPasskeyCannotSignForTheRoot() public {
        PackedUserOperation memory op = _op(account, _rootNonce(0, false), _initCode(packages, 0), _recordCall());
        op.signature = _webAuthnSignature(OTHER_KEY, _signingHash(op));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
    }

    function testAnAssertionOverAnotherChallengeFails() public {
        PackedUserOperation memory op = _op(account, _rootNonce(0, false), _initCode(packages, 0), _recordCall());
        op.signature = _webAuthnSignature(ROOT_KEY, keccak256("another operation"));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
    }

    /// @dev Replayable mode (nonce bit 0x40): the root passkey signs Kernel's chain-agnostic hash
    ///      once, and the same operation runs on every chain.
    function testAReplayableRootOperationRunsOnEveryChain() public {
        PackedUserOperation memory op = _op(account, _rootNonce(0, true), _initCode(packages, 0), _recordCall());
        op.signature = _webAuthnSignature(ROOT_KEY, _signingHash(op));
        uint256 initial = vm.snapshotState();

        uint64[2] memory chains = [uint64(1), 8453];
        for (uint256 i = 0; i < chains.length; i++) {
            vm.revertToState(initial);
            vm.chainId(chains[i]);
            _submit(op);
            assertEq(recorder.callCount(), 1);
        }
    }

    // ==================== Device permission ====================

    function testTheDevicePasskeySignsThroughItsSudoPermission() public {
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
    ///      challenge (`sliceWalletWebAuthnDummySignature`). PR #61's verifier then skips the
    ///      assertion's hashing and P-256 check, but first probes its backend with Solady's canary
    ///      verification through the same precompile (or the verifier code Anvil installs there),
    ///      so the stub costs no less than a valid assertion and estimates stay sufficient.
    function testTheSdkStubAssertionFailsWithoutRevertingAndCostsNoLess() public {
        WebAuthnValidator validator = new WebAuthnValidator();
        validator.onInstall(_webAuthnInstallData(ROOT_KEY));
        bytes32 userOpHash = keccak256("operation");
        PackedUserOperation memory op = _op(address(this), 0, "", "");

        op.signature = _webAuthnSignature(ROOT_KEY, userOpHash);
        uint256 gas = gasleft();
        assertEq(validator.validateUserOp(op, userOpHash), 0);
        uint256 validGas = gas - gasleft();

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
        gas = gasleft();
        assertEq(validator.validateUserOp(op, userOpHash), 1);
        uint256 stubGas = gas - gasleft();

        assertGe(stubGas, validGas);
    }

    // ==================== Installation ====================

    /// @dev ToB plugins #19: keys must be points on P-256.
    function testOffCurveKeysAreNotInstalled() public {
        bytes memory offCurve = abi.encode(uint256(1), uint256(2), bytes32(0));

        vm.expectRevert(WebAuthnValidator.InvalidPublicKey.selector);
        rootValidator.onInstall(offCurve);
        vm.expectRevert(WebAuthnSigner.InvalidPublicKey.selector);
        webAuthnSigner.onInstall(bytes.concat(bytes32(DEVICE_ID), offCurve));
    }

    function testTheRootCanBeRotatedOnlyAfterItIsUninstalled() public {
        vm.startPrank(account);
        rootValidator.onInstall(_webAuthnInstallData(ROOT_KEY));
        vm.expectRevert(abi.encodeWithSelector(IModule.AlreadyInitialized.selector, account));
        rootValidator.onInstall(_webAuthnInstallData(OTHER_KEY));
        rootValidator.onUninstall("");
        rootValidator.onInstall(_webAuthnInstallData(OTHER_KEY));
        vm.stopPrank();

        (uint256 x,) = rootValidator.webAuthnValidatorStorage(account);
        (uint256 otherX,) = _webAuthnKey(OTHER_KEY);
        assertEq(x, otherX);
    }

    // ==================== Helpers ====================

    function _recordCall() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }

    function _deploy() private {
        kernelFactory.deploy(packages, 0);
    }
}
