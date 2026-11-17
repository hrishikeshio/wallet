// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {LibZip} from "solady/utils/LibZip.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Erc6492BootstrapFactory, KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {DevicePolicy} from "../../src/policies/DevicePolicy.sol";
import {IKernelV4Modules} from "../AppGrant/AppGrantFixture.sol";
import {CallRecorder} from "../utils/KernelV4Harness.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {ViemVerificationBytecode} from "../utils/ViemVerificationBytecode.sol";
import {IWeightedMessageAccount, WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";

contract WeightedOwnersKernelTest is WeightedOwnersFixture {
    WebAuthnSigner private device;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        _owners();
        device = new WebAuthnSigner();
        recorder = new CallRecorder();
        packages.push(_rootInstall(address(validator), _config(BOB, 1)));
        packages.push(_policyInstall(PERMISSION, address(new DevicePolicy()), ""));
        packages.push(_signerInstall(PERMISSION, address(device), _webAuthnInstallData(CAROL)));
        account = _accountAddress(packages, 0);
    }

    function testMainPasskeyCreatesAccountAndDeviceStillExecutes() public {
        PackedUserOperation memory op = _op(account, 0, _initCode(packages, 0), _record());
        op.signature = _rootSignature(op, BOB, 1, _configHash(BOB, 1));
        _submit(op);
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
        (uint24 total, uint24 threshold, address first) = validator.weightedStorage(account);
        assertEq(total, 1);
        assertEq(threshold, 1);
        assertEq(first, _owner(BOB, 1));
        op = _op(account, _permissionNonce(PERMISSION, 0, false), "", _record());
        op.signature = _permissionSignature(1, _webAuthnSignature(CAROL, _signingHash(op)));
        _submit(op);
        assertEq(recorder.callCount(), 2);
    }

    function testRootRotationIsAtomicAndCanBeReplayedOnTwoChains() public {
        kernelFactory.deploy(packages, 0);
        PackedUserOperation memory op = _op(account, _rootNonce(0, true), "", _rotation(_config(ALICE, 0)));
        op.signature = _rootSignature(op, BOB, 1, _configHash(BOB, 1));
        uint256 snapshot = vm.snapshotState();
        uint256[2] memory chains = [uint256(1), uint256(8453)];
        for (uint256 i; i < chains.length; i++) {
            vm.revertToState(snapshot);
            vm.chainId(chains[i]);
            _submit(op);
            assertEq(validator.configurationHash(account), _configHash(ALICE, 0));
            (uint24 oldWeight,) = validator.guardian(_owner(BOB, 1), account);
            (uint24 newWeight,) = validator.guardian(_owner(ALICE, 0), account);
            assertEq(oldWeight, 0);
            assertEq(newWeight, 1);
            PackedUserOperation memory next = _op(account, _rootNonce(0, false), "", _record());
            next.signature = _rootSignature(next, ALICE, 0, _configHash(ALICE, 0));
            _submit(next);
            assertEq(recorder.callCount(), 1);
        }
    }

    function testTwoFactorRequiresTwoOwnersAndRemovesDeviceBypass() public {
        kernelFactory.deploy(packages, 0);
        address[] memory targets = new address[](4);
        targets[0] = address(validator);
        targets[1] = address(validator);
        targets[2] = account;
        targets[3] = account;
        bytes[] memory calls = new bytes[](4);
        calls[0] = abi.encodeCall(WeightedValidator.onUninstall, (""));
        calls[1] = abi.encodeCall(WeightedValidator.onInstall, (_mixedConfig(2)));
        calls[2] = abi.encodeCall(
            IKernelV4Modules.uninstallModule,
            (5, packages[1].module, abi.encode(bytes.concat(ID), abi.encodePacked(PERMISSION)))
        );
        calls[3] = abi.encodeCall(
            IKernelV4Modules.uninstallModule,
            (6, address(device), abi.encode(bytes.concat(ID), abi.encodePacked(PERMISSION)))
        );
        PackedUserOperation memory op = _op(account, 0, "", _batch(targets, calls));
        op.signature = _rootSignature(op, BOB, 1, _configHash(BOB, 1));
        _submit(op);
        assertFalse(
            IKernelV4Modules(account).validationInfo(bytes21(abi.encodePacked(bytes1(0x02), PERMISSION))).installed
        );
        op = _op(account, _permissionNonce(PERMISSION, 0, false), "", _record());
        op.signature = _permissionSignature(1, _webAuthnSignature(CAROL, _signingHash(op)));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(
                    IKernelV4Modules.InvalidVid.selector, bytes21(abi.encodePacked(bytes1(0x02), PERMISSION))
                )
            )
        );
        _submit(op);

        op = _op(account, 1, "", _record());
        bytes32 twoFactor = keccak256(_mixedConfig(2));
        op.signature = _rootSignature(op, BOB, 1, twoFactor);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        op.signature = _two(
            BOB,
            1,
            CAROL,
            2,
            _proposal(address(validator), false, op, 0, twoFactor),
            _finalDigest(address(validator), false, _signingHash(op), op.nonce, twoFactor)
        );
        _submit(op);
        assertEq(recorder.callCount(), 1);
    }

    /// @dev The main passkey's approval of a device permission, signed before 2FA and never handed in,
    ///      cannot be completed by the device once both are owners at threshold 2.
    function testPreTwoFactorInstallApprovalCannotBeCompletedByOneFactor() public {
        kernelFactory.deploy(packages, 0);
        bytes4 second = 0xa1100002;
        KernelInstall[] memory installs = new KernelInstall[](2);
        installs[0] = _policyInstall(second, packages[1].module, "");
        installs[1] = _signerInstall(second, address(signer), _config(CAROL, 2));
        uint256 installNonce = uint256(0xD3) << 64;
        bytes32 digest = _installDigest(account, installNonce, installs);
        bytes memory beforeTwoFactor = _approval(BOB, 1, _rootMessage(digest, _configHash(BOB, 1)));

        bytes memory twoFactor = _bobAndCarol(bytes32(uint256(1)));
        PackedUserOperation memory op = _op(account, 0, "", _rotation(twoFactor));
        op.signature = _rootSignature(op, BOB, 1, _configHash(BOB, 1));
        _submit(op);
        assertEq(validator.configurationHash(account), keccak256(twoFactor));

        bytes memory deviceNow = _approval(CAROL, 2, _rootMessage(digest, keccak256(twoFactor)));
        bool bobFirst = _owner(BOB, 1) < _owner(CAROL, 2);
        assertFalse(
            _handIn(
                installNonce,
                installs,
                bobFirst ? bytes.concat(beforeTwoFactor, deviceNow) : bytes.concat(deviceNow, beforeTwoFactor)
            )
        );
        bytes memory bobNow = _approval(BOB, 1, _rootMessage(digest, keccak256(twoFactor)));
        assertTrue(
            _handIn(
                installNonce, installs, bobFirst ? bytes.concat(bobNow, deviceNow) : bytes.concat(deviceNow, bobNow)
            )
        );
    }

    /// @dev Moving the root back to byte-identical data brings back what was signed under it:
    ///      a replayable rotation never sent and an install approval never handed in, both
    ///      refused while 2FA held, count again. This is why every change takes a new salt.
    function testIdenticalRootDataBringsEarlierApprovalsBack() public {
        _returnToFirstRoot(true);
    }

    /// @dev The same return under a new salt keeps them refused.
    function testANewSaltKeepsEarlierApprovalsRefused() public {
        _returnToFirstRoot(false);
    }

    function _returnToFirstRoot(bool sameBytes) private {
        kernelFactory.deploy(packages, 0);
        bytes32 first = _configHash(BOB, 1);
        PackedUserOperation memory unsent =
            _op(account, _rootNonce(0, true), "", _rotation(_config(ALICE, 0, bytes32(uint256(99)))));
        unsent.signature = _rootSignature(unsent, BOB, 1, first);
        bytes4 second = 0xa1100002;
        KernelInstall[] memory installs = new KernelInstall[](2);
        installs[0] = _policyInstall(second, packages[1].module, "");
        installs[1] = _signerInstall(second, address(signer), _config(ALICE, 0));
        uint256 installNonce = uint256(0xD3) << 64;
        bytes memory unused = _approval(BOB, 1, _rootMessage(_installDigest(account, installNonce, installs), first));

        bytes memory twoFactor = _bobAndCarol(bytes32(uint256(1)));
        PackedUserOperation memory op = _op(account, 0, "", _rotation(twoFactor));
        op.signature = _rootSignature(op, BOB, 1, first);
        _submit(op);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(unsent);
        assertFalse(_handIn(installNonce, installs, unused));

        bytes memory back = sameBytes ? _config(BOB, 1) : _config(BOB, 1, bytes32(uint256(2)));
        op = _op(account, 1, "", _rotation(back));
        op.signature = _two(
            BOB,
            1,
            CAROL,
            2,
            _proposal(address(validator), false, op, 0, keccak256(twoFactor)),
            _finalDigest(address(validator), false, _signingHash(op), op.nonce, keccak256(twoFactor))
        );
        _submit(op);
        assertEq(validator.configurationHash(account), keccak256(back));

        uint256 snapshot = vm.snapshotState();
        assertEq(_handIn(installNonce, installs, unused), sameBytes);
        vm.revertToState(snapshot);
        if (!sameBytes) {
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        }
        _submit(unsent);
        (uint24 aliceWeight,) = validator.guardian(_owner(ALICE, 0), account);
        assertEq(aliceWeight, sameBytes ? 1 : 0);
    }

    /// @dev Enable mode installing a three-owner WeightedSigner permission reads and writes only
    ///      storage associated with the account, in both modules.
    function testEnableModeOfAWeightedPermissionUsesOnlyAccountAssociatedStorage() public {
        kernelFactory.deploy(packages, 0);
        bytes4 second = 0xa1100002;
        KernelInstall[] memory installs = new KernelInstall[](2);
        installs[0] = _policyInstall(second, packages[1].module, "");
        installs[1] = _signerInstall(second, address(signer), _threeKeys());
        PackedUserOperation memory op =
            _op(account, ENABLE_MODE << 248 | _permissionNonce(second, 0, false), "", _record());
        bytes memory rootApproval =
            _one(BOB, 1, _rootMessage(_installDigest(account, 0, installs), _configHash(BOB, 1)));
        bytes32 configuration = keccak256(_threeKeys());
        uint256 proposer = _owner(ALICE, 0) < _owner(BOB, 0) ? BOB : ALICE;
        bytes memory approvals = bytes.concat(
            _approval(proposer, 0, _proposal(address(signer), true, op, bytes32(second), configuration)),
            _approval(CAROL, 0, _finalDigest(address(signer), true, _signingHash(op), op.nonce, configuration))
        );
        op.signature = _enableSignature(0, installs, rootApproval, _permissionSignature(1, approvals));
        uint256 snapshot = vm.snapshotState();
        Vm.DebugStep[] memory steps = _traceValidation(op);
        for (uint256 i; i < 2; i++) {
            Erc7562Trace.Report memory report =
                Erc7562Trace.inspect(steps, account, i == 0 ? address(signer) : address(validator));
            assertGt(report.reads, 0);
            assertFalse(report.touchedUnassociatedStorage);
            assertFalse(report.usedBlockedOpcode);
        }
        vm.revertToState(snapshot);
        _submit(op);
        assertEq(recorder.callCount(), 1);
    }

    /// @dev BOB's passkey and CAROL's browser key at weight 1 each, 2-of-2, under `salt`.
    function _bobAndCarol(bytes32 salt) private pure returns (bytes memory) {
        address[] memory owners = new address[](2);
        uint24[] memory weights = new uint24[](2);
        owners[0] = _owner(BOB, 1);
        owners[1] = _owner(CAROL, 2);
        weights[0] = 1;
        weights[1] = 1;
        return abi.encode(owners, weights, uint24(2), salt);
    }

    /// @dev ALICE, BOB and CAROL as ECDSA keys, 2-of-3, under a fixed salt.
    function _threeKeys() private pure returns (bytes memory) {
        address[] memory owners = new address[](3);
        uint24[] memory weights = new uint24[](3);
        owners[0] = _owner(ALICE, 0);
        owners[1] = _owner(BOB, 0);
        owners[2] = _owner(CAROL, 0);
        weights[0] = 1;
        weights[1] = 1;
        weights[2] = 1;
        return abi.encode(owners, weights, uint24(2), bytes32(uint256(5)));
    }

    function _handIn(uint256 installNonce, KernelInstall[] memory installs, bytes memory signature)
        private
        returns (bool ok)
    {
        vm.prank(address(0xCA11E2));
        (ok,) = account.call(
            abi.encodeWithSignature(
                "installModule(bool,uint256,(uint256,address,bytes,bytes)[],bytes)",
                false,
                installNonce,
                installs,
                signature
            )
        );
    }

    function testRootApprovesPermissionInstallationThroughEnableMode() public {
        kernelFactory.deploy(packages, 0);
        bytes4 second = 0xa1100002;
        KernelInstall[] memory installs = new KernelInstall[](1);
        installs[0] = _signerInstall(second, address(signer), _config(ALICE, 0));
        PackedUserOperation memory op =
            _op(account, ENABLE_MODE << 248 | _permissionNonce(second, 0, false), "", _record());
        bytes memory rootApproval =
            _one(BOB, 1, _rootMessage(_installDigest(account, 0, installs), _configHash(BOB, 1)));
        bytes memory opApproval =
            _one(ALICE, 0, _finalDigest(address(signer), true, _signingHash(op), op.nonce, _configHash(ALICE, 0)));
        op.signature = _enableSignature(0, installs, rootApproval, _permissionSignature(0, opApproval));
        _submit(op);
        assertEq(recorder.callCount(), 1);
        assertEq(signer.configurationHash(bytes32(second), account), _configHash(ALICE, 0));
    }

    function testRootSignsERC1271AndWrappedERC6492WithoutSharingOtherAccountsAuthority() public {
        kernelFactory.deploy(packages, 0);
        bytes32 hash = keccak256("sign in");
        bytes32 digest = _typedDataHash(
            _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), hash))
        );
        bytes memory signature = bytes.concat(hex"00", _one(BOB, 1, _rootMessage(digest, _configHash(BOB, 1))));
        assertEq(IWeightedMessageAccount(account).isValidSignature(hash, signature), MAGIC);
        bytes memory wrapped = bytes.concat(
            abi.encode(address(kernelFactory), abi.encodeCall(kernelFactory.deploy, (packages, 0)), signature),
            hex"6492649264926492649264926492649264926492649264926492649264926492"
        );
        assertEq(IWeightedMessageAccount(account).isValidSignature(hash, wrapped), MAGIC);
        address other = kernelFactory.deploy(packages, 1);
        assertEq(IWeightedMessageAccount(other).isValidSignature(hash, signature), INVALID);
    }

    function testCreationAndValidationUseOnlyAccountAssociatedStorage() public {
        PackedUserOperation memory op = _op(account, 0, _initCode(packages, 0), _record());
        op.signature = _rootSignature(op, BOB, 1, _configHash(BOB, 1));
        Vm.DebugStep[] memory steps = _traceValidation(op);
        Erc7562Trace.Report memory report = Erc7562Trace.inspect(steps, account, address(validator));
        assertGt(report.reads, 0);
        assertGt(report.writes, 0);
        assertFalse(report.touchedUnassociatedStorage);
        assertFalse(report.usedBlockedOpcode);
    }

    function testUndeployedRootSignInThroughCompressedERC6492Bootstrap() public {
        Erc6492BootstrapFactory bootstrap = new Erc6492BootstrapFactory();
        bytes32 hash = keccak256("counterfactual sign in");
        bytes32 digest = _typedDataHash(
            _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), hash))
        );
        bytes memory preparation = LibZip.cdCompress(abi.encodeCall(bootstrap.deploy, (packages, 0)));
        for (uint256 i; i < 2; i++) {
            assertEq(account.code.length, 0);
            uint256 before = vm.snapshotState();
            bytes memory signature =
                bytes.concat(hex"00", _one(i == 0 ? BOB : CAROL, 1, _rootMessage(digest, _configHash(BOB, 1))));
            bytes memory wrapped = bytes.concat(
                abi.encode(address(bootstrap), preparation, signature),
                hex"6492649264926492649264926492649264926492649264926492649264926492"
            );
            bytes memory initCode =
                bytes.concat(ViemVerificationBytecode.ERC6492_SIGNATURE_VALIDATOR, abi.encode(account, hash, wrapped));
            address answer;
            assembly ("memory-safe") {
                answer := create(0, add(initCode, 0x20), mload(initCode))
            }
            bool valid = answer != address(0) && answer.code.length == 1 && answer.code[0] == 0x01;
            assertEq(valid, i == 0);
            if (valid) assertGt(account.code.length, 0);
            vm.revertToState(before);
        }
    }

    function testGasAndApprovalSize() public {
        for (uint8 kind; kind < 3; kind++) {
            KernelInstall[] memory installs = new KernelInstall[](1);
            installs[0] = _rootInstall(address(validator), _config(ALICE, kind));
            address owner = kernelFactory.deploy(installs, kind + 10);
            PackedUserOperation memory op = _op(owner, 0, "", _record());
            op.signature = _rootSignature(op, ALICE, kind, _configHash(ALICE, kind));
            uint256 gasBefore = gasleft();
            _submit(op);
            emit log_named_uint(string.concat("handleOps gas for key type ", vm.toString(kind)), gasBefore - gasleft());
            emit log_named_uint(string.concat("approval bytes for key type ", vm.toString(kind)), op.signature.length);
            assertEq(recorder.callCount(), kind + 1);
            assertEq(op.signature.length, [uint256(66), 192, 98][kind]);
        }
    }

    function _rotation(bytes memory config) private view returns (bytes memory) {
        address[] memory targets = new address[](2);
        targets[0] = address(validator);
        targets[1] = address(validator);
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(WeightedValidator.onUninstall, (""));
        calls[1] = abi.encodeCall(WeightedValidator.onInstall, (config));
        return _batch(targets, calls);
    }

    function _record() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }
}
