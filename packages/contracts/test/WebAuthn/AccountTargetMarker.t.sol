// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DevicePolicy} from "../../src/policies/DevicePolicy.sol";
import {ParamRule, Permission} from "../../src/policies/ScopedCallPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IKernelV4Target {
    error InvalidNonce();

    struct ValidationInfo {
        uint32 nonce;
        bool installed;
        address scopedExecutionHook;
        address signer;
        address[] policies;
    }

    function installModule(KernelInstall[] calldata packages) external payable;
    function installModule(bool replayable, uint256 nonce, KernelInstall[] calldata packages, bytes calldata signature)
        external
        payable;
    function nonce(uint192 key) external view returns (uint256);
    function setNonce(uint192 key, uint64 sequence) external payable;
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
    function validNonceFrom() external view returns (uint64);
    function validationInfo(bytes21 validationId) external view returns (ValidationInfo memory);
}

interface IEntryPointNonces {
    function incrementNonce(uint192 key) external;
}

/// @dev The account's target, as a chain records it. A change to the account's settings (its main
///      passkey, its recovery, a removed device) names the target it leads to, and the same
///      batch writes two markers with Kernel's own `setNonce`, on install-nonce keys reserved
///      for it:
///
///      - the version marker, `[1B 0x02][23B zero]`: its sequence is the target's version. Kernel
///        refuses to lower a key or leave it where it stands, so a batch that carries an older
///        or equal version reverts whole, and a chain never goes back;
///      - the target marker, `[1B 0x03][first 23B of the target's hash]`, set to 1: the chain
///        holds exactly this target, not merely one of this version.
///
///      Both sit in the operation's calldata, which the passkey signs: the signature names the
///      version and the target's hash, and serves no other target. The keys' first byte keeps
///      them apart from key 0 (app grants) and from device approvals' keys (`0x01`).
///
///      `account` is created with its root passkey and one device.
contract AccountTargetMarkerTest is KernelV4Harness {
    bytes4 private constant FIRST_DEVICE_ID = 0xde71ce01;
    bytes4 private constant DEVICE_ID = 0xde71ce02;
    bytes4 private constant REMOVED_ID = 0xde71ce03;
    bytes4 private constant NEVER_INSTALLED_ID = 0xde71ce04;
    bytes4 private constant RECOVERY_ID = 0x4ec00001;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant FIRST_DEVICE_KEY = 0xDE71CE;
    uint256 private constant DEVICE_KEY = 0xDE71CE02;
    uint256 private constant REMOVED_KEY = 0xDE71CE03;
    uint256 private constant NEVER_INSTALLED_KEY = 0xDE71CE04;
    uint256 private constant RECOVERY_KEY = 0x4EC0;
    uint256 private constant SELF_INSTALL_MODE = 0x0C;
    bytes32 private constant ANY_CHAIN_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");
    /// @dev The version marker's key: kind 0x02, nothing else.
    uint192 private constant VERSION_KEY = uint192(2) << 184;

    struct Approval {
        uint256 nonce;
        KernelInstall[] installs;
        bytes signature;
    }

    WeightedValidator private rootValidator;
    DevicePolicy private devicePolicy;
    WebAuthnSigner private webAuthnSigner;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        devicePolicy = new DevicePolicy();
        webAuthnSigner = new WebAuthnSigner();
        packages.push(_rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY)));
        packages.push(_policyInstall(FIRST_DEVICE_ID, address(devicePolicy), ""));
        packages.push(_signerInstall(FIRST_DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(FIRST_DEVICE_KEY)));
        account = kernelFactory.deploy(packages, 0);
    }

    // ==================== The markers ====================

    /// @dev A change the root signs writes both markers, in the batch that makes the change.
    function testAChangeSignedByTheRootWritesTheMarkers() public {
        bytes32 target = keccak256("target 1");
        assertEq(_version(), 0);
        assertFalse(_holds(target));

        _submit(_rootCall(_change(1, target, _install(DEVICE_ID, DEVICE_KEY))));

        assertEq(_version(), 1);
        assertTrue(_holds(target));
        assertTrue(_installed(DEVICE_ID));
    }

    /// @dev So does one an installed device signs: a device changes the account as the root does.
    function testAChangeSignedByADeviceWritesTheMarkers() public {
        bytes32 target = keccak256("target 1");
        _submit(_deviceCall(FIRST_DEVICE_ID, FIRST_DEVICE_KEY, _change(1, target, _install(DEVICE_ID, DEVICE_KEY))));

        assertEq(_version(), 1);
        assertTrue(_holds(target));
        assertTrue(_installed(DEVICE_ID));
    }

    /// @dev A version may skip ahead: a chain that missed targets takes the latest in one step.
    function testAChainTakesALaterTargetInOneStep() public {
        _submit(_rootCall(_change(1, keccak256("target 1"), _install(DEVICE_ID, DEVICE_KEY))));
        bytes32 target = keccak256("target 7");
        _submit(_rootCall(_change(7, target, _install(REMOVED_ID, REMOVED_KEY))));

        assertEq(_version(), 7);
        assertTrue(_holds(target));
        // The earlier target's marker stays: it says the chain held it once, not that it does.
        assertTrue(_holds(keccak256("target 1")));
    }

    /// @dev Kernel refuses a version that is not above the chain's: the whole batch reverts, the
    ///      change beside the marker included. An older target cannot be put back, and the same
    ///      version cannot be given another target.
    function testAnOlderOrEqualVersionRevertsTheWholeChange() public {
        _submit(_rootCall(_change(5, keccak256("target 5"), _install(DEVICE_ID, DEVICE_KEY))));

        for (uint64 version = 4; version <= 5; version++) {
            bytes32 stale = keccak256(abi.encode("another target", version));
            PackedUserOperation memory op = _rootCall(_change(version, stale, _install(REMOVED_ID, REMOVED_KEY)));
            // The operation is charged and its nonce spent; nothing it called took effect.
            vm.expectEmit(true, true, false, false, address(ENTRY_POINT));
            emit IEntryPoint.UserOperationRevertReason(
                ENTRY_POINT.getUserOpHash(op),
                account,
                op.nonce,
                abi.encodeWithSelector(IKernelV4Target.InvalidNonce.selector)
            );
            _submit(op);
            assertEq(_version(), 5);
            assertFalse(_holds(stale));
            assertFalse(_installed(REMOVED_ID));
        }
        // Called directly by the account, the same: lower, then equal.
        vm.startPrank(account);
        vm.expectRevert(IKernelV4Target.InvalidNonce.selector);
        _kernel().setNonce(VERSION_KEY, 4);
        vm.expectRevert(IKernelV4Target.InvalidNonce.selector);
        _kernel().setNonce(VERSION_KEY, 5);
        vm.stopPrank();
    }

    /// @dev The same target is marked once: applying it again reverts on its version first.
    function testATargetIsAppliedOnce() public {
        bytes32 target = keccak256("target 1");
        _submit(_rootCall(_change(1, target, _install(DEVICE_ID, DEVICE_KEY))));
        vm.startPrank(account);
        vm.expectRevert(IKernelV4Target.InvalidNonce.selector);
        _kernel().setNonce(_targetKey(target), 1);
        vm.stopPrank();
    }

    // ==================== What the markers leave alone ====================

    /// @dev The markers' keys are their own: writing them moves neither key 0 (app grants), nor a
    ///      device's approval key, nor Kernel's floor, and an approval signed before still
    ///      installs after. Spending or burning those keys does not move the markers either.
    function testTheMarkersDisturbNoApprovalNoGrantAndNoFloor() public {
        Approval memory approval = _approve(ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes32 target = keccak256("target 3");
        _submit(_rootCall(_change(3, target, _install(REMOVED_ID, REMOVED_KEY))));

        assertEq(_kernel().nonce(0), 0);
        assertEq(_kernel().nonce(_approvalKey(DEVICE_ID)), approval.nonce);
        assertEq(_kernel().validNonceFrom(), 0);
        // The approval installs the device, in the device's own first operation.
        _submit(_selfInstall(approval, DEVICE_ID, DEVICE_KEY, _single(address(0xbeef), 0, "")));
        assertTrue(_installed(DEVICE_ID));

        // Key 0 spent and burned, another device's key burned: the markers stand.
        vm.startPrank(account);
        _kernel().setNonce(0, 9);
        _kernel().setNonce(_approvalKey(NEVER_INSTALLED_ID), 1);
        vm.stopPrank();
        assertEq(_version(), 3);
        assertTrue(_holds(target));
        assertEq(uint64(_kernel().nonce(VERSION_KEY)), 3);
        assertEq(_kernel().nonce(VERSION_KEY) >> 64, VERSION_KEY);
    }

    /// @dev The three kinds of key never meet: a first byte of 0x00, 0x01, 0x02 or 0x03.
    function testTheReservedKeysCannotCollide(bytes4 id, uint32 index, bytes32 target) public pure {
        uint192 approvalKey = uint192(1) << 184 | uint192(uint32(id)) << 152 | index;
        assertEq(approvalKey >> 184, 1);
        assertEq(VERSION_KEY >> 184, 2);
        assertEq(_targetKey(target) >> 184, 3);
        assertTrue(approvalKey != 0 && VERSION_KEY != 0 && _targetKey(target) != 0);
    }

    // ==================== The signature names the target ====================

    /// @dev The passkey signs the operation's calldata, which holds the version and the target's
    ///      hash. The same signature under another target, another version, or with a marker
    ///      left out is no signature: EntryPoint refuses the operation (AA24) and nothing runs.
    function testASignatureServesOneTargetAndOneVersion() public {
        bytes32 target = keccak256("target 1");
        PackedUserOperation memory signed = _rootCall(_change(1, target, _install(DEVICE_ID, DEVICE_KEY)));

        bytes[3] memory forged = [
            _change(1, keccak256("another target"), _install(DEVICE_ID, DEVICE_KEY)),
            _change(2, target, _install(DEVICE_ID, DEVICE_KEY)),
            _withoutTargetMarker(1, _install(DEVICE_ID, DEVICE_KEY))
        ];
        for (uint256 i = 0; i < forged.length; i++) {
            PackedUserOperation memory op = _op(account, signed.nonce, "", forged[i]);
            op.signature = signed.signature;
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _submit(op);
        }
        assertEq(_version(), 0);
        assertFalse(_installed(DEVICE_ID));

        // As signed, it runs; a reader finds both markers in the calldata it was signed over.
        _submit(signed);
        assertEq(_version(), 1);
        assertTrue(_holds(target));
        (uint64 version, uint192 targetKey) = this.readMarkers(signed.callData);
        assertEq(version, 1);
        assertEq(targetKey, _targetKey(target));
    }

    /// @dev What a reader of a signed change does offline: the batch's last two calls are the
    ///      account's `setNonce` on the version key and on a target key at 1.
    function readMarkers(bytes calldata callData) external view returns (uint64 version, uint192 targetKey) {
        (, bytes memory executions) = abi.decode(callData[4:], (bytes32, bytes));
        Execution[] memory calls = abi.decode(executions, (Execution[]));
        Execution memory versionCall = calls[calls.length - 2];
        Execution memory targetCall = calls[calls.length - 1];
        require(versionCall.target == account && targetCall.target == account, "not the account");
        uint192 key;
        (key, version) = this.readSetNonce(versionCall.callData);
        require(key == VERSION_KEY, "not the version key");
        uint64 one;
        (targetKey, one) = this.readSetNonce(targetCall.callData);
        require(targetKey >> 184 == 3 && one == 1, "not a target key");
    }

    function readSetNonce(bytes calldata data) external pure returns (uint192 key, uint64 sequence) {
        require(bytes4(data[:4]) == IKernelV4Target.setNonce.selector, "not setNonce");
        (key, sequence) = abi.decode(data[4:], (uint192, uint64));
    }

    // ==================== The wallet SDK's encoding ====================

    /// @dev A removed passkey as a target names it: its credential id hash and the version
    ///      that removed it.
    struct Removed {
        bytes32 credentialIdHash;
        uint64 version;
    }

    /// @dev What `@slicekit/wallet` hashes and builds for a target, as these tests write it: the
    ///      same literals are asserted in the SDK's `accountTargetEncoding.test.ts`. The
    ///      account, the passkeys and the guardians are placeholders; the recovery's permission
    ///      id is derived as the SDK derives it for those guardians' first setup.
    function testTheWalletSdksTargetHashAndMarkersAreTheOnesAChainRecords() public view {
        address owner = 0x2222222222222222222222222222222222222222;
        bytes32 rootId = 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
        bytes memory rootKey = abi.encodePacked(bytes1(0x04), uint256(3), uint256(4));
        assertEq(VERSION_KEY, 0x020000000000000000000000000000000000000000000000);

        // A target that names its root (under the creation's zero salt) and nothing else, at
        // version 1.
        bytes32 bare = _targetHash(owner, 1, rootId, rootKey, bytes32(0), bytes32(0), new Removed[](0));
        assertEq(bare, 0xc6f052c0b7635f0463b53c78f195d90ff4b412860a62406d475e797656ae7eff);
        assertEq(_targetKey(bare), 0x03c6f052c0b7635f0463b53c78f195d90ff4b412860a6240);
        assertEq(
            abi.encodeCall(IKernelV4Target.setNonce, (VERSION_KEY, 1)),
            hex"7adc576e00000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"
        );
        assertEq(
            abi.encodeCall(IKernelV4Target.setNonce, (_targetKey(bare), 1)),
            hex"7adc576e000000000000000003c6f052c0b7635f0463b53c78f195d90ff4b412860a62400000000000000000000000000000000000000000000000000000000000000001"
        );

        // Version 7: a later root salt, a recovery of two guardians and three removals, each
        // list in its canonical order (guardians and removals ascending).
        address[] memory guardians = new address[](2);
        (guardians[0], guardians[1]) =
        (0x4444444444444444444444444444444444444444, 0x5555555555555555555555555555555555555555);
        uint24[] memory weights = new uint24[](2);
        (weights[0], weights[1]) = (2, 1);
        bytes4 recoveryId = _recoveryPermissionId(guardians, weights, 2);
        assertEq(recoveryId, bytes4(0xda0d3af5));
        Removed[] memory removed = new Removed[](3);
        removed[0] = Removed(0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f, 5);
        removed[1] = Removed(0x1111111111111111111111111111111111111111111111111111111111111111, 3);
        removed[2] = Removed(0x1212121212121212121212121212121212121212121212121212121212121212, 6);
        bytes32 full = _targetHash(
            owner,
            7,
            rootId,
            rootKey,
            0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a,
            keccak256(abi.encode(recoveryId, guardians, weights, uint24(2))),
            removed
        );
        assertEq(full, 0x1cf6cd808ac067551133643897fe62ba73df3817dfdd1b32fc7963aced5bc079);
        assertEq(_targetKey(full), 0x031cf6cd808ac067551133643897fe62ba73df3817dfdd1b);
        assertEq(
            abi.encodeCall(IKernelV4Target.setNonce, (VERSION_KEY, 7)),
            hex"7adc576e00000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007"
        );
        assertEq(
            abi.encodeCall(IKernelV4Target.setNonce, (_targetKey(full), 1)),
            hex"7adc576e0000000000000000031cf6cd808ac067551133643897fe62ba73df3817dfdd1b0000000000000000000000000000000000000000000000000000000000000001"
        );
    }

    /// @dev A recovery's permission id, as the wallet SDK derives it (`createRecoveryPermission`)
    ///      for a configuration's first setup: the first four bytes of the hash of its policies
    ///      (ScopedCallPolicy admitting `createProposal` and the root's rotation, then
    ///      TimelockPolicy at three days and thirty, each its address and install data), its
    ///      signer (WeightedECDSASigner), the guardians it holds and the generation, zero. The
    ///      modules are at the addresses Slice's manifest pins.
    function _recoveryPermissionId(address[] memory guardians, uint24[] memory weights, uint24 threshold)
        private
        view
        returns (bytes4)
    {
        string memory manifest = vm.readFile("deployments/addresses.json");
        address scopedCallPolicy = vm.parseJsonAddress(manifest, ".contracts.scopedCallPolicy.address");
        address timelockPolicy = vm.parseJsonAddress(manifest, ".contracts.timelockPolicy.address");
        address weightedValidator = vm.parseJsonAddress(manifest, ".contracts.weightedValidator.address");
        Permission[] memory calls = new Permission[](3);
        calls[0] = _allow(timelockPolicy, TimelockPolicy.createProposal.selector);
        calls[1] = _allow(weightedValidator, WeightedValidator.onUninstall.selector);
        calls[2] = _allow(weightedValidator, WeightedValidator.onInstall.selector);
        bytes[] memory policies = new bytes[](2);
        policies[0] = abi.encodePacked(scopedCallPolicy, abi.encode(calls));
        policies[1] = abi.encodePacked(timelockPolicy, abi.encode(uint48(3 days), uint48(30 days), address(0)));
        return bytes4(
            keccak256(
                abi.encode(
                    policies,
                    vm.parseJsonAddress(manifest, ".contracts.weightedEcdsaSigner.address"),
                    abi.encode(guardians, weights, threshold),
                    uint256(0)
                )
            )
        );
    }

    function _allow(address target, bytes4 selector) private pure returns (Permission memory) {
        return Permission({
            callType: CallType.wrap(0x00), target: target, selector: selector, valueLimit: 0, rules: new ParamRule[](0)
        });
    }

    /// @dev A target's hash, as the wallet SDK computes it (`hashSliceWalletAccountTarget`): the
    ///      account, the version, the root passkey and the salt of its root's configuration, and
    ///      a hash of the recovery method and of the removed passkeys, under the encoding's name.
    function _targetHash(
        address owner,
        uint64 version,
        bytes32 rootId,
        bytes memory rootKey,
        bytes32 rootSalt,
        bytes32 recoveryHash,
        Removed[] memory removed
    ) private pure returns (bytes32) {
        string memory tag = "slice-id-account-target-v1";
        return keccak256(
            abi.encode(tag, owner, version, rootId, rootKey, rootSalt, recoveryHash, keccak256(abi.encode(removed)))
        );
    }

    // ==================== Bringing a chain to the target ====================

    /// @dev A chain several targets behind, reached by a device it does not hold yet. The device's
    ///      one operation installs it (its approval, mode 0x0c) and brings the chain to the
    ///      target from the chain's own state: it uninstalls a removed device the chain still
    ///      holds, burns the approval key of a removed device that never installed itself here,
    ///      sets the recovery method (a permission of its own stands in for it: the real one is
    ///      installed by the same call) and writes the markers. The same batch burns a recovery
    ///      request's key at EntryPoint (both of its operations): the target lists no stopped
    ///      request, the caller holds the stop beside it. Eight calls, under the ten a batch may
    ///      hold.
    function testADeviceInstallsItselfAndBringsTheChainToTheTargetInOneOperation() public {
        // The chain as it was left: at target 2, still holding the device removed since.
        _submit(_rootCall(_change(2, keccak256("target 2"), _install(REMOVED_ID, REMOVED_KEY))));
        Approval memory neverInstalled = _approve(ROOT_KEY, NEVER_INSTALLED_ID, NEVER_INSTALLED_KEY);
        Approval memory approval = _approve(ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes32 target = keccak256("target 6");
        // A stop the caller holds beside the target: the request's EntryPoint key, as any 192 bits.
        uint192 requestKey = uint192(0x40) << 184 | 0xbeef;

        KernelInstall[] memory removed = _device(REMOVED_ID, REMOVED_KEY);
        address[] memory targets = new address[](6);
        bytes[] memory data = new bytes[](6);
        for (uint256 i = 0; i < 4; i++) {
            targets[i] = account;
        }
        data[0] = _uninstall(removed[0]);
        data[1] = _uninstall(removed[1]);
        data[2] = abi.encodeCall(IKernelV4Target.setNonce, (_approvalKey(NEVER_INSTALLED_ID), 1));
        data[3] = _install(RECOVERY_ID, RECOVERY_KEY);
        targets[4] = address(ENTRY_POINT);
        data[4] = abi.encodeCall(IEntryPointNonces.incrementNonce, (requestKey));
        targets[5] = address(ENTRY_POINT);
        data[5] = abi.encodeCall(IEntryPointNonces.incrementNonce, (requestKey));
        bytes memory catchUp = _withMarkers(6, target, targets, data, 6);

        _submit(_selfInstall(approval, DEVICE_ID, DEVICE_KEY, catchUp));

        assertTrue(_installed(DEVICE_ID));
        assertFalse(_installed(REMOVED_ID));
        assertTrue(_installed(RECOVERY_ID));
        assertEq(ENTRY_POINT.getNonce(account, requestKey), uint256(requestKey) << 64 | 2);
        assertEq(_version(), 6);
        assertTrue(_holds(target));
        // The burned approval installs nothing here any more.
        vm.expectRevert(IKernelV4Target.InvalidNonce.selector);
        _kernel().installModule(true, neverInstalled.nonce, neverInstalled.installs, neverInstalled.signature);
    }

    /// @dev The same operation with a stale version changes nothing but the device's own install:
    ///      Kernel installed it while validating, and the batch reverted.
    function testACatchUpWithAStaleVersionInstallsTheDeviceAndChangesNothingElse() public {
        _submit(_rootCall(_change(6, keccak256("target 6"), _install(REMOVED_ID, REMOVED_KEY))));
        Approval memory approval = _approve(ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes32 stale = keccak256("target 4");

        _submit(_selfInstall(approval, DEVICE_ID, DEVICE_KEY, _change(4, stale, _install(RECOVERY_ID, RECOVERY_KEY))));

        assertTrue(_installed(DEVICE_ID));
        assertFalse(_installed(RECOVERY_ID));
        assertEq(_version(), 6);
        assertFalse(_holds(stale));
    }

    // ==================== Changes ====================

    /// @dev The target marker's key: kind 0x03, then the first 23 bytes of the target's hash.
    function _targetKey(bytes32 target) private pure returns (uint192) {
        return uint192(3) << 184 | uint192(uint256(target) >> 72);
    }

    /// @dev One change of the account and the two markers of the target it leads to.
    function _change(uint64 version, bytes32 target, bytes memory change) private view returns (bytes memory) {
        address[] memory targets = new address[](1);
        bytes[] memory data = new bytes[](1);
        targets[0] = account;
        data[0] = change;
        return _withMarkers(version, target, targets, data, 1);
    }

    /// @dev The first `count` calls, then the version marker and the target marker.
    function _withMarkers(uint64 version, bytes32 target, address[] memory targets, bytes[] memory data, uint256 count)
        private
        view
        returns (bytes memory)
    {
        address[] memory allTargets = new address[](count + 2);
        bytes[] memory allData = new bytes[](count + 2);
        for (uint256 i = 0; i < count; i++) {
            (allTargets[i], allData[i]) = (targets[i], data[i]);
        }
        (allTargets[count], allTargets[count + 1]) = (account, account);
        allData[count] = abi.encodeCall(IKernelV4Target.setNonce, (VERSION_KEY, version));
        allData[count + 1] = abi.encodeCall(IKernelV4Target.setNonce, (_targetKey(target), 1));
        return _batch(allTargets, allData);
    }

    function _withoutTargetMarker(uint64 version, bytes memory change) private view returns (bytes memory) {
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        (targets[0], targets[1]) = (account, account);
        data[0] = change;
        data[1] = abi.encodeCall(IKernelV4Target.setNonce, (VERSION_KEY, version));
        return _batch(targets, data);
    }

    function _install(bytes4 id, uint256 key) private view returns (bytes memory) {
        return abi.encodeWithSignature("installModule((uint256,address,bytes,bytes)[])", _device(id, key));
    }

    function _uninstall(KernelInstall memory install) private pure returns (bytes memory) {
        return abi.encodeCall(
            IKernelV4Target.uninstallModule,
            (install.moduleType, install.module, abi.encode(install.moduleData, install.internalData))
        );
    }

    // ==================== Operations ====================

    function _rootCall(bytes memory callData) private view returns (PackedUserOperation memory op) {
        op = _op(account, ENTRY_POINT.getNonce(account, 0), "", callData);
        op.signature = _passkeyRootSignature(address(rootValidator), op, ROOT_KEY);
    }

    function _deviceCall(bytes4 id, uint256 key, bytes memory callData)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(account, ENTRY_POINT.getNonce(account, uint192(_permissionNonce(id, 0, false) >> 64)), "", callData);
        op.signature = _permissionSignature(1, _webAuthnSignature(key, _signingHash(op)));
    }

    /// @dev A device's first operation: Kernel installs it from its approval while validating.
    function _selfInstall(Approval memory approval, bytes4 id, uint256 key, bytes memory callData)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(account, SELF_INSTALL_MODE << 248 | _permissionNonce(id, 0, false), "", callData);
        op.signature = _enableSignature(
            approval.nonce,
            approval.installs,
            approval.signature,
            _permissionSignature(1, _webAuthnSignature(key, _signingHash(op)))
        );
    }

    // ==================== The account ====================

    function _device(bytes4 id, uint256 key) private view returns (KernelInstall[] memory installs) {
        installs = new KernelInstall[](2);
        installs[0] = _policyInstall(id, address(devicePolicy), "");
        installs[1] = _signerInstall(id, address(webAuthnSigner), _webAuthnInstallData(key));
    }

    function _approvalKey(bytes4 id) private pure returns (uint192) {
        return uint192(1) << 184 | uint192(uint32(id)) << 152;
    }

    function _approve(uint256 rootKey, bytes4 id, uint256 deviceKey) private view returns (Approval memory approval) {
        approval.nonce = uint256(_approvalKey(id)) << 64;
        approval.installs = _device(id, deviceKey);
        bytes32[] memory hashes = new bytes32[](approval.installs.length);
        for (uint256 i = 0; i < hashes.length; i++) {
            hashes[i] = keccak256(
                abi.encode(
                    INSTALL_TYPEHASH,
                    approval.installs[i].moduleType,
                    approval.installs[i].module,
                    keccak256(approval.installs[i].moduleData),
                    keccak256(approval.installs[i].internalData)
                )
            );
        }
        approval.signature = _passkeyRootMessageSignature(
            address(rootValidator),
            account,
            _typedDataHash(
                keccak256(abi.encode(ANY_CHAIN_DOMAIN_TYPEHASH, keccak256("Kernel"), keccak256("0.4.0"), account)),
                keccak256(abi.encode(INSTALL_PACKAGES_TYPEHASH, approval.nonce, keccak256(abi.encodePacked(hashes))))
            ),
            rootKey
        );
    }

    function _kernel() private view returns (IKernelV4Target) {
        return IKernelV4Target(account);
    }

    /// @dev The version the chain holds: the version key's sequence.
    function _version() private view returns (uint64) {
        return uint64(_kernel().nonce(VERSION_KEY));
    }

    /// @dev Whether the chain was brought to exactly this target.
    function _holds(bytes32 target) private view returns (bool) {
        return uint64(_kernel().nonce(_targetKey(target))) == 1;
    }

    function _installed(bytes4 id) private view returns (bool) {
        return _kernel().validationInfo(bytes21(abi.encodePacked(bytes1(0x02), id))).installed;
    }
}
