// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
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

    function installModule(bool replayable, uint256 nonce, KernelInstall[] calldata packages, bytes calldata signature)
        external
        payable;
    function nonce(uint192 key) external view returns (uint256);
    function setNonce(uint192 key, uint64 sequence) external payable;
    function validNonceFrom() external view returns (uint64);
    function validationInfo(bytes21 validationId) external view returns (ValidationInfo memory);
}

interface IEntryPointNonces {
    function incrementNonce(uint192 key) external;
}

/// @dev The account's target, as a chain records it. A change to the account's settings (a passkey
///      added or removed, its recovery) names the target it leads to, and the same batch writes
///      two markers with Kernel's own `setNonce`, on install-nonce keys reserved for it:
///
///      - the version marker, `[1B 0x02][23B zero]`: its sequence is the target's version. Kernel
///        refuses to lower a key or leave it where it stands, so a batch that carries an older
///        or equal version reverts whole, and a chain never goes back;
///      - the target marker, `[1B 0x03][first 23B of the target's hash]`, set to 1: the chain
///        holds exactly this target, not merely one of this version.
///
///      Both sit in the operation's calldata, which the passkey signs: the signature names the
///      version and the target's hash, and serves no other target. The keys' first byte keeps
///      them apart from key 0, where the root's install approvals (app grants) count.
///
///      `account` is created with its first passkey and adds a second as an owner of its root.
contract AccountTargetMarkerTest is KernelV4Harness {
    bytes4 private constant APP_ID = 0xa9910001;
    bytes4 private constant RECOVERY_ID = 0x4ec00001;
    /// @dev The passkey the account is created with.
    uint256 private constant ROOT_KEY = 0xA11CE;
    /// @dev The passkey `setUp` adds to the root.
    uint256 private constant SECOND_KEY = 0x5EC0;
    /// @dev Passkeys the changes add or remove.
    uint256 private constant NEW_KEY = 0x2E3;
    uint256 private constant LATER_KEY = 0x1A7E;
    uint256 private constant REMOVED_KEY = 0x2E30;
    uint256 private constant APP_KEY = 0xA99;
    uint256 private constant RECOVERY_KEY = 0x4EC0;
    /// @dev The version marker's key: kind 0x02, nothing else.
    uint192 private constant VERSION_KEY = uint192(2) << 184;

    WeightedValidator private rootValidator;
    DenySignaturePolicy private policy;
    WebAuthnSigner private webAuthnSigner;
    address private account;
    address private stranger = makeAddr("stranger");

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        policy = new DenySignaturePolicy();
        webAuthnSigner = new WebAuthnSigner();
        KernelInstall[] memory packages = new KernelInstall[](1);
        packages[0] = _rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY));
        account = kernelFactory.deploy(packages, 0);
        _addPasskeyOwner(address(rootValidator), account, SECOND_KEY);
    }

    // ==================== The markers ====================

    /// @dev A change the creation's passkey signs writes both markers, in the batch that makes the
    ///      change.
    function testAChangeSignedByTheCreationsPasskeyWritesTheMarkers() public {
        bytes32 target = keccak256("target 1");
        assertEq(_version(), 0);
        assertFalse(_holds(target));

        _submit(_rootCall(ROOT_KEY, _change(1, target, _addOwner(NEW_KEY))));

        assertEq(_version(), 1);
        assertTrue(_holds(target));
        assertTrue(_owns(NEW_KEY));
    }

    /// @dev So does one the added passkey signs: every owner changes the account alike.
    function testAChangeSignedByAnAddedPasskeyWritesTheMarkers() public {
        bytes32 target = keccak256("target 1");
        _submit(_rootCall(SECOND_KEY, _change(1, target, _addOwner(NEW_KEY))));

        assertEq(_version(), 1);
        assertTrue(_holds(target));
        assertTrue(_owns(NEW_KEY));
    }

    /// @dev A version may skip ahead: a chain that missed targets takes the latest in one step.
    function testAChainTakesALaterTargetInOneStep() public {
        _submit(_rootCall(ROOT_KEY, _change(1, keccak256("target 1"), _addOwner(NEW_KEY))));
        bytes32 target = keccak256("target 7");
        _submit(_rootCall(ROOT_KEY, _change(7, target, _addOwner(LATER_KEY))));

        assertEq(_version(), 7);
        assertTrue(_holds(target));
        assertTrue(_owns(LATER_KEY));
        // The earlier target's marker stays: it says the chain held it once, not that it does.
        assertTrue(_holds(keccak256("target 1")));
    }

    /// @dev Kernel refuses a version that is not above the chain's: the whole batch reverts, the
    ///      change beside the marker included. An older target cannot be put back, and the same
    ///      version cannot be given another target.
    function testAnOlderOrEqualVersionRevertsTheWholeChange() public {
        _submit(_rootCall(ROOT_KEY, _change(5, keccak256("target 5"), _addOwner(NEW_KEY))));

        for (uint64 version = 4; version <= 5; version++) {
            bytes32 stale = keccak256(abi.encode("another target", version));
            PackedUserOperation memory op = _rootCall(ROOT_KEY, _change(version, stale, _addOwner(LATER_KEY)));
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
            assertFalse(_owns(LATER_KEY));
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
        _submit(_rootCall(ROOT_KEY, _change(1, target, _addOwner(NEW_KEY))));
        vm.startPrank(account);
        vm.expectRevert(IKernelV4Target.InvalidNonce.selector);
        _kernel().setNonce(_targetKey(target), 1);
        vm.stopPrank();
    }

    // ==================== What the markers leave alone ====================

    /// @dev The markers' keys are their own: writing them moves neither key 0, where the root's
    ///      install approvals count, nor Kernel's floor, and an app grant's approval signed before
    ///      still installs after. Spending or burning key 0 does not move the markers either.
    function testTheMarkersDisturbNoApprovalAndNoFloor() public {
        uint256 installNonce = _kernel().nonce(0);
        KernelInstall[] memory grant = _permission(APP_ID, APP_KEY);
        bytes memory approval = _passkeyRootMessageSignature(
            address(rootValidator), account, _installDigest(account, installNonce, grant), ROOT_KEY
        );
        bytes32 target = keccak256("target 3");
        _submit(_rootCall(ROOT_KEY, _change(3, target, _addOwner(NEW_KEY))));

        assertEq(_kernel().nonce(0), installNonce);
        assertEq(_kernel().validNonceFrom(), 0);
        // Anyone hands the approval in, and it installs the grant.
        vm.prank(stranger);
        _kernel().installModule(false, installNonce, grant, approval);
        assertTrue(_installed(APP_ID));
        assertEq(_kernel().nonce(0), installNonce + 1);

        // Key 0 burned past it: the markers stand.
        vm.prank(account);
        _kernel().setNonce(0, 9);
        assertEq(_version(), 3);
        assertTrue(_holds(target));
        assertEq(uint64(_kernel().nonce(VERSION_KEY)), 3);
        assertEq(_kernel().nonce(VERSION_KEY) >> 64, VERSION_KEY);
    }

    /// @dev The marker keys never meet key 0 or each other: a first byte of 0x02 or 0x03.
    function testTheReservedKeysCannotCollide(bytes32 target) public pure {
        assertEq(VERSION_KEY >> 184, 2);
        assertEq(_targetKey(target) >> 184, 3);
        assertTrue(VERSION_KEY != 0 && _targetKey(target) != 0);
    }

    // ==================== The signature names the target ====================

    /// @dev The passkey signs the operation's calldata, which holds the version and the target's
    ///      hash. The same signature under another target, another version, or with a marker
    ///      left out is no signature: EntryPoint refuses the operation (AA24) and nothing runs.
    function testASignatureServesOneTargetAndOneVersion() public {
        bytes32 target = keccak256("target 1");
        PackedUserOperation memory signed = _rootCall(ROOT_KEY, _change(1, target, _addOwner(NEW_KEY)));

        bytes[3] memory forged = [
            _change(1, keccak256("another target"), _addOwner(NEW_KEY)),
            _change(2, target, _addOwner(NEW_KEY)),
            _withoutTargetMarker(1, _addOwner(NEW_KEY))
        ];
        for (uint256 i = 0; i < forged.length; i++) {
            PackedUserOperation memory op = _op(account, signed.nonce, "", forged[i]);
            op.signature = signed.signature;
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _submit(op);
        }
        assertEq(_version(), 0);
        assertFalse(_owns(NEW_KEY));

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

    /// @dev A passkey as a target names it: its credential id hash and its uncompressed key.
    struct Passkey {
        bytes32 credentialIdHash;
        bytes publicKey;
    }

    /// @dev A removed passkey as a target names it, with the version that removed it.
    struct Removed {
        bytes32 credentialIdHash;
        bytes publicKey;
        uint64 version;
    }

    /// @dev An owner's key as the SDK holds it: a passkey's `0x04 ‖ x ‖ y`, then its leanSPHINCS key.
    function _key(uint256 x, uint256 y, uint256 leanSphincs) private pure returns (bytes memory) {
        return abi.encodePacked(bytes1(0x04), x, y, leanSphincs);
    }

    /// @dev What `@slicekit/wallet` hashes and builds for a target, as these tests write it: the
    ///      same literals are asserted in the SDK's `accountTargetEncoding.test.ts`. The
    ///      account, the passkeys and the guardians are placeholders; the recovery's permission
    ///      id is derived as the SDK derives it for those guardians' first setup.
    function testTheWalletSdksTargetHashAndMarkersAreTheOnesAChainRecords() public view {
        address account = 0x2222222222222222222222222222222222222222;
        Passkey memory root = Passkey(bytes32(uint256(type(uint256).max) / 255 * 0xaa), _key(3, 4, 5));
        Passkey memory second = Passkey(bytes32(uint256(type(uint256).max) / 255 * 0xbb), _key(5, 6, 7));
        assertEq(VERSION_KEY, 0x020000000000000000000000000000000000000000000000);

        // A target that names one owner and nothing else, at version 1.
        Passkey[] memory owners = new Passkey[](1);
        owners[0] = root;
        bytes32 bare = _targetHash(account, 1, owners, bytes32(0), new Removed[](0));
        assertEq(bare, 0xa43083268f65ed7608596ebdc665cbd0415bc32dcb31fcfce205d08256ec309b);
        assertEq(_targetKey(bare), 0x03a43083268f65ed7608596ebdc665cbd0415bc32dcb31fc);
        assertEq(
            abi.encodeCall(IKernelV4Target.setNonce, (VERSION_KEY, 1)),
            hex"7adc576e00000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"
        );
        assertEq(
            abi.encodeCall(IKernelV4Target.setNonce, (_targetKey(bare), 1)),
            hex"7adc576e000000000000000003a43083268f65ed7608596ebdc665cbd0415bc32dcb31fc0000000000000000000000000000000000000000000000000000000000000001"
        );

        // Version 7: two owners, a recovery of two guardians and three removals, each list in its
        // canonical order (owners by owner id, guardians and removals ascending).
        owners = new Passkey[](2);
        (owners[0], owners[1]) = (root, second);
        address[] memory guardians = new address[](2);
        (guardians[0], guardians[1]) =
        (0x4444444444444444444444444444444444444444, 0x5555555555555555555555555555555555555555);
        uint24[] memory weights = new uint24[](2);
        (weights[0], weights[1]) = (2, 1);
        bytes4 recoveryId = _recoveryPermissionId(guardians, weights, 2);
        assertEq(recoveryId, bytes4(0xc177f99e));
        Removed[] memory removed = new Removed[](3);
        removed[0] = Removed(bytes32(uint256(type(uint256).max) / 255 * 0x0f), _key(0x0f, 0x0f, 0x0f), 5);
        removed[1] = Removed(bytes32(uint256(type(uint256).max) / 255 * 0x11), _key(0x11, 0x11, 0x11), 3);
        removed[2] = Removed(bytes32(uint256(type(uint256).max) / 255 * 0x12), _key(0x12, 0x12, 0x12), 6);
        bytes32 full =
            _targetHash(account, 7, owners, keccak256(abi.encode(recoveryId, guardians, weights, uint24(2))), removed);
        assertEq(full, 0x2f84dd183cfb548ced6149e2389c02c8a65d6f39feb2cf41a9006d85a34e17fd);
        assertEq(_targetKey(full), 0x032f84dd183cfb548ced6149e2389c02c8a65d6f39feb2cf);
        assertEq(
            abi.encodeCall(IKernelV4Target.setNonce, (VERSION_KEY, 7)),
            hex"7adc576e00000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007"
        );
        assertEq(
            abi.encodeCall(IKernelV4Target.setNonce, (_targetKey(full), 1)),
            hex"7adc576e0000000000000000032f84dd183cfb548ced6149e2389c02c8a65d6f39feb2cf0000000000000000000000000000000000000000000000000000000000000001"
        );
    }

    /// @dev A recovery's permission id, as the wallet SDK derives it (`createRecoveryPermission`)
    ///      for a configuration's first setup: the first four bytes of the hash of its policies
    ///      (ScopedCallPolicy admitting `createProposal` and the root's rotation, then
    ///      TimelockPolicy at three days and thirty, each its address and install data), its
    ///      signer (WeightedSigner) and the guardians it holds under the generation's salt, zero.
    ///      The modules are at the addresses Slice's manifest pins.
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
                    vm.parseJsonAddress(manifest, ".contracts.weightedSigner.address"),
                    abi.encode(guardians, weights, threshold, bytes32(0))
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
        address account,
        uint64 version,
        Passkey[] memory owners,
        bytes32 recoveryHash,
        Removed[] memory removed
    ) private pure returns (bytes32) {
        string memory tag = "slice-id-account-target-v1";
        return keccak256(
            abi.encode(
                tag, account, version, keccak256(abi.encode(owners)), recoveryHash, keccak256(abi.encode(removed))
            )
        );
    }

    // ==================== Bringing a chain to the target ====================

    /// @dev A chain several targets behind, brought to the target by one operation of an owner it
    ///      holds, from the chain's own state: it removes a passkey removed since that the chain
    ///      still holds, adds the passkey the chain lacks, sets the recovery method (a permission
    ///      of its own stands in for it: the real one is installed by the same call) and writes the
    ///      markers. The same batch burns a recovery request's key at EntryPoint (both of its
    ///      operations): the target lists no stopped request, the caller holds the stop beside it.
    ///      Seven calls, under the ten a batch may hold.
    function testAnOwnersOneOperationBringsTheChainToTheTarget() public {
        // The chain as it was left: at target 2, still holding the passkey removed since.
        _submit(_rootCall(ROOT_KEY, _change(2, keccak256("target 2"), _addOwner(REMOVED_KEY))));
        bytes32 target = keccak256("target 6");
        // A stop the caller holds beside the target: the request's EntryPoint key, as any 192 bits.
        uint192 requestKey = uint192(0x40) << 184 | 0xbeef;

        address[] memory targets = new address[](5);
        bytes[] memory data = new bytes[](5);
        (targets[0], data[0]) =
        (address(rootValidator), abi.encodeCall(WeightedValidator.removeOwner, (_passkeyOwner(REMOVED_KEY))));
        (targets[1], data[1]) = (address(rootValidator), _addOwner(NEW_KEY));
        (targets[2], data[2]) = (account, _install(RECOVERY_ID, RECOVERY_KEY));
        (targets[3], data[3]) = (address(ENTRY_POINT), abi.encodeCall(IEntryPointNonces.incrementNonce, (requestKey)));
        (targets[4], data[4]) = (address(ENTRY_POINT), abi.encodeCall(IEntryPointNonces.incrementNonce, (requestKey)));
        bytes memory catchUp = _withMarkers(6, target, targets, data, 5);

        _submit(_rootCall(SECOND_KEY, catchUp));

        assertFalse(_owns(REMOVED_KEY));
        assertTrue(_owns(NEW_KEY));
        assertTrue(_owns(ROOT_KEY) && _owns(SECOND_KEY));
        assertTrue(_installed(RECOVERY_ID));
        assertEq(ENTRY_POINT.getNonce(account, requestKey), uint256(requestKey) << 64 | 2);
        assertEq(_version(), 6);
        assertTrue(_holds(target));
    }

    // ==================== Changes ====================

    /// @dev The target marker's key: kind 0x03, then the first 23 bytes of the target's hash.
    function _targetKey(bytes32 target) private pure returns (uint192) {
        return uint192(3) << 184 | uint192(uint256(target) >> 72);
    }

    /// @dev One owner change of the account's root and the two markers of the target it leads to.
    function _change(uint64 version, bytes32 target, bytes memory change) private view returns (bytes memory) {
        address[] memory targets = new address[](1);
        bytes[] memory data = new bytes[](1);
        targets[0] = address(rootValidator);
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
        (targets[0], targets[1]) = (address(rootValidator), account);
        data[0] = change;
        data[1] = abi.encodeCall(IKernelV4Target.setNonce, (VERSION_KEY, version));
        return _batch(targets, data);
    }

    /// @dev The root's `addOwner` of `key`'s passkey, at weight 1.
    function _addOwner(uint256 key) private pure returns (bytes memory) {
        return abi.encodeCall(WeightedValidator.addOwner, (_passkeyOwner(key), 1));
    }

    function _install(bytes4 id, uint256 key) private view returns (bytes memory) {
        return abi.encodeWithSignature("installModule((uint256,address,bytes,bytes)[])", _permission(id, key));
    }

    // ==================== Operations ====================

    /// @dev `callData` as the root's operation at its next nonce, signed by `key`'s passkey.
    function _rootCall(uint256 key, bytes memory callData) private view returns (PackedUserOperation memory op) {
        op = _op(account, ENTRY_POINT.getNonce(account, 0), "", callData);
        op.signature = _passkeyRootSignature(address(rootValidator), op, key);
    }

    // ==================== The account ====================

    /// @dev A permission of `key`'s passkey that passes every operation.
    function _permission(bytes4 id, uint256 key) private view returns (KernelInstall[] memory installs) {
        installs = new KernelInstall[](2);
        installs[0] = _policyInstall(id, address(policy), "");
        installs[1] = _signerInstall(id, address(webAuthnSigner), _webAuthnInstallData(key));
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

    function _owns(uint256 key) private view returns (bool) {
        return _rootHoldsPasskey(address(rootValidator), account, key);
    }

    function _installed(bytes4 id) private view returns (bool) {
        return _kernel().validationInfo(bytes21(abi.encodePacked(bytes1(0x02), id))).installed;
    }
}
