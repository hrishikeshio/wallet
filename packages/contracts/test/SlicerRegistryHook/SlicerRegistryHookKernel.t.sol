// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {IAccountExecute} from "../../src/interfaces/IAccountExecute.sol";
import {SlicerRegistryHook} from "../../src/hooks/SlicerRegistryHook.sol";
import {
    ScopedCallPolicy,
    Permission,
    ParamCondition,
    ParamRule,
    CallType
} from "../../src/policies/ScopedCallPolicy.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {CallRecorder, IKernelV4Account} from "../utils/KernelV4Harness.sol";
import {IWeightedMessageAccount, WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

interface IKernelV4ValidationInfo {
    struct ValidationInfo {
        uint32 nonce;
        bool installed;
        address scopedExecutionHook;
        address signer;
        address[] policies;
    }

    function validationInfo(bytes21 validationId) external view returns (ValidationInfo memory);
}

interface IKernelV4Modules {
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
}

/// @dev SliceCore's registry of Slicers by id, etched at SliceCore's address.
contract MockSliceCore {
    mapping(uint256 slicerId => address) public slicers;

    function register(uint256 slicerId, address slicer) external {
        slicers[slicerId] = slicer;
    }
}

/// @dev A Slicer's id, in storage as Slice's Slicer keeps it, and its two management calls that take any target.
contract MockSlicer {
    uint128 public slicerId;
    uint256 public releases;
    uint256 public currencyAdditions;

    constructor(uint128 id) {
        slicerId = id;
    }

    function release(address, address, bool) external {
        releases++;
    }

    function _addCurrencies(address[] calldata) external {
        currencyAdditions++;
    }
}

/// @dev SlicerRegistryHook on Kernel v4 as a store-management permission's scoped hook: ScopedCallPolicy
///      rules that let `release` and `_addCurrencies` reach any target (the zero address), as the
///      wallet SDK writes them, DenySignaturePolicy, and the key's signer. The hook called directly is
///      in SlicerRegistryHook.t.sol.
contract SlicerRegistryHookKernelTest is WeightedOwnersFixture {
    address private constant SLICE_CORE = 0x5Cef0380cE0aD3DAEefef8bDb85dBDeD7965adf9;
    /// @dev The same permission without DenySignaturePolicy.
    bytes4 private constant UNGUARDED = 0xa1100002;
    uint256 private constant POLICIES = 2;
    address private constant CURRENCY = address(0xC0FFEE);

    SlicerRegistryHook private hook;
    ScopedCallPolicy private calls;
    DenySignaturePolicy private deny;
    CallRecorder private recorder;
    MockSlicer private slicer;
    MockSlicer private impostor;
    address private account;

    function setUp() public {
        _deployKernelV4();
        _owners();
        hook = new SlicerRegistryHook();
        calls = new ScopedCallPolicy();
        deny = new DenySignaturePolicy();
        recorder = new CallRecorder();
        vm.etch(SLICE_CORE, address(new MockSliceCore()).code);
        slicer = new MockSlicer(7);
        impostor = new MockSlicer(7);
        MockSliceCore(SLICE_CORE).register(7, address(slicer));

        // The release rule names the account, so the permission is installed once the account exists.
        KernelInstall[] memory root = new KernelInstall[](1);
        root[0] = _rootInstall(address(validator), _config(BOB, 1));
        account = kernelFactory.deploy(root, 0);
        vm.startPrank(account);
        IKernelV4Account(account).installModule(_management(PERMISSION, true));
        IKernelV4Account(account).installModule(_management(UNGUARDED, false));
        vm.stopPrank();
    }

    function testThePermissionCarriesTheHook() public view {
        IKernelV4ValidationInfo.ValidationInfo memory info = _validationInfo(PERMISSION);
        assertTrue(info.installed);
        assertEq(info.scopedExecutionHook, address(hook));
        assertEq(info.signer, address(signer));
        assertEq(info.policies.length, POLICIES);
        assertEq(info.policies[0], address(calls));
        assertEq(info.policies[1], address(deny));
        assertTrue(hook.initialized(_hookId(PERMISSION), account));
    }

    function testManagementCallsOnACanonicalSlicerExecute() public {
        _submit(_managementOp(_release(address(slicer))));
        assertEq(slicer.releases(), 1);
        _submit(_managementOp(_addCurrencies(address(slicer))));
        assertEq(slicer.currencyAdditions(), 1);

        address[] memory targets = new address[](2);
        targets[0] = address(slicer);
        targets[1] = address(recorder);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(MockSlicer.release, (account, CURRENCY, true));
        data[1] = abi.encodeCall(CallRecorder.other, (1));
        _submit(_managementOp(_batch(targets, data)));
        assertEq(slicer.releases(), 2);
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
    }

    /// @dev The call rules pass a call to any target, so the operation validates and is included: its execution
    ///      reverts on the hook's check, before any call runs, and the account's nonce is spent.
    function testACallAimedAtANonCanonicalContractRevertsInExecution() public {
        PackedUserOperation memory op = _managementOp(_release(address(impostor)));
        _expectExecutionRevert(op);
        _submit(op);
        assertEq(impostor.releases(), 0);
        assertEq(uint64(ENTRY_POINT.getNonce(account, _nonceKey(PERMISSION))), 1);

        // In a batch, the canonical call beside it does not run either.
        address[] memory targets = new address[](2);
        targets[0] = address(slicer);
        targets[1] = address(impostor);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(MockSlicer.release, (account, CURRENCY, true));
        data[1] = abi.encodeCall(MockSlicer._addCurrencies, (new address[](0)));
        op = _managementOp(_batch(targets, data));
        _expectExecutionRevert(op);
        _submit(op);
        assertEq(slicer.releases(), 0);
        assertEq(impostor.currencyAdditions(), 0);
    }

    /// @dev Kernel runs a scoped hook only within `executeUserOp`, so it refuses a permission's operation that calls
    ///      `execute` directly.
    function testAnOperationWithoutTheExecutionWrapperIsRefusedInValidation() public {
        PackedUserOperation memory op = _signed(
            _op(account, ENTRY_POINT.getNonce(account, _nonceKey(PERMISSION)), "", _release(address(impostor)))
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSignature("UnauthorizedCallData()")
            )
        );
        _submit(op);
        assertEq(impostor.releases(), 0);
        assertEq(uint64(ENTRY_POINT.getNonce(account, _nonceKey(PERMISSION))), 0);
    }

    /// @dev The hook takes no part in ERC-1271: the same key signs for the account through the same permission
    ///      without DenySignaturePolicy, and signs nothing with it.
    function testThePermissionSignsNoMessage() public view {
        bytes32 hash = keccak256("sign in");
        bytes32 digest = _typedDataHash(
            _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), hash))
        );
        assertEq(IWeightedMessageAccount(account).isValidSignature(hash, _message(UNGUARDED, 1, digest)), MAGIC);
        assertEq(
            IWeightedMessageAccount(account).isValidSignature(hash, _message(PERMISSION, POLICIES, digest)), INVALID
        );
    }

    /// @dev The permission's validation reads no Slicer and no SliceCore: the hook doesn't run in it, and each module
    ///      that does keeps to storage associated with the account, as ERC-7562 requires of an unstaked account.
    function testValidationTouchesOnlyAccountAssociatedStorage() public {
        Vm.DebugStep[] memory steps = _traceValidation(_managementOp(_release(address(slicer))));
        address[3] memory modules = [address(calls), address(deny), address(signer)];
        for (uint256 i; i < modules.length; i++) {
            Erc7562Trace.Report memory report = Erc7562Trace.inspect(steps, account, modules[i]);
            assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
            assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
        }
        assertGt(Erc7562Trace.inspect(steps, account, address(calls)).reads, 0);
        address[3] memory untouched = [address(hook), SLICE_CORE, address(slicer)];
        for (uint256 i; i < steps.length; i++) {
            for (uint256 j; j < untouched.length; j++) {
                assertTrue(steps[i].contractAddr != untouched[j], vm.toString(untouched[j]));
            }
        }
    }

    /// @dev The root revokes the permission module by module, the hook with its id alone and the signer last.
    function testRevokingThePermissionRemovesTheHookWithIt() public {
        KernelInstall[] memory installs = _management(PERMISSION, true);
        address[] memory targets = new address[](installs.length);
        bytes[] memory data = new bytes[](installs.length);
        // The hook first, then DenySignaturePolicy and the call rules, then the signer.
        uint256[4] memory order = [uint256(3), 1, 0, 2];
        for (uint256 i; i < installs.length; i++) {
            KernelInstall memory install = installs[order[i]];
            targets[i] = account;
            data[i] = abi.encodeCall(
                IKernelV4Modules.uninstallModule,
                (install.moduleType, install.module, abi.encode(install.moduleData, install.internalData))
            );
        }
        PackedUserOperation memory removal = _op(account, ENTRY_POINT.getNonce(account, 0), "", _batch(targets, data));
        removal.signature = _rootSignature(removal, BOB, 1, _configHash(BOB, 1));
        _submit(removal);

        IKernelV4ValidationInfo.ValidationInfo memory info = _validationInfo(PERMISSION);
        assertFalse(info.installed);
        assertEq(info.scopedExecutionHook, address(0));
        assertEq(info.policies.length, 0);
        assertFalse(hook.initialized(_hookId(PERMISSION), account));
        // The account's other permission keeps its own.
        assertTrue(hook.initialized(_hookId(UNGUARDED), account));
        assertTrue(hook.isInitialized(account));

        PackedUserOperation memory op = _managementOp(_release(address(slicer)));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSignature("InvalidVid(bytes21)", _validationId(PERMISSION))
            )
        );
        _submit(op);
        assertEq(slicer.releases(), 0);
    }

    /// @dev A store-management permission's modules, in install order: the call rules, DenySignaturePolicy (unless
    ///      left out for comparison), the key's signer and the hook.
    function _management(bytes4 id, bool refusesSignatures) private view returns (KernelInstall[] memory installs) {
        ParamRule[] memory releaseRules = new ParamRule[](2);
        releaseRules[0] = ParamRule(ParamCondition.EQUAL, 0, _word(bytes32(uint256(uint160(account)))));
        releaseRules[1] = ParamRule(ParamCondition.EQUAL, 64, _word(bytes32(uint256(1))));
        Permission[] memory rules = new Permission[](3);
        rules[0] = Permission(CallType.wrap(0), address(0), MockSlicer._addCurrencies.selector, 0, new ParamRule[](0));
        rules[1] = Permission(CallType.wrap(0), address(0), MockSlicer.release.selector, 0, releaseRules);
        rules[2] = Permission(CallType.wrap(0), address(recorder), CallRecorder.other.selector, 0, new ParamRule[](0));

        installs = new KernelInstall[](refusesSignatures ? 4 : 3);
        uint256 next;
        installs[next++] = _policyInstall(id, address(calls), abi.encode(rules));
        if (refusesSignatures) installs[next++] = _policyInstall(id, address(deny), "");
        installs[next++] = _signerInstall(id, address(signer), _config(CAROL, 2));
        installs[next] =
            KernelInstall(11, address(hook), bytes.concat(_hookId(id)), abi.encodePacked(hex"0102", id, bytes16(0)));
    }

    function _validationId(bytes4 id) private pure returns (bytes21) {
        return bytes21(abi.encodePacked(bytes1(0x02), id));
    }

    function _validationInfo(bytes4 id) private view returns (IKernelV4ValidationInfo.ValidationInfo memory) {
        return IKernelV4ValidationInfo(account).validationInfo(_validationId(id));
    }

    function _word(bytes32 value) private pure returns (bytes32[] memory words) {
        words = new bytes32[](1);
        words[0] = value;
    }

    function _hookId(bytes4 id) private pure returns (bytes32) {
        return bytes32(abi.encodePacked(hex"0102", id, bytes16(0)));
    }

    function _nonceKey(bytes4 id) private pure returns (uint192) {
        return uint192(_permissionNonce(id, 0, false) >> 64);
    }

    function _release(address target) private view returns (bytes memory) {
        return _single(target, 0, abi.encodeCall(MockSlicer.release, (account, CURRENCY, true)));
    }

    function _addCurrencies(address target) private pure returns (bytes memory) {
        address[] memory currencies = new address[](1);
        currencies[0] = CURRENCY;
        return _single(target, 0, abi.encodeCall(MockSlicer._addCurrencies, (currencies)));
    }

    /// @dev The permission's next operation, wrapped in `executeUserOp` and signed by its key.
    function _managementOp(bytes memory execution) private view returns (PackedUserOperation memory) {
        return _signed(
            _op(
                account,
                ENTRY_POINT.getNonce(account, _nonceKey(PERMISSION)),
                "",
                bytes.concat(IAccountExecute.executeUserOp.selector, execution)
            )
        );
    }

    function _signed(PackedUserOperation memory op) private view returns (PackedUserOperation memory) {
        op.signature = _permissionSignature(
            POLICIES,
            _one(CAROL, 2, _finalDigest(address(signer), true, _signingHash(op), op.nonce, _configHash(CAROL, 2)))
        );
        return op;
    }

    /// @dev The key's ERC-1271 signature through permission `id`, with an empty slot for each of its policies.
    function _message(bytes4 id, uint256 policies, bytes32 digest) private view returns (bytes memory) {
        return abi.encodePacked(
            bytes1(0x02),
            id,
            _permissionSignature(
                policies, _one(CAROL, 2, _permissionMessage(bytes32(id), digest, _configHash(CAROL, 2)))
            )
        );
    }

    function _expectExecutionRevert(PackedUserOperation memory op) private {
        vm.expectEmit(true, true, false, true, address(ENTRY_POINT));
        emit IEntryPoint.UserOperationRevertReason(
            ENTRY_POINT.getUserOpHash(op),
            account,
            op.nonce,
            abi.encodeWithSelector(SlicerRegistryHook.InvalidExecution.selector)
        );
    }
}
