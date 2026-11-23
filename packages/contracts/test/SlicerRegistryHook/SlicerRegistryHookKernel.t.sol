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
import {CosignedSessionSigner} from "../../src/signers/CosignedSessionSigner.sol";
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
    function isModuleInstalled(uint256 moduleType, address module, bytes calldata additionalContext)
        external
        view
        returns (bool);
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

/// @dev SlicerRegistryHook on Kernel v4 as a store-management permission's scoped hook, with the modules the
///      wallet SDK installs around it: ScopedCallPolicy rules that let `release` and `_addCurrencies` reach any
///      target (the zero address), as the SDK writes them, and CosignedSessionSigner, the 2-of-2 of the key's
///      P-256 session key and Slice's ECDSA co-signer. The hook called directly is in SlicerRegistryHook.t.sol.
contract SlicerRegistryHookKernelTest is WeightedOwnersFixture {
    address private constant SLICE_CORE = 0x5Cef0380cE0aD3DAEefef8bDb85dBDeD7965adf9;
    /// @dev The account's second store-management permission, with its own session key.
    bytes4 private constant OTHER = 0xa1100002;
    uint256 private constant POLICIES = 1;
    address private constant CURRENCY = address(0xC0FFEE);
    /// @dev The permission's P-256 session key, the other permission's, Slice's ECDSA co-signer, and a key that is
    ///      none of them.
    uint256 private constant SESSION = 0x5E5510;
    uint256 private constant OTHER_SESSION = 0x5E5520;
    uint256 private constant CO_SIGNER = 0xC051;
    uint256 private constant STRANGER = 0x57A;
    /// @dev The deadline the session key and the co-signer sign into each operation.
    uint48 private constant VALID_UNTIL = 2_000_000_000;
    bytes32 private constant PROPOSAL_TYPEHASH =
        keccak256("Proposal(address account,bytes32 id,bytes callData,uint256 nonce,uint48 validUntil)");
    bytes32 private constant COSIGN_TYPEHASH = keccak256("CoSign(bytes32 userOperationHash,uint48 validUntil)");

    SlicerRegistryHook private hook;
    ScopedCallPolicy private calls;
    CosignedSessionSigner private cosigned;
    CallRecorder private recorder;
    MockSlicer private slicer;
    MockSlicer private impostor;
    address private account;

    function setUp() public {
        _deployKernelV4();
        _owners();
        hook = new SlicerRegistryHook();
        calls = new ScopedCallPolicy();
        cosigned = new CosignedSessionSigner();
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
        IKernelV4Account(account).installModule(_management(PERMISSION, SESSION));
        IKernelV4Account(account).installModule(_management(OTHER, OTHER_SESSION));
        vm.stopPrank();
    }

    function testThePermissionCarriesTheHook() public view {
        IKernelV4ValidationInfo.ValidationInfo memory info = _validationInfo(PERMISSION);
        assertTrue(info.installed);
        assertEq(info.scopedExecutionHook, address(hook));
        assertEq(info.signer, address(cosigned));
        assertEq(info.policies.length, POLICIES);
        assertEq(info.policies[0], address(calls));
        assertTrue(hook.initialized(_hookId(PERMISSION), account));

        (uint256 x, uint256 y) = vm.publicKeyP256(SESSION);
        (uint256 sessionX, uint256 sessionY, address coSigner, bool initialized) = cosigned.configuration(ID, account);
        assertTrue(initialized);
        assertEq(sessionX, x);
        assertEq(sessionY, y);
        assertEq(coSigner, vm.addr(CO_SIGNER));
    }

    /// @dev Kernel keys a validation's scoped hook by its target, the scope and the permission's ValidationId, which
    ///      is how the wallet SDK asks whether a key's hook is installed (`getKernelPermissionInstallContext`).
    function testKernelFindsTheHookByItsTarget() public view {
        IKernelV4Modules modules = IKernelV4Modules(account);
        assertTrue(modules.isModuleInstalled(11, address(hook), abi.encodePacked(hex"01", _validationId(PERMISSION))));
        // Not by the permission's id alone, nor under a permission the account never installed.
        assertFalse(modules.isModuleInstalled(11, address(hook), abi.encodePacked(PERMISSION)));
        assertFalse(
            modules.isModuleInstalled(11, address(hook), abi.encodePacked(hex"01", _validationId(bytes4(0xa1100003))))
        );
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

    /// @dev The session key can't act alone: its proposal with a co-signature by a key other than Slice's
    ///      co-signer fails the signer's check, and nothing runs.
    function testAnOperationCoSignedByAnotherKeyIsRefusedInValidation() public {
        PackedUserOperation memory op = _cosigned(_unsigned(_release(address(slicer))), STRANGER, VALID_UNTIL);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        assertEq(slicer.releases(), 0);
        assertEq(uint64(ENTRY_POINT.getNonce(account, _nonceKey(PERMISSION))), 0);
    }

    /// @dev The signer returns the deadline both keys signed as the operation's `validUntil`, so EntryPoint refuses
    ///      the operation once it has passed, and nothing runs. Until then the same operation is accepted.
    function testAnOperationPastItsCoSignatureDeadlineIsRefused() public {
        PackedUserOperation memory op = _managementOp(_release(address(slicer)));
        vm.warp(uint256(VALID_UNTIL) + 1);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _submit(op);
        assertEq(slicer.releases(), 0);
        assertEq(uint64(ENTRY_POINT.getNonce(account, _nonceKey(PERMISSION))), 0);

        vm.warp(VALID_UNTIL);
        _submit(op);
        assertEq(slicer.releases(), 1);
    }

    /// @dev Kernel accepts a permission's ERC-1271 signature that its policies and signer accept. The call rules let
    ///      every one through and CosignedSessionSigner refuses each, so the permission signs no message for the
    ///      account, even with both its keys' signatures of it.
    function testThePermissionsMessageSignatureIsRefusedByItsSigner() public {
        bytes32 hash = keccak256("sign in");
        bytes32 digest = _typedDataHash(
            _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), hash))
        );
        bytes memory signature =
            bytes.concat(_sessionSignature(digest), _ecdsaSignature(CO_SIGNER, digest), bytes6(VALID_UNTIL));

        vm.startPrank(account);
        assertEq(calls.checkSignaturePolicy(ID, address(this), digest, ""), 0);
        assertEq(cosigned.checkSignature(ID, address(this), digest, signature), INVALID);
        vm.stopPrank();
        assertEq(
            IWeightedMessageAccount(account)
                .isValidSignature(
                    hash, bytes.concat(bytes1(0x02), PERMISSION, _permissionSignature(POLICIES, signature))
                ),
            INVALID
        );
    }

    /// @dev The permission's validation reads no Slicer and no SliceCore: the hook doesn't run in it, and each module
    ///      that does keeps to storage associated with the account, as ERC-7562 requires of an unstaked account.
    function testValidationTouchesOnlyAccountAssociatedStorage() public {
        Vm.DebugStep[] memory steps = _traceValidation(_managementOp(_release(address(slicer))));
        address[2] memory modules = [address(calls), address(cosigned)];
        for (uint256 i; i < modules.length; i++) {
            Erc7562Trace.Report memory report = Erc7562Trace.inspect(steps, account, modules[i]);
            assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
            assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
            assertGt(report.reads, 0);
        }
        address[3] memory untouched = [address(hook), SLICE_CORE, address(slicer)];
        for (uint256 i; i < steps.length; i++) {
            for (uint256 j; j < untouched.length; j++) {
                assertTrue(steps[i].contractAddr != untouched[j], vm.toString(untouched[j]));
            }
        }
    }

    /// @dev The root revokes the permission module by module, the hook with its id alone and the signer last.
    function testRevokingThePermissionRemovesTheHookWithIt() public {
        KernelInstall[] memory installs = _management(PERMISSION, SESSION);
        address[] memory targets = new address[](installs.length);
        bytes[] memory data = new bytes[](installs.length);
        // The hook first, then the call rules, then the signer.
        uint256[3] memory order = [uint256(2), 0, 1];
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
        (,,, bool initialized) = cosigned.configuration(ID, account);
        assertFalse(initialized);
        // The account's other permission keeps its own.
        assertTrue(hook.initialized(_hookId(OTHER), account));
        assertTrue(hook.isInitialized(account));
        (,,, initialized) = cosigned.configuration(bytes32(OTHER), account);
        assertTrue(initialized);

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

    /// @dev A store-management permission's modules, in the wallet SDK's install order: the call rules, the
    ///      co-signed signer of `session` and Slice's co-signer, and the hook.
    function _management(bytes4 id, uint256 session) private view returns (KernelInstall[] memory installs) {
        ParamRule[] memory releaseRules = new ParamRule[](2);
        releaseRules[0] = ParamRule(ParamCondition.EQUAL, 0, _word(bytes32(uint256(uint160(account)))));
        releaseRules[1] = ParamRule(ParamCondition.EQUAL, 64, _word(bytes32(uint256(1))));
        Permission[] memory rules = new Permission[](3);
        rules[0] = Permission(CallType.wrap(0), address(0), MockSlicer._addCurrencies.selector, 0, new ParamRule[](0));
        rules[1] = Permission(CallType.wrap(0), address(0), MockSlicer.release.selector, 0, releaseRules);
        rules[2] = Permission(CallType.wrap(0), address(recorder), CallRecorder.other.selector, 0, new ParamRule[](0));
        (uint256 x, uint256 y) = vm.publicKeyP256(session);

        installs = new KernelInstall[](3);
        installs[0] = _policyInstall(id, address(calls), abi.encode(rules));
        installs[1] = _signerInstall(id, address(cosigned), abi.encode(x, y, vm.addr(CO_SIGNER)));
        installs[2] =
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

    /// @dev The permission's next operation, wrapped in `executeUserOp` and signed by its session key and Slice's
    ///      co-signer.
    function _managementOp(bytes memory execution) private view returns (PackedUserOperation memory) {
        return _signed(_unsigned(execution));
    }

    function _unsigned(bytes memory execution) private view returns (PackedUserOperation memory) {
        return _op(
            account,
            ENTRY_POINT.getNonce(account, _nonceKey(PERMISSION)),
            "",
            bytes.concat(IAccountExecute.executeUserOp.selector, execution)
        );
    }

    function _signed(PackedUserOperation memory op) private view returns (PackedUserOperation memory) {
        return _cosigned(op, CO_SIGNER, VALID_UNTIL);
    }

    /// @dev CosignedSessionSigner's signature of `op`: the session key's P-256 signature of its proposal, `coSigner`'s
    ///      ECDSA signature of its full hash, and the deadline both sign.
    function _cosigned(PackedUserOperation memory op, uint256 coSigner, uint48 validUntil)
        private
        view
        returns (PackedUserOperation memory)
    {
        bytes32 proposal = _typedDataHash(
            _cosignedDomain(),
            keccak256(abi.encode(PROPOSAL_TYPEHASH, op.sender, ID, keccak256(op.callData), op.nonce, validUntil))
        );
        bytes32 coSign =
            _typedDataHash(_cosignedDomain(), keccak256(abi.encode(COSIGN_TYPEHASH, _signingHash(op), validUntil)));
        op.signature = _permissionSignature(
            POLICIES, bytes.concat(_sessionSignature(proposal), _ecdsaSignature(coSigner, coSign), bytes6(validUntil))
        );
        return op;
    }

    function _cosignedDomain() private view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256("CosignedSessionSigner"),
                keccak256("0.0.1"),
                block.chainid,
                address(cosigned)
            )
        );
    }

    /// @dev The session key's low-s P-256 signature of sha256(`hash`).
    function _sessionSignature(bytes32 hash) private pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = vm.signP256(SESSION, sha256(abi.encodePacked(hash)));
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        return abi.encodePacked(r, s);
    }

    function _ecdsaSignature(uint256 key, bytes32 hash) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return abi.encodePacked(r, s, v);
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
