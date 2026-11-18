// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ScopedCallPolicy, ParamRule, Permission, Status} from "../../src/policies/ScopedCallPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {GuardianSignatures} from "../WeightedOwners/GuardianSignatures.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {CallRecorder, KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IRecoveryModuleLifecycle {
    error InvalidVid(bytes21 validationId);
    error ModuleInstallFailed();

    function installModule(KernelInstall[] calldata installs) external payable;
    function isModuleInstalled(uint256 moduleType, address module, bytes calldata context) external view returns (bool);
    function nonce(uint192 key) external view returns (uint256);
    function uninstallModule(uint256 moduleType, address module, bytes calldata data) external payable;
}

/// @dev Slice ID recovery through Kernel v4 (c960b42) and EntryPoint v0.9 `handleOps`: a
///      one-passkey WeightedValidator root and a recovery permission of ScopedCallPolicy admitting
///      only `createProposal` and the root's rotation, TimelockPolicy, and a 1-of-1
///      WeightedSigner. Every operation is zero-fee and sent by an EOA that pays for it.
contract TimelockPolicyKernelTest is KernelV4Harness {
    bytes4 private constant PERMISSION_ID = 0x7ec0ae42;
    bytes32 private constant ID = bytes32(PERMISSION_ID);
    /// @dev The same recovery method under the id of its next generation.
    bytes4 private constant NEXT_PERMISSION_ID = 0x7ec0ae43;
    uint48 private constant DELAY = 3 days;
    uint48 private constant EXPIRATION = 30 days;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant NEW_ROOT_KEY = 0xB0B;
    uint256 private constant RECOVERY_KEY = 0xC0FFEE;
    uint256 private constant POLICIES = 2;

    WeightedValidator private rootValidator;
    ScopedCallPolicy private callPolicy;
    TimelockPolicy private timelock;
    WeightedSigner private signer;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        callPolicy = new ScopedCallPolicy();
        timelock = new TimelockPolicy();
        signer = new WeightedSigner();
        recorder = new CallRecorder();

        packages.push(_rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY)));
        KernelInstall[] memory method = _method(PERMISSION_ID);
        for (uint256 i = 0; i < method.length; i++) {
            packages.push(method[i]);
        }
        account = _accountAddress(packages, 0);
    }

    // ==================== Recovery ====================

    /// @dev Removing a recovery method ends its permission id for good: ScopedCallPolicy serves a
    ///      removed id never again. Returning to the same
    ///      guardians and delay installs the same modules under the id of the method's next
    ///      generation, which the wallet SDK derives, where every module starts from fresh state
    ///      and the guardians' configuration takes the generation's salt.
    function testAReturningRecoveryMethodInstallsUnderItsNextId() public {
        (PackedUserOperation memory stale,) = _recovery(PERMISSION_ID, false, false);
        _deployAccount();
        _remove(PERMISSION_ID, false);
        assertEq(uint8(callPolicy.status(ID, account)), uint8(Status.Deprecated));

        vm.expectRevert(IRecoveryModuleLifecycle.ModuleInstallFailed.selector);
        vm.prank(account);
        IRecoveryModuleLifecycle(account).installModule(_method(PERMISSION_ID));

        vm.prank(account);
        IRecoveryModuleLifecycle(account).installModule(_method(NEXT_PERMISSION_ID));
        assertEq(uint8(callPolicy.status(bytes32(NEXT_PERMISSION_ID), account)), uint8(Status.Live));
        assertEq(
            signer.configurationHash(bytes32(NEXT_PERMISSION_ID), account), keccak256(_guardians(NEXT_PERMISSION_ID))
        );
        assertEq(timelock.currentEpoch(bytes32(NEXT_PERMISSION_ID), account), 1);

        // What the guardians signed for the removed method serves nothing.
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(
                    IRecoveryModuleLifecycle.InvalidVid.selector, bytes21(abi.encodePacked(bytes1(0x02), PERMISSION_ID))
                )
            )
        );
        _submit(stale);

        _recoverThrough(NEXT_PERMISSION_ID);
    }

    /// @dev Kernel removes a module's authority before its callback and ignores the callback's
    ///      failure, so a removed method can leave its guardians stored under its id. They are
    ///      that id's alone: the next generation installs without any cleanup.
    function testARemovedMethodsLeftoverStateDoesNotHoldBackItsNextId() public {
        _deployAccount();
        _remove(PERMISSION_ID, true);
        (uint24 totalWeight,,) = signer.weightedStorage(ID, account);
        assertEq(totalWeight, 1);
        assertFalse(
            IRecoveryModuleLifecycle(account).isModuleInstalled(6, address(signer), abi.encodePacked(PERMISSION_ID))
        );

        vm.prank(account);
        IRecoveryModuleLifecycle(account).installModule(_method(NEXT_PERMISSION_ID));

        _recoverThrough(NEXT_PERMISSION_ID);
    }

    // ==================== ERC-7562 ====================

    /// @dev A new account's first operation creates it holding its recovery method, so the
    ///      method's modules are installed during validation. All they touch is storage
    ///      associated with the account (ERC-7562 STO-022, through the staked factory).
    function testAnInstallAtAccountCreationStaysInAssociatedStorage() public {
        (PackedUserOperation memory propose,) = _recovery(PERMISSION_ID, false, true);

        _assertInstallStaysInAssociatedStorage(propose);
    }

    /// @dev The same for a method the root approved for a deployed account, installed by the
    ///      method's first operation (Kernel's enable mode).
    function testAnInstallInEnableModeStaysInAssociatedStorage() public {
        KernelInstall[] memory rootOnly = new KernelInstall[](1);
        rootOnly[0] = packages[0];
        account = kernelFactory.deploy(rootOnly, 1);
        KernelInstall[] memory method = _method(PERMISSION_ID);
        PackedUserOperation memory propose = _op(
            account,
            ENABLE_MODE << 248 | _permissionNonce(PERMISSION_ID, 0, false),
            "",
            _single(
                address(timelock),
                0,
                _createProposal(PERMISSION_ID, _rotation(), _permissionNonce(PERMISSION_ID, 1, false))
            )
        );
        uint256 installNonce = IRecoveryModuleLifecycle(account).nonce(0);
        _sign(propose, PERMISSION_ID);
        propose.signature = _enableSignature(
            installNonce,
            method,
            _passkeyRootMessageSignature(
                address(rootValidator), account, _installDigest(account, installNonce, method), ROOT_KEY
            ),
            propose.signature
        );

        _assertInstallStaysInAssociatedStorage(propose);
    }

    function testRecoveryRotatesTheRootOfACounterfactualAccount() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(PERMISSION_ID, false, true);

        _submit(propose);
        (TimelockPolicy.ProposalStatus status, uint256 validAfter,) =
            timelock.getProposal(account, execute.callData, execute.nonce, ID, account);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Pending));
        assertEq(validAfter, block.timestamp + DELAY);

        vm.warp(validAfter + 1);
        _submit(execute);

        (status,,) = timelock.getProposal(account, execute.callData, execute.nonce, ID, account);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Executed));
        assertTrue(_rootIsPasskey(address(rootValidator), account, NEW_ROOT_KEY));

        // The new passkey now signs for the root, and the old one no longer does.
        _submit(_rootCall(NEW_ROOT_KEY, 0));
        assertEq(recorder.callCount(), 1);
        PackedUserOperation memory old = _rootCall(ROOT_KEY, 1);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(old);
    }

    /// @dev Every signature is collected up front: the execution is signed with the proposal, and
    ///      after the delay anyone submits it, paying for it, without a signer coming back.
    function testAPreSignedExecutionIsSubmittedByAnyoneAfterTheDelay() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(PERMISSION_ID, false, true);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);

        submitter = makeAddr("unrelated EOA");
        vm.deal(submitter, 1 ether);
        uint256 balance = submitter.balance;
        _submit(execute);

        (TimelockPolicy.ProposalStatus status,,) =
            timelock.getProposal(account, execute.callData, execute.nonce, ID, account);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Executed));
        assertEq(submitter.balance, balance);
        assertEq(ENTRY_POINT.balanceOf(account), 0);
    }

    /// @dev Replayable mode (nonce bit 0x40): one signature per operation serves every chain. The
    ///      timelock binds each creation to that chain's own EntryPoint hash, which it derives
    ///      itself, so Kernel's chain-agnostic signing hash leaves it unaffected.
    function testReplayableRecoveryRunsOnEveryChain() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(PERMISSION_ID, true, false);
        uint256 initial = vm.snapshotState();

        uint64[3] memory chains = [uint64(1), 8453, 10];
        for (uint256 i = 0; i < chains.length; i++) {
            vm.revertToState(initial);
            vm.chainId(chains[i]);
            _deployAccount();
            _submit(propose);
            vm.warp(block.timestamp + DELAY + 1);
            _submit(execute);
            assertTrue(_rootIsPasskey(address(rootValidator), account, NEW_ROOT_KEY));
        }
    }

    function testExecutionBeforeTheDelayIsNotDue() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(PERMISSION_ID, false, true);
        _submit(propose);

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _submit(execute);
    }

    /// @dev ToB plugins #13: a proposal must not charge the account, or a recovery key could drain
    ///      it through fees. A fee without a paymaster fails validation.
    function testACreationThatChargesTheAccountIsRefused() public {
        vm.deal(account, 1 ether);
        PackedUserOperation memory propose = _op(
            account,
            _permissionNonce(PERMISSION_ID, 0, false),
            _initCode(packages, 0),
            _single(
                address(timelock),
                0,
                _createProposal(PERMISSION_ID, _rotation(), _permissionNonce(PERMISSION_ID, 1, false))
            )
        );
        _withFees(propose, 1 gwei, 2 gwei);
        _sign(propose, PERMISSION_ID);

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(propose);
    }

    /// @dev ToB plugins #5: the proposal is inside the signed calldata, so a relayer cannot swap it.
    function testATamperedProposalFailsTheSignature() public {
        (PackedUserOperation memory propose,) = _recovery(PERMISSION_ID, false, true);
        propose.callData = _single(
            address(timelock),
            0,
            _createProposal(PERMISSION_ID, _recordCall(), _permissionNonce(PERMISSION_ID, 1, false))
        );

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(propose);
    }

    /// @dev The recovery key may propose anything, but ScopedCallPolicy admits only the root's rotation,
    ///      so a proposal of any other call can never execute.
    function testAProposalOutsideTheCallPolicyCannotExecute() public {
        uint256 executionNonce = _permissionNonce(PERMISSION_ID, 1, false);
        PackedUserOperation memory propose = _op(
            account,
            _permissionNonce(PERMISSION_ID, 0, false),
            _initCode(packages, 0),
            _single(address(timelock), 0, _createProposal(PERMISSION_ID, _recordCall(), executionNonce))
        );
        _sign(propose, PERMISSION_ID);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);

        PackedUserOperation memory execute = _op(account, executionNonce, "", _recordCall());
        _sign(execute, PERMISSION_ID);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(ScopedCallPolicy.InvalidCallData.selector)
            )
        );
        _submit(execute);
    }

    // ==================== Helpers ====================

    /// @dev Slice's recovery method under `id`: its two policies, then its guardians' signer.
    function _method(bytes4 id) private view returns (KernelInstall[] memory installs) {
        installs = new KernelInstall[](POLICIES + 1);
        installs[0] = _policyInstall(id, address(callPolicy), _recoveryCallPolicy());
        installs[1] = _policyInstall(id, address(timelock), abi.encode(DELAY, EXPIRATION, address(0)));
        installs[2] = _signerInstall(id, address(signer), _guardians(id));
    }

    /// @dev The recovery key alone, under the salt of the method's generation: the first's, or
    ///      the next's under NEXT_PERMISSION_ID.
    function _guardians(bytes4 id) private pure returns (bytes memory) {
        address[] memory guardians = new address[](1);
        guardians[0] = vm.addr(RECOVERY_KEY);
        uint24[] memory weights = new uint24[](1);
        weights[0] = 1;
        return GuardianSignatures.config(guardians, weights, 1, bytes32(uint256(id == NEXT_PERMISSION_ID ? 1 : 0)));
    }

    /// @dev The account removes the method: its policies, last first, then its signer, whose
    ///      callback gets no id to clear when `signerCallbackFails`.
    function _remove(bytes4 id, bool signerCallbackFails) private {
        KernelInstall[] memory method = _method(id);
        uint256[3] memory order = [uint256(1), 0, 2];
        for (uint256 i = 0; i < order.length; i++) {
            KernelInstall memory install = method[order[i]];
            bytes memory moduleData = signerCallbackFails && order[i] == 2 ? bytes("") : install.moduleData;
            vm.prank(account);
            IRecoveryModuleLifecycle(account)
                .uninstallModule(install.moduleType, install.module, abi.encode(moduleData, install.internalData));
        }
    }

    function _recoverThrough(bytes4 id) private {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(id, false, false);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);
        _submit(execute);
        assertTrue(_rootIsPasskey(address(rootValidator), account, NEW_ROOT_KEY));
    }

    /// @dev `propose` installs the method and creates its proposal through `handleOps`; then, from
    ///      the state it started in, the opcodes of its validation. Every module of the method
    ///      writes its configuration, everything it reads or writes is associated with the
    ///      account, and none reads the environment: the timelock takes the time when the
    ///      proposal's call executes.
    function _assertInstallStaysInAssociatedStorage(PackedUserOperation memory propose) private {
        uint256 initial = vm.snapshotState();
        _submit(propose);
        (TimelockPolicy.ProposalStatus status,,) =
            timelock.getProposal(account, _rotation(), _permissionNonce(PERMISSION_ID, 1, false), ID, account);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Pending));
        vm.revertToState(initial);

        Vm.DebugStep[] memory steps = _traceValidation(propose);
        address[3] memory modules = [address(callPolicy), address(timelock), address(signer)];
        for (uint256 i = 0; i < modules.length; i++) {
            Erc7562Trace.Report memory report = Erc7562Trace.inspect(steps, account, modules[i]);
            assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
            assertGt(report.writes, 0);
            assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
        }
    }

    /// @dev ScopedCallPolicy rules of Slice's recovery permission: createProposal on the timelock, and
    ///      the root validator's onUninstall and onInstall.
    function _recoveryCallPolicy() private view returns (bytes memory) {
        Permission[] memory permissions = new Permission[](3);
        permissions[0] = _allow(address(timelock), TimelockPolicy.createProposal.selector);
        permissions[1] = _allow(address(rootValidator), WeightedValidator.onUninstall.selector);
        permissions[2] = _allow(address(rootValidator), WeightedValidator.onInstall.selector);
        return abi.encode(permissions);
    }

    function _allow(address target, bytes4 selector) private pure returns (Permission memory) {
        return Permission({
            callType: CallType.wrap(0x00), target: target, selector: selector, valueLimit: 0, rules: new ParamRule[](0)
        });
    }

    function _rotation() private view returns (bytes memory) {
        address[] memory targets = new address[](2);
        targets[0] = address(rootValidator);
        targets[1] = address(rootValidator);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(WeightedValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WeightedValidator.onInstall, (_passkeyRootData(NEW_ROOT_KEY)));
        return _batch(targets, data);
    }

    function _recordCall() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }

    function _createProposal(bytes4 id, bytes memory callData, uint256 nonce) private pure returns (bytes memory) {
        return abi.encodeCall(TimelockPolicy.createProposal, (bytes32(id), callData, nonce));
    }

    /// @dev The creation and the execution through the method under `id`, both signed now. The
    ///      guardians sign for the configuration the method installs there.
    function _recovery(bytes4 id, bool replayable, bool deploy)
        private
        view
        returns (PackedUserOperation memory propose, PackedUserOperation memory execute)
    {
        execute = _op(account, _permissionNonce(id, 1, replayable), "", _rotation());
        propose = _op(
            account,
            _permissionNonce(id, 0, replayable),
            deploy ? _initCode(packages, 0) : bytes(""),
            _single(address(timelock), 0, _createProposal(id, execute.callData, execute.nonce))
        );
        _sign(propose, id);
        _sign(execute, id);
    }

    function _sign(PackedUserOperation memory op, bytes4 id) private view {
        bool replayable = GuardianSignatures.isReplayable(op.nonce);
        op.signature = _permissionSignature(
            POLICIES,
            GuardianSignatures.sign(
                RECOVERY_KEY,
                GuardianSignatures.finalDigest(address(signer), _signingHash(op), keccak256(_guardians(id)), replayable)
            )
        );
    }

    function _rootCall(uint256 key, uint64 sequence) private view returns (PackedUserOperation memory op) {
        op = _op(account, _rootNonce(sequence, false), "", _recordCall());
        op.signature = _passkeyRootSignature(address(rootValidator), op, key);
    }

    function _deployAccount() private {
        kernelFactory.deploy(packages, 0);
    }
}
