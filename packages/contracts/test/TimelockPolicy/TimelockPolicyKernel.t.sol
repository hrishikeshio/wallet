// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {SliceCallPolicy as CallPolicy, ParamRule, Permission} from "../../src/policies/SliceCallPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {WeightedECDSASigner} from "../../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {WebAuthnValidator} from "../../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {GuardianSignatures} from "../WeightedECDSASigner/GuardianSignatures.sol";
import {CallRecorder, KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IRecoveryModuleLifecycle {
    function installModule(KernelInstall[] calldata installs) external payable;
    function uninstallModule(uint256 moduleType, address module, bytes calldata data) external payable;
}

/// @dev Slice ID recovery through Kernel v4 (c960b42) and EntryPoint v0.9 `handleOps`: a WebAuthn
///      root (kernel-7579-plugins PR #61) and a recovery permission of SliceCallPolicy admitting
///      only `createProposal` and the root's rotation, TimelockPolicy, and a 1-of-1
///      WeightedECDSASigner. Every operation is zero-fee and sent by an EOA that pays for it.
contract TimelockPolicyKernelTest is KernelV4Harness {
    bytes4 private constant PERMISSION_ID = 0x7ec0ae42;
    bytes32 private constant ID = bytes32(PERMISSION_ID);
    uint48 private constant DELAY = 3 days;
    uint48 private constant EXPIRATION = 30 days;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant NEW_ROOT_KEY = 0xB0B;
    uint256 private constant RECOVERY_KEY = 0xC0FFEE;
    uint256 private constant POLICIES = 2;

    WebAuthnValidator private rootValidator;
    CallPolicy private callPolicy;
    TimelockPolicy private timelock;
    WeightedECDSASigner private signer;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WebAuthnValidator();
        callPolicy = new CallPolicy();
        timelock = new TimelockPolicy();
        signer = new WeightedECDSASigner();
        recorder = new CallRecorder();

        packages.push(_rootInstall(address(rootValidator), _webAuthnInstallData(ROOT_KEY)));
        packages.push(_policyInstall(PERMISSION_ID, address(callPolicy), _recoveryCallPolicy()));
        packages.push(_policyInstall(PERMISSION_ID, address(timelock), abi.encode(DELAY, EXPIRATION, address(0))));
        address[] memory guardians = new address[](1);
        guardians[0] = vm.addr(RECOVERY_KEY);
        uint24[] memory weights = new uint24[](1);
        weights[0] = 1;
        packages.push(_signerInstall(PERMISSION_ID, address(signer), abi.encode(guardians, weights, uint24(1))));
        account = _accountAddress(packages, 0);
    }

    // ==================== Recovery ====================

    function testRemovedRecoveryCanBeEnabledAgainWithTheSameConfiguration() public {
        (PackedUserOperation memory stale,) = _recovery(false, false);
        _deployAccount();
        // Kernel removes a permission's policies in reverse order, then its signer.
        uint256[3] memory uninstallOrder = [uint256(2), 1, 3];
        for (uint256 i; i < uninstallOrder.length; i++) {
            KernelInstall memory install = packages[uninstallOrder[i]];
            vm.prank(account);
            IRecoveryModuleLifecycle(account)
                .uninstallModule(
                    install.moduleType, install.module, abi.encode(install.moduleData, install.internalData)
                );
        }
        assertEq(uint256(callPolicy.status(ID, account)), 0);

        KernelInstall[] memory reinstall = new KernelInstall[](3);
        for (uint256 i; i < reinstall.length; i++) {
            reinstall[i] = packages[i + 1];
        }
        vm.prank(account);
        IRecoveryModuleLifecycle(account).installModule(reinstall);
        assertEq(uint256(callPolicy.status(ID, account)), 1);
        assertEq(signer.configurationEpoch(ID, account), 2);
        assertEq(timelock.currentEpoch(ID, account), 2);

        // Restoring the method does not revive approvals from its earlier signer epoch.
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(stale);
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(false, false);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);
        _submit(execute);
        (uint256 x,) = rootValidator.webAuthnValidatorStorage(account);
        (uint256 newX,) = _webAuthnKey(NEW_ROOT_KEY);
        assertEq(x, newX);
    }

    function testDetachedGuardianSignerNeedsAccountCleanupBeforeReinstall() public {
        _deployAccount();
        uint256[3] memory uninstallOrder = [uint256(2), 1, 3];
        for (uint256 i; i < uninstallOrder.length; i++) {
            KernelInstall memory install = packages[uninstallOrder[i]];
            // Kernel removes the signer even when its callback lacks the id.
            bytes memory moduleData = uninstallOrder[i] == 3 ? bytes("") : install.moduleData;
            vm.prank(account);
            IRecoveryModuleLifecycle(account)
                .uninstallModule(install.moduleType, install.module, abi.encode(moduleData, install.internalData));
        }
        (uint24 totalWeight,,) = signer.weightedStorage(ID, account);
        assertEq(totalWeight, 1);
        KernelInstall[] memory reinstall = new KernelInstall[](3);
        for (uint256 i; i < reinstall.length; i++) {
            reinstall[i] = packages[i + 1];
        }
        vm.expectRevert(bytes4(keccak256("ModuleInstallFailed()")));
        vm.prank(account);
        IRecoveryModuleLifecycle(account).installModule(reinstall);

        // An owner-authorized direct callback propagates failure and clears
        // detached state before installing the unchanged upstream signer.
        vm.prank(account);
        signer.onUninstall(bytes.concat(ID));
        vm.prank(account);
        IRecoveryModuleLifecycle(account).installModule(reinstall);
        assertEq(signer.configurationEpoch(ID, account), 2);
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(false, false);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);
        _submit(execute);
        (uint256 x,) = rootValidator.webAuthnValidatorStorage(account);
        (uint256 newX,) = _webAuthnKey(NEW_ROOT_KEY);
        assertEq(x, newX);
    }

    function testRecoveryRotatesTheRootOfACounterfactualAccount() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(false, true);

        _submit(propose);
        (TimelockPolicy.ProposalStatus status, uint256 validAfter,) =
            timelock.getProposal(account, execute.callData, execute.nonce, ID, account);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Pending));
        assertEq(validAfter, block.timestamp + DELAY);

        vm.warp(validAfter + 1);
        _submit(execute);

        (status,,) = timelock.getProposal(account, execute.callData, execute.nonce, ID, account);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Executed));
        (uint256 x, uint256 y) = rootValidator.webAuthnValidatorStorage(account);
        (uint256 newX, uint256 newY) = _webAuthnKey(NEW_ROOT_KEY);
        assertEq(x, newX);
        assertEq(y, newY);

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
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(false, true);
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
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(true, false);
        uint256 initial = vm.snapshotState();

        uint64[3] memory chains = [uint64(1), 8453, 10];
        for (uint256 i = 0; i < chains.length; i++) {
            vm.revertToState(initial);
            vm.chainId(chains[i]);
            _deployAccount();
            _submit(propose);
            vm.warp(block.timestamp + DELAY + 1);
            _submit(execute);
            (uint256 x,) = rootValidator.webAuthnValidatorStorage(account);
            (uint256 newX,) = _webAuthnKey(NEW_ROOT_KEY);
            assertEq(x, newX);
        }
    }

    function testExecutionBeforeTheDelayIsNotDue() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(false, true);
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
            _single(address(timelock), 0, _createProposal(_rotation(), _permissionNonce(PERMISSION_ID, 1, false)))
        );
        _withFees(propose, 1 gwei, 2 gwei);
        _sign(propose);

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(propose);
    }

    /// @dev ToB plugins #5: the proposal is inside the signed calldata, so a relayer cannot swap it.
    function testATamperedProposalFailsTheSignature() public {
        (PackedUserOperation memory propose,) = _recovery(false, true);
        propose.callData =
            _single(address(timelock), 0, _createProposal(_recordCall(), _permissionNonce(PERMISSION_ID, 1, false)));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(propose);
    }

    /// @dev The recovery key may propose anything, but CallPolicy admits only the root's rotation,
    ///      so a proposal of any other call can never execute.
    function testAProposalOutsideTheCallPolicyCannotExecute() public {
        uint256 executionNonce = _permissionNonce(PERMISSION_ID, 1, false);
        PackedUserOperation memory propose = _op(
            account,
            _permissionNonce(PERMISSION_ID, 0, false),
            _initCode(packages, 0),
            _single(address(timelock), 0, _createProposal(_recordCall(), executionNonce))
        );
        _sign(propose);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);

        PackedUserOperation memory execute = _op(account, executionNonce, "", _recordCall());
        _sign(execute);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(CallPolicy.InvalidCallData.selector)
            )
        );
        _submit(execute);
    }

    // ==================== Helpers ====================

    /// @dev CallPolicy rules of Slice's recovery permission: createProposal on the timelock, and
    ///      the root validator's onUninstall and onInstall.
    function _recoveryCallPolicy() private view returns (bytes memory) {
        Permission[] memory permissions = new Permission[](3);
        permissions[0] = _allow(address(timelock), TimelockPolicy.createProposal.selector);
        permissions[1] = _allow(address(rootValidator), WebAuthnValidator.onUninstall.selector);
        permissions[2] = _allow(address(rootValidator), WebAuthnValidator.onInstall.selector);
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
        data[0] = abi.encodeCall(WebAuthnValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WebAuthnValidator.onInstall, (_webAuthnInstallData(NEW_ROOT_KEY)));
        return _batch(targets, data);
    }

    function _recordCall() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }

    function _createProposal(bytes memory callData, uint256 nonce) private pure returns (bytes memory) {
        return abi.encodeCall(TimelockPolicy.createProposal, (ID, callData, nonce));
    }

    /// @dev The creation and the execution, both signed now.
    function _recovery(bool replayable, bool deploy)
        private
        view
        returns (PackedUserOperation memory propose, PackedUserOperation memory execute)
    {
        execute = _op(account, _permissionNonce(PERMISSION_ID, 1, replayable), "", _rotation());
        propose = _op(
            account,
            _permissionNonce(PERMISSION_ID, 0, replayable),
            deploy ? _initCode(packages, 0) : bytes(""),
            _single(address(timelock), 0, _createProposal(execute.callData, execute.nonce))
        );
        _sign(propose);
        _sign(execute);
    }

    function _sign(PackedUserOperation memory op) private view {
        bool replayable = GuardianSignatures.isReplayable(op.nonce);
        op.signature = _permissionSignature(
            POLICIES,
            GuardianSignatures.sign(
                RECOVERY_KEY,
                GuardianSignatures.finalDigest(
                    address(signer),
                    _signingHash(op),
                    account.code.length == 0 ? 1 : signer.configurationEpoch(ID, account),
                    replayable
                )
            )
        );
    }

    function _rootCall(uint256 key, uint64 sequence) private view returns (PackedUserOperation memory op) {
        op = _op(account, _rootNonce(sequence, false), "", _recordCall());
        op.signature = _webAuthnSignature(key, _signingHash(op));
    }

    function _deployAccount() private {
        kernelFactory.deploy(packages, 0);
    }
}
