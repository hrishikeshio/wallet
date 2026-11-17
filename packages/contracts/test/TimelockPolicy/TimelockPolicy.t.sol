// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {DeployTimelockPolicyScript} from "../../script/DeployTimelockPolicy.s.sol";
import {PackedUserOperation} from "../../src/account-abstraction/interfaces/PackedUserOperation.sol";
import {IModule} from "../../src/kernel-7579-plugins/src/interfaces/IERC7579Modules.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

/// @dev Stands in for EntryPoint v0.9's transient `getCurrentUserOpHash`, which the policy reads
///      while the account executes a proposal-creation operation.
contract CurrentUserOpHashDouble {
    bytes32 public getCurrentUserOpHash;

    function setCurrentUserOpHash(bytes32 userOpHash) external {
        getCurrentUserOpHash = userOpHash;
    }
}

/// @dev The policy alone, called as Kernel calls it. Proposal creation runs in two phases, as in
///      `handleOps`: validation (`checkUserOpPolicy`) records a transient commitment for the
///      operation's EntryPoint hash, and the account's call to `createProposal` consumes it.
///      Install data names this test's EntryPoint double (the 128-byte form).
contract TimelockPolicyTest is Test {
    TimelockPolicy internal policy;
    CurrentUserOpHashDouble internal entryPoint;

    bytes32 internal constant POLICY_ID = bytes32(bytes4(0x11223344));
    address internal constant ACCOUNT = address(0x1234);
    address internal constant STRANGER = address(0x5678);
    address internal constant GUARDIAN = address(0x9abc);
    uint48 internal constant DELAY = 3 days;
    uint48 internal constant EXPIRATION = 30 days;
    bytes internal constant PROPOSED_CALL_DATA = hex"e9ae5c5312345678";
    uint256 internal constant PROPOSED_NONCE = 42;

    event ProposalCreated(
        address indexed wallet,
        bytes32 indexed id,
        bytes32 indexed proposalHash,
        bytes callData,
        uint256 nonce,
        uint256 epoch,
        uint256 validAfter,
        uint256 validUntil
    );
    event TimelockConfigUpdated(
        address indexed wallet,
        bytes32 indexed id,
        uint256 delay,
        uint256 expirationPeriod,
        address guardian,
        uint256 epoch
    );
    event TimelockConfigRemoved(address indexed wallet, bytes32 indexed id, uint256 epoch);

    function setUp() public {
        // The account is a wallet account, so the policy logs for it.
        WalletAccountCode.give(ACCOUNT);
        policy = new TimelockPolicy();
        entryPoint = new CurrentUserOpHashDouble();
        vm.warp(1_000_000);
        _install();
    }

    function testCreate2AddressIsTheManifestAddress() public {
        DeployTimelockPolicyScript deployer = new DeployTimelockPolicyScript();
        string memory deployments = vm.readFile("deployments/addresses.json");

        assertEq(deployer.computeAddress(), vm.parseJsonAddress(deployments, ".contracts.timelockPolicy.address"));
    }

    function testIsOnlyAPolicyAndRefusesSignatures() public {
        assertTrue(policy.isModuleType(5));
        for (uint256 moduleType = 0; moduleType < 12; moduleType++) {
            if (moduleType != 5) assertFalse(policy.isModuleType(moduleType));
        }
        vm.expectRevert(TimelockPolicy.SignatureValidationNotSupported.selector);
        policy.checkSignaturePolicy(POLICY_ID, ACCOUNT, bytes32(0), "");
    }

    // ==================== Installation ====================

    function testInstallEmitsTheEpochAndUninstallRemovesTheConfiguration() public {
        vm.expectEmit(true, true, false, true, address(policy));
        emit TimelockConfigRemoved(ACCOUNT, POLICY_ID, 1);
        vm.prank(ACCOUNT);
        policy.onUninstall(abi.encodePacked(POLICY_ID));
        (,,, bool initialized) = policy.timelockConfig(POLICY_ID, ACCOUNT);
        assertFalse(initialized);

        vm.expectEmit(true, true, false, true, address(policy));
        emit TimelockConfigUpdated(ACCOUNT, POLICY_ID, DELAY, EXPIRATION, GUARDIAN, 2);
        _install();
        assertEq(policy.currentEpoch(POLICY_ID, ACCOUNT), 2);
    }

    function testLegacyInstallDataSelectsTheCanonicalEntryPoint() public {
        bytes32 otherId = bytes32(bytes4(0xaabbccdd));
        vm.prank(ACCOUNT);
        policy.onInstall(abi.encodePacked(otherId, abi.encode(DELAY, EXPIRATION, address(0))));

        assertEq(policy.configuredEntryPoint(otherId, ACCOUNT), 0x433709009B8330FDa32311DF1C2AFA402eD8D009);
    }

    function testInstallRejectsAnInstalledConfiguration() public {
        vm.expectRevert(abi.encodeWithSelector(IModule.AlreadyInitialized.selector, ACCOUNT));
        _install();
    }

    // ==================== Proposal creation ====================

    function testCreationCommitsThenTheAccountsCallCreatesTheProposal() public {
        PackedUserOperation memory creation = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);

        // Validation alone creates nothing, and its commitment ends with its transaction.
        assertEq(_validate(creation), 0);
        (TimelockPolicy.ProposalStatus status,,) = _proposal(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.None));

        bytes32 proposalHash = policy.computeUserOpKey(ACCOUNT, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        bytes[] memory callDatas = _one(PROPOSED_CALL_DATA);
        uint256[] memory nonces = _one(PROPOSED_NONCE);
        vm.expectEmit(true, true, true, true, address(policy));
        emit ProposalCreated(
            ACCOUNT,
            POLICY_ID,
            proposalHash,
            PROPOSED_CALL_DATA,
            PROPOSED_NONCE,
            1,
            block.timestamp + DELAY,
            block.timestamp + DELAY + EXPIRATION
        );
        (uint256 validationData, bytes[] memory reverts) =
            this.validateThenCreate(creation, POLICY_ID, callDatas, nonces);
        assertEq(validationData, 0);
        assertEq(reverts[0], "");

        uint256 validAfter;
        uint256 validUntil;
        (status, validAfter, validUntil) = _proposal(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Pending));
        assertEq(validAfter, block.timestamp + DELAY);
        assertEq(validUntil, block.timestamp + DELAY + EXPIRATION);
    }

    /// @dev The account's calldata is `execute(single, policy.createProposal(...))`, the form
    ///      TimelockPolicy takes, not the executeUserOp wrapper.
    function testCreationCallDataIsThePlainExecuteOfCreateProposal() public view {
        bytes memory inner = abi.encodeCall(policy.createProposal, (POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE));
        bytes memory expected = abi.encodeWithSelector(
            bytes4(0xe9ae5c53), bytes32(0), abi.encodePacked(address(policy), uint256(0), inner)
        );

        assertEq(policy.getProposalCreationCallData(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE), expected);
    }

    function testCreationThatChargesTheAccountIsRefused() public {
        PackedUserOperation memory creation = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        creation.gasFees = bytes32(uint256(1 gwei) << 128 | 2 gwei);

        assertEq(_validate(creation), 1);
    }

    function testCreationPaidByAPaymasterPasses() public {
        PackedUserOperation memory creation = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        creation.gasFees = bytes32(uint256(1 gwei) << 128 | 2 gwei);
        creation.paymasterAndData = abi.encodePacked(address(0xbeef), uint128(100_000), uint128(50_000));

        assertEq(_validate(creation), 0);
    }

    /// @dev A zero maxFeePerGas costs nothing whatever the priority fee: EntryPoint charges
    ///      min(maxFeePerGas, maxPriorityFeePerGas + basefee).
    function testOnlyTheMaxFeeDecidesWhetherTheAccountPays() public {
        PackedUserOperation memory creation = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        creation.gasFees = bytes32(uint256(1 gwei) << 128);

        assertEq(_validate(creation), 0);
    }

    function testCreationMayDeployTheAccountButNotThroughEip7702() public {
        PackedUserOperation memory creation = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        creation.initCode = abi.encodePacked(address(0xfac7), hex"deadbeef");
        assertEq(_validate(creation), 0);

        PackedUserOperation memory delegated = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE + 1);
        delegated.initCode = abi.encodePacked(bytes20(bytes2(0x7702)));
        assertEq(_validate(delegated), 1);
        vm.expectRevert(TimelockPolicy.UnsupportedCreationInitCode.selector);
        policy.getEntryPointUserOpHash(POLICY_ID, ACCOUNT, delegated);
    }

    function testCreationForAnotherPolicyIdIsNotACreation() public {
        bytes32 otherId = bytes32(bytes4(0xaabbccdd));

        assertEq(_validate(_creation(otherId, PROPOSED_CALL_DATA, PROPOSED_NONCE)), 1);
    }

    function testExecuteUserOpWrappedCreationIsNotACreation() public {
        PackedUserOperation memory creation = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        creation.callData = bytes.concat(bytes4(0x8dd7712f), creation.callData);

        assertEq(_validate(creation), 1);
    }

    function testCreateProposalNeedsTheValidatedOperation() public {
        PackedUserOperation memory creation = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        entryPoint.setCurrentUserOpHash(policy.getEntryPointUserOpHash(POLICY_ID, ACCOUNT, creation));

        // Never validated: no commitment.
        vm.expectRevert(TimelockPolicy.MissingProposalCommitment.selector);
        vm.prank(ACCOUNT);
        policy.createProposal(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);

        // Validated in the same transaction, but the account proposes something else.
        (, bytes[] memory reverts) =
            this.validateThenCreate(creation, POLICY_ID, _one(hex"e9ae5c53ffffffff"), _one(PROPOSED_NONCE));
        assertEq(reverts[0], abi.encodeWithSelector(TimelockPolicy.MissingProposalCommitment.selector));
    }

    function testACommitmentCreatesOneProposalOnly() public {
        PackedUserOperation memory creation = _creation(POLICY_ID, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        bytes[] memory callDatas = new bytes[](2);
        callDatas[0] = PROPOSED_CALL_DATA;
        callDatas[1] = PROPOSED_CALL_DATA;
        uint256[] memory nonces = new uint256[](2);
        nonces[0] = PROPOSED_NONCE;
        nonces[1] = PROPOSED_NONCE;

        // Both calls in the validated transaction: the first consumes the commitment.
        (, bytes[] memory reverts) = this.validateThenCreate(creation, POLICY_ID, callDatas, nonces);
        assertEq(reverts[0], "");
        assertEq(reverts[1], abi.encodeWithSelector(TimelockPolicy.MissingProposalCommitment.selector));
    }

    function testSameEpochDuplicateProposalIsRejectedForEveryStatus() public {
        bytes[] memory callDatas = new bytes[](3);
        callDatas[0] = hex"e9ae5c5311111111";
        callDatas[1] = hex"e9ae5c5322222222";
        callDatas[2] = hex"e9ae5c5333333333";

        for (uint256 i; i < callDatas.length; i++) {
            uint256 nonce = i + 1;
            _propose(callDatas[i], nonce);
            if (i == 1) {
                _validate(_execution(callDatas[i], nonce));
            } else if (i == 2) {
                vm.prank(ACCOUNT);
                policy.cancelProposal(POLICY_ID, ACCOUNT, callDatas[i], nonce);
            }
            assertEq(_validate(_creation(POLICY_ID, callDatas[i], nonce)), 1);
        }

        _assertStatus(callDatas[0], 1, TimelockPolicy.ProposalStatus.Pending);
        _assertStatus(callDatas[1], 2, TimelockPolicy.ProposalStatus.Executed);
        _assertStatus(callDatas[2], 3, TimelockPolicy.ProposalStatus.Cancelled);
    }

    // ==================== Execution ====================

    function testExecutionReturnsTheTimelockWindowAndMarksTheProposalExecuted() public {
        _propose(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        bytes32 proposalHash = policy.computeUserOpKey(ACCOUNT, PROPOSED_CALL_DATA, PROPOSED_NONCE);

        vm.expectEmit(address(policy));
        emit TimelockPolicy.ProposalExecuted(ACCOUNT, POLICY_ID, proposalHash);
        uint256 validationData = _validate(_execution(PROPOSED_CALL_DATA, PROPOSED_NONCE));

        (TimelockPolicy.ProposalStatus status, uint256 validAfter, uint256 validUntil) =
            _proposal(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Executed));
        assertEq(validationData, validAfter << 208 | validUntil << 160);
        // Executed once only.
        assertEq(_validate(_execution(PROPOSED_CALL_DATA, PROPOSED_NONCE)), 1);
    }

    function testExecutionOfAnythingUnproposedFails() public {
        _propose(PROPOSED_CALL_DATA, PROPOSED_NONCE);

        assertEq(_validate(_execution(PROPOSED_CALL_DATA, PROPOSED_NONCE + 1)), 1);
        assertEq(_validate(_execution(hex"e9ae5c53ffffffff", PROPOSED_NONCE)), 1);
    }

    function testExpiredProposalReturnsAnExpiredWindow() public {
        _propose(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        vm.warp(block.timestamp + DELAY + EXPIRATION + 1);

        uint256 validationData = _validate(_execution(PROPOSED_CALL_DATA, PROPOSED_NONCE));

        (, uint256 validAfter, uint256 validUntil) = _proposal(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        assertLt(validUntil, block.timestamp);
        assertEq(validationData, validAfter << 208 | validUntil << 160);
    }

    function testReinstallInvalidatesTheOldEpochsProposals() public {
        _propose(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        vm.prank(ACCOUNT);
        policy.onUninstall(abi.encodePacked(POLICY_ID));
        _install();

        assertEq(_validate(_execution(PROPOSED_CALL_DATA, PROPOSED_NONCE)), 1);
    }

    // ==================== Cancellation ====================

    function testTheAccountAndItsGuardianCancelButNoStranger() public {
        _propose(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        _propose(PROPOSED_CALL_DATA, PROPOSED_NONCE + 1);
        bytes32 first = policy.computeUserOpKey(ACCOUNT, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        bytes32 second = policy.computeUserOpKey(ACCOUNT, PROPOSED_CALL_DATA, PROPOSED_NONCE + 1);

        vm.expectRevert(TimelockPolicy.OnlyAccount.selector);
        vm.prank(STRANGER);
        policy.cancelProposal(POLICY_ID, ACCOUNT, PROPOSED_CALL_DATA, PROPOSED_NONCE);

        vm.expectEmit(address(policy));
        emit TimelockPolicy.ProposalCancelled(ACCOUNT, POLICY_ID, first);
        vm.prank(ACCOUNT);
        policy.cancelProposal(POLICY_ID, ACCOUNT, PROPOSED_CALL_DATA, PROPOSED_NONCE);
        // The guardian cancels for the account, which the event names.
        vm.expectEmit(address(policy));
        emit TimelockPolicy.ProposalCancelled(ACCOUNT, POLICY_ID, second);
        vm.prank(GUARDIAN);
        policy.cancelProposal(POLICY_ID, ACCOUNT, PROPOSED_CALL_DATA, PROPOSED_NONCE + 1);

        _assertStatus(PROPOSED_CALL_DATA, PROPOSED_NONCE, TimelockPolicy.ProposalStatus.Cancelled);
        _assertStatus(PROPOSED_CALL_DATA, PROPOSED_NONCE + 1, TimelockPolicy.ProposalStatus.Cancelled);
        assertEq(_validate(_execution(PROPOSED_CALL_DATA, PROPOSED_NONCE)), 1);
    }

    // ==================== Logs ====================

    /// @dev An account without wallet code proposes, cancels through a guardian that has it,
    ///      executes and reinstalls, and nothing logs: every event is gated on the account.
    function testOnlyWalletAccountsLog() public {
        vm.etch(ACCOUNT, "");
        WalletAccountCode.give(GUARDIAN);
        vm.recordLogs();
        _propose(PROPOSED_CALL_DATA, PROPOSED_NONCE);
        _propose(PROPOSED_CALL_DATA, PROPOSED_NONCE + 1);
        vm.prank(GUARDIAN);
        policy.cancelProposal(POLICY_ID, ACCOUNT, PROPOSED_CALL_DATA, PROPOSED_NONCE + 1);
        _validate(_execution(PROPOSED_CALL_DATA, PROPOSED_NONCE));
        _assertStatus(PROPOSED_CALL_DATA, PROPOSED_NONCE, TimelockPolicy.ProposalStatus.Executed);
        _assertStatus(PROPOSED_CALL_DATA, PROPOSED_NONCE + 1, TimelockPolicy.ProposalStatus.Cancelled);
        vm.prank(ACCOUNT);
        policy.onUninstall(abi.encodePacked(POLICY_ID));
        _install();
        assertEq(vm.getRecordedLogs().length, 0);
    }

    // ==================== Helpers ====================

    function _install() internal {
        vm.prank(ACCOUNT);
        policy.onInstall(abi.encodePacked(POLICY_ID, abi.encode(DELAY, EXPIRATION, GUARDIAN, address(entryPoint))));
    }

    function _userOperation(bytes memory callData, uint256 nonce) internal pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: ACCOUNT,
            nonce: nonce,
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32(uint256(2_000_000) << 128 | 2_000_000),
            preVerificationGas: 100_000,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: ""
        });
    }

    function _creation(bytes32 id, bytes memory proposedCallData, uint256 proposedNonce)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _userOperation(policy.getProposalCreationCallData(id, proposedCallData, proposedNonce), 7);
    }

    function _execution(bytes memory callData, uint256 nonce) internal pure returns (PackedUserOperation memory) {
        return _userOperation(callData, nonce);
    }

    function _validate(PackedUserOperation memory userOp) internal returns (uint256) {
        vm.prank(ACCOUNT);
        return policy.checkUserOpPolicy(POLICY_ID, userOp);
    }

    /// @dev One `handleOps` transaction: `creation`'s validation, then the account's `createProposal` calls in order.
    ///      The commitment validation records is transient, and isolated tests run each of their calls as its own
    ///      transaction, so both phases go through one call to this. Returns the validation data and each call's
    ///      revert data, empty when it passed.
    function validateThenCreate(
        PackedUserOperation calldata creation,
        bytes32 id,
        bytes[] calldata callDatas,
        uint256[] calldata nonces
    ) external returns (uint256 validationData, bytes[] memory reverts) {
        validationData = _validate(creation);
        entryPoint.setCurrentUserOpHash(policy.getEntryPointUserOpHash(id, ACCOUNT, creation));
        reverts = new bytes[](callDatas.length);
        for (uint256 i; i < callDatas.length; i++) {
            vm.prank(ACCOUNT);
            try policy.createProposal(id, callDatas[i], nonces[i]) {}
            catch (bytes memory reason) {
                reverts[i] = reason;
            }
        }
    }

    function _propose(bytes memory callData, uint256 nonce) internal {
        PackedUserOperation memory creation = _creation(POLICY_ID, callData, nonce);
        (uint256 validationData, bytes[] memory reverts) =
            this.validateThenCreate(creation, POLICY_ID, _one(callData), _one(nonce));
        assertEq(validationData, 0);
        assertEq(reverts[0], "");
    }

    function _one(bytes memory callData) internal pure returns (bytes[] memory callDatas) {
        callDatas = new bytes[](1);
        callDatas[0] = callData;
    }

    function _one(uint256 nonce) internal pure returns (uint256[] memory nonces) {
        nonces = new uint256[](1);
        nonces[0] = nonce;
    }

    function _proposal(bytes memory callData, uint256 nonce)
        internal
        view
        returns (TimelockPolicy.ProposalStatus, uint256, uint256)
    {
        return policy.getProposal(ACCOUNT, callData, nonce, POLICY_ID, ACCOUNT);
    }

    function _assertStatus(bytes memory callData, uint256 nonce, TimelockPolicy.ProposalStatus expected) internal view {
        (TimelockPolicy.ProposalStatus status,,) = _proposal(callData, nonce);
        assertEq(uint256(status), uint256(expected));
    }
}
