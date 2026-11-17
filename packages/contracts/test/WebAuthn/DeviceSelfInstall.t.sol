// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DevicePolicy} from "../../src/policies/DevicePolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {Staker} from "../../src/Staker.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {CallRecorder, IKernelV4Account, IKernelV4Factory, KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IKernelV4Installs {
    error InstallSignatureVerificationFailed();
    error InvalidNonce();
    error InvalidVid(bytes21 validationId);
    error ModuleInstallFailed();
    error UnauthorizedCallData();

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
    function root() external view returns (bytes21);
    function setNonce(uint192 key, uint64 sequence) external payable;
    function setValidNonceFrom(uint64 sequence) external payable;
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
    function validationInfo(bytes21 validationId) external view returns (ValidationInfo memory);
}

/// @dev A device passkey that installs itself, through Kernel v4 (c960b42) and EntryPoint v0.9
///      `handleOps`. When a device is added, the root passkey signs one approval of the device's
///      permission (DevicePolicy and WebAuthnSigner): Kernel's `InstallPackages` under the account's
///      domain with the chain id left out, at the first nonce of an install-nonce key that is the
///      device's alone. The device carries the approval in the first operation it sends on each
///      chain, in Kernel's enable mode with the approval's replayable bit (nonce mode 0x0C: 0x08
///      enables, 0x04 has the approval checked without the chain id). Kernel checks the approval
///      against the chain's current root and installs the permission while it validates the
///      operation, which the device's passkey alone signs, over EntryPoint's hash for that chain.
///      Where the account has no code yet, the same operation creates it first.
///
///      The account is created with its root passkey and a first device. `account` exists from
///      `setUp`; `fresh` is the same account at another index, with no code.
contract DeviceSelfInstallTest is KernelV4Harness {
    bytes4 private constant FIRST_DEVICE_ID = 0xde71ce01;
    bytes4 private constant DEVICE_ID = 0xde71ce02;
    bytes4 private constant OTHER_DEVICE_ID = 0xde71ce03;
    bytes4 private constant THIRD_DEVICE_ID = 0xde71ce04;
    bytes4 private constant APP_ID = 0xa9910001;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant NEW_ROOT_KEY = 0xB0B;
    uint256 private constant FIRST_DEVICE_KEY = 0xDE71CE;
    uint256 private constant DEVICE_KEY = 0xDE71CE02;
    uint256 private constant OTHER_DEVICE_KEY = 0xDE71CE03;
    uint256 private constant THIRD_DEVICE_KEY = 0xDE71CE04;
    uint256 private constant APP_KEY = 0x5E5510;
    /// @dev Enable (0x08) under an approval signed without the chain id (0x04). The operation
    ///      itself names its chain.
    uint256 private constant SELF_INSTALL_MODE = 0x0C;
    /// @dev The same with the operation signed over Kernel's chain-agnostic hash as well (0x40).
    uint256 private constant REPLAYABLE_SELF_INSTALL_MODE = 0x4C;
    bytes32 private constant ANY_CHAIN_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");
    uint128 private constant BASE_FEE = 30 gwei;
    uint256 private constant INDEX = 1;

    /// @dev What the root passkey signs for a device, once: the device's modules at an install
    ///      nonce, and the root's assertion over their chain-agnostic digest.
    struct Approval {
        uint256 nonce;
        KernelInstall[] installs;
        bytes signature;
    }

    enum Measured {
        LaterOperation,
        SelfInstall,
        Deployment,
        DeployingSelfInstall
    }

    WeightedValidator private rootValidator;
    DevicePolicy private devicePolicy;
    WebAuthnSigner private webAuthnSigner;
    CallRecorder private recorder;
    Staker private staker;
    KernelInstall[] private packages;
    address private account;
    address private fresh;
    address private stranger = makeAddr("stranger");

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        devicePolicy = new DevicePolicy();
        webAuthnSigner = new WebAuthnSigner();
        recorder = new CallRecorder();
        // The staked Staker a UserOperation names as its factory (`getKernelStakerFactoryArgs`).
        staker = new Staker(address(this));
        staker.approveFactory(address(kernelFactory), true);
        staker.stake{value: 1 ether}(ENTRY_POINT, 1 days);

        packages.push(_rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY)));
        packages.push(_policyInstall(FIRST_DEVICE_ID, address(devicePolicy), ""));
        packages.push(_signerInstall(FIRST_DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(FIRST_DEVICE_KEY)));
        account = kernelFactory.deploy(packages, 0);
        fresh = _accountAddress(packages, INDEX);
    }

    // ==================== Self-install ====================

    /// @dev The root passkey signs the approval and nothing else: no operation of the root runs,
    ///      and install-nonce key 0, which app grants use, does not move.
    function testADeviceInstallsItselfWithItsFirstOperation() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        PackedUserOperation memory op = _selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY);
        assertFalse(_installed(account, DEVICE_ID));

        (bool ran, uint256 charged) = _relay(op);

        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), approval.nonce + 1);
        assertEq(_kernel(account).nonce(0), 0);
        assertEq(ENTRY_POINT.getNonce(account, 0), 0);
    }

    /// @dev The approval names the device's passkey, and Kernel installs only what the root
    ///      signed: another passkey cannot sign the installing operation, nor put itself in the
    ///      approved modules' place.
    function testOnlyTheApprovedDevicePasskeyUsesAnApproval() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);

        PackedUserOperation memory op =
            _selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, OTHER_DEVICE_KEY);
        vm.expectRevert(_signatureError());
        _submit(op);

        approval.installs = _device(DEVICE_ID, OTHER_DEVICE_KEY);
        op = _selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, OTHER_DEVICE_KEY);
        vm.expectRevert(_signatureError());
        _submit(op);

        assertFalse(_installed(account, DEVICE_ID));
        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), approval.nonce);
    }

    /// @dev One operation where the account has no code: EntryPoint creates the account from the
    ///      operation's factory data, in its creation state, and Kernel then checks the approval
    ///      against the root that state holds. Through KernelFactory itself, and through Slice's
    ///      staked Staker, which is what the wallet SDK's UserOperations name. At no fee: the EOA
    ///      that sends `handleOps` pays, and the account holds nothing.
    function testADeviceInstallsItselfWhileDeployingTheAccount() public {
        Approval memory approval = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes[2] memory factories = [_initCode(packages, INDEX), _stakedInitCode()];
        uint256 initial = vm.snapshotState();

        for (uint256 i = 0; i < factories.length; i++) {
            vm.revertToState(initial);
            assertEq(fresh.code.length, 0);
            assertEq(fresh.balance, 0);

            (bool ran, uint256 charged) =
                _relay(_selfInstall(fresh, SELF_INSTALL_MODE, factories[i], DEVICE_ID, approval, DEVICE_KEY));

            assertTrue(ran);
            assertEq(charged, 0);
            assertEq(recorder.callCount(), 1);
            assertEq(recorder.lastCaller(), fresh);
            assertTrue(_rootIs(fresh, ROOT_KEY));
            _assertInstalled(fresh, FIRST_DEVICE_ID, FIRST_DEVICE_KEY);
            _assertInstalled(fresh, DEVICE_ID, DEVICE_KEY);
            assertEq(_kernel(fresh).nonce(_approvalKey(DEVICE_ID)), approval.nonce + 1);
        }
    }

    /// @dev The same with a fee: ETH sent to the account's address before it has code pays
    ///      EntryPoint's prefund during validation, after the device is installed.
    function testADeployingSelfInstallPaysItsFeeFromTheAccountsBalance() public {
        vm.fee(BASE_FEE);
        vm.deal(fresh, 1 ether);
        PackedUserOperation memory op = _withFees(
            _unsignedSelfInstall(fresh, SELF_INSTALL_MODE, _stakedInitCode(), DEVICE_ID), 1 gwei, BASE_FEE + 1 gwei
        );
        _signSelfInstall(op, _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY), DEVICE_KEY);
        uint256 balance = submitter.balance;

        (bool ran, uint256 charged) = _relay(op);

        assertTrue(ran);
        assertGt(charged, 0);
        assertEq(fresh.balance + ENTRY_POINT.balanceOf(fresh), 1 ether - charged);
        assertEq(submitter.balance, balance + charged);
        assertEq(recorder.lastCaller(), fresh);
        _assertInstalled(fresh, DEVICE_ID, DEVICE_KEY);
    }

    /// @dev The install is part of validation, which EntryPoint keeps whatever the operation's
    ///      call does. An included operation whose call reverts leaves the device installed and
    ///      its approval spent, so the device's next operation is a plain one.
    function testADeviceStaysInstalledWhenItsFirstOperationsCallReverts() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        PackedUserOperation memory op = _unsignedSelfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID);
        op.callData = _single(address(recorder), 0, hex"deadbeef");
        _signSelfInstall(op, approval, DEVICE_KEY);

        (bool ran,) = _relay(op);

        assertFalse(ran);
        assertEq(recorder.callCount(), 0);
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), approval.nonce + 1);
        _submit(_deviceCall(account, DEVICE_ID, DEVICE_KEY, _recordCall()));
        assertEq(recorder.callCount(), 1);
    }

    // ==================== Every chain ====================

    /// @dev The approvals are signed once, before any chain is chosen. On each chain the device
    ///      signs its own operation for that chain and carries the same approval bytes, where the
    ///      account stands and where the operation creates it.
    function testOneApprovalInstallsTheDeviceOnEveryChain() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        Approval memory deploying = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        uint256 initial = vm.snapshotState();

        uint64[3] memory chains = [uint64(1), 8453, 10];
        for (uint256 i = 0; i < chains.length; i++) {
            vm.revertToState(initial);
            vm.chainId(chains[i]);

            _submit(_selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY));
            _submit(_selfInstall(fresh, SELF_INSTALL_MODE, _stakedInitCode(), DEVICE_ID, deploying, DEVICE_KEY));

            _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
            _assertInstalled(fresh, DEVICE_ID, DEVICE_KEY);
            assertEq(recorder.callCount(), 2);
        }
    }

    /// @dev Only the approval travels. Under 0x0C the device signs EntryPoint's hash, which names
    ///      the chain, so its installing operation for one chain is refused on every other, where
    ///      the approval it carries would have passed.
    function testASelfInstallingOperationRunsOnlyOnTheChainItWasSignedFor() public {
        vm.chainId(8453);
        PackedUserOperation memory op = _selfInstall(
            account, SELF_INSTALL_MODE, "", DEVICE_ID, _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY), DEVICE_KEY
        );

        vm.chainId(1);
        vm.expectRevert(_signatureError());
        _submit(op);

        vm.chainId(8453);
        _submit(op);
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
    }

    /// @dev An approval signed under the account's full domain, chain id included, is what mode
    ///      0x08 checks, and it installs only on its chain. The bit decides which digest Kernel
    ///      builds, so neither approval passes for the other: a chain-bound one fails under 0x0C
    ///      and a chain-agnostic one under 0x08, even on the chain it was signed on.
    function testAnApprovalThatNamesItsChainInstallsOnlyThere() public {
        vm.chainId(8453);
        Approval memory bound = _approveAt(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY, _approvalNonce(DEVICE_ID), true);
        Approval memory anyChain = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        uint256 initial = vm.snapshotState();

        _submit(_selfInstall(account, ENABLE_MODE, "", DEVICE_ID, bound, DEVICE_KEY));
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);

        vm.revertToState(initial);
        vm.chainId(1);
        PackedUserOperation memory op = _selfInstall(account, ENABLE_MODE, "", DEVICE_ID, bound, DEVICE_KEY);
        vm.expectRevert(_signatureError());
        _submit(op);

        vm.chainId(8453);
        op = _selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, bound, DEVICE_KEY);
        vm.expectRevert(_signatureError());
        _submit(op);
        op = _selfInstall(account, ENABLE_MODE, "", DEVICE_ID, anyChain, DEVICE_KEY);
        vm.expectRevert(_signatureError());
        _submit(op);
        assertFalse(_installed(account, DEVICE_ID));
    }

    // ==================== Single use and independent keys ====================

    /// @dev Kernel takes an install nonce once on a chain. With the device removed, the approval
    ///      that installed it is refused by the device's next enabling operation and by the
    ///      account's open entry alike. The nonce is all that holds a removed device back: unlike
    ///      ScopedCallPolicy, DevicePolicy and WebAuthnSigner keep no record of a removed id, and an
    ///      approval of the same device on its next key (approval index 1) installs it again.
    function testADevicesApprovalInstallsItOnce() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        _submit(_selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY));
        _remove(account, approval.installs);
        assertFalse(_installed(account, DEVICE_ID));

        PackedUserOperation memory again =
            _op(account, _deviceNonce(SELF_INSTALL_MODE, DEVICE_ID, 1), "", _recordCall());
        _signSelfInstall(again, approval, DEVICE_KEY);
        vm.expectRevert(_validationRevert(IKernelV4Installs.InvalidNonce.selector));
        _submit(again);
        vm.expectRevert(IKernelV4Installs.InvalidNonce.selector);
        _kernel(account).installModule(true, approval.nonce, approval.installs, approval.signature);
        assertFalse(_installed(account, DEVICE_ID));

        _signSelfInstall(
            again, _approveAt(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY, _approvalNonce(DEVICE_ID, 1), false), DEVICE_KEY
        );
        _submit(again);
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
    }

    /// @dev Single use is per chain, and so is removal. Where the device installed itself its
    ///      approval is spent, and uninstalling it ends it there. Where the approval was never
    ///      used nothing records the removal: the same bytes install the device, here on a chain
    ///      where the account has no code and so no install-nonce key to burn.
    function testADeviceRemovedOnOneChainStillInstallsItselfWhereItsApprovalIsUnspent() public {
        Approval memory approval = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        uint256 initial = vm.snapshotState();

        _submit(_selfInstall(fresh, SELF_INSTALL_MODE, _stakedInitCode(), DEVICE_ID, approval, DEVICE_KEY));
        _remove(fresh, approval.installs);
        vm.expectRevert(IKernelV4Installs.InvalidNonce.selector);
        _kernel(fresh).installModule(true, approval.nonce, approval.installs, approval.signature);

        vm.revertToState(initial);
        vm.chainId(8453);
        _submit(_selfInstall(fresh, SELF_INSTALL_MODE, _stakedInitCode(), DEVICE_ID, approval, DEVICE_KEY));
        _assertInstalled(fresh, DEVICE_ID, DEVICE_KEY);
    }

    /// @dev Nor is the approval spent by an install made without it. A device the account
    ///      installs itself, as another device's account change does, keeps its approval unused
    ///      on that chain: its enabling operation reverts while it is installed
    ///      (`ModuleInstallFailed()`, the signer holds a passkey under the id already) and the
    ///      nonce stays where it was. Once the device is removed, the same operation installs it
    ///      again, unless the removal also burned its key.
    function testAnApprovalOutlivesAnInstallMadeWithoutIt() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        PackedUserOperation memory op = _selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY);
        vm.prank(account);
        IKernelV4Account(account).installModule(approval.installs);

        vm.expectRevert(_validationRevert(IKernelV4Installs.ModuleInstallFailed.selector));
        _submit(op);
        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), approval.nonce);

        _remove(account, approval.installs);
        assertFalse(_installed(account, DEVICE_ID));
        _submit(op);
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
    }

    /// @dev An app grant's approval is signed at install-nonce key 0, and revoking the grant
    ///      burns that key past it (`setNonce(0, nonce + 1)`). Each key counts on its own: a
    ///      device's approval on the device's key is as good afterwards.
    function testSpendingAndBurningInstallNonceKeyZeroLeavesADevicesApprovalUsable() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);

        // A permission approved for this chain at key 0 spends it, as an app grant's does.
        Approval memory grant = _approveAt(account, ROOT_KEY, APP_ID, APP_KEY, _kernel(account).nonce(0), true);
        _submit(_selfInstall(account, ENABLE_MODE, "", APP_ID, grant, APP_KEY));
        assertEq(_kernel(account).nonce(0), 1);
        // And a revocation burns it.
        _submit(_rootCall(account, ROOT_KEY, _selfCall(account, abi.encodeCall(IKernelV4Installs.setNonce, (0, 2)))));
        assertEq(_kernel(account).nonce(0), 2);
        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), approval.nonce);

        _submit(_selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY));

        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
        assertEq(_kernel(account).nonce(0), 2);
    }

    /// @dev `setNonce` on a device's own key ends its unused approval on that chain, for the
    ///      device's operation and for the open entry. Another device's approval, on its own key,
    ///      is untouched by that burn and by key 0's.
    function testBurningADevicesInstallNonceKeyEndsItsUnusedApprovalAlone() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        Approval memory other = _approve(account, ROOT_KEY, OTHER_DEVICE_ID, OTHER_DEVICE_KEY);

        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        (targets[0], targets[1]) = (account, account);
        data[0] = abi.encodeCall(IKernelV4Installs.setNonce, (_approvalKey(DEVICE_ID), 1));
        data[1] = abi.encodeCall(IKernelV4Installs.setNonce, (0, 1));
        _submit(_rootCall(account, ROOT_KEY, _batch(targets, data)));

        PackedUserOperation memory op = _selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY);
        vm.expectRevert(_validationRevert(IKernelV4Installs.InvalidNonce.selector));
        _submit(op);
        vm.expectRevert(IKernelV4Installs.InvalidNonce.selector);
        _kernel(account).installModule(true, approval.nonce, approval.installs, approval.signature);
        assertFalse(_installed(account, DEVICE_ID));

        _submit(_selfInstall(account, SELF_INSTALL_MODE, "", OTHER_DEVICE_ID, other, OTHER_DEVICE_KEY));
        _assertInstalled(account, OTHER_DEVICE_ID, OTHER_DEVICE_KEY);
    }

    /// @dev Kernel keeps one floor under every key's sequence as well (`setValidNonceFrom`).
    ///      Raising it ends every unused approval of the account on that chain at once, and an
    ///      approval then has to be signed at the floor: no longer the nonce other chains expect.
    ///      A fresh key is no way around it, since the floor is under every key.
    function testRaisingTheInstallNonceFloorEndsEveryUnusedApprovalAtOnce() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        Approval memory other = _approve(account, ROOT_KEY, OTHER_DEVICE_ID, OTHER_DEVICE_KEY);

        _submit(
            _rootCall(account, ROOT_KEY, _selfCall(account, abi.encodeCall(IKernelV4Installs.setValidNonceFrom, (1))))
        );

        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), approval.nonce + 1);
        vm.expectRevert(IKernelV4Installs.InvalidNonce.selector);
        _kernel(account).installModule(true, approval.nonce, approval.installs, approval.signature);
        vm.expectRevert(IKernelV4Installs.InvalidNonce.selector);
        _kernel(account).installModule(true, other.nonce, other.installs, other.signature);
        other = _approveAt(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY, _approvalNonce(DEVICE_ID, 1), false);
        vm.expectRevert(IKernelV4Installs.InvalidNonce.selector);
        _kernel(account).installModule(true, other.nonce, other.installs, other.signature);

        approval = _approveAt(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY, approval.nonce + 1, false);
        _submit(_selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY));
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
    }

    // ==================== Root change ====================

    /// @dev Kernel checks an approval against the root the chain holds now. Once the root passkey
    ///      is replaced there, the old root's unused approval fails as a signature (not as a
    ///      revert) and leaves the device's nonce unspent, so the new root's approval at the same
    ///      nonce installs. A chain the replacement has not reached still takes the old one.
    function testAnApprovalOfAReplacedRootNoLongerInstalls() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        uint256 initial = vm.snapshotState();

        _submit(_rootCall(account, ROOT_KEY, _rootReplacement(NEW_ROOT_KEY)));
        assertTrue(_rootIs(account, NEW_ROOT_KEY));

        PackedUserOperation memory op = _selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY);
        vm.expectRevert(_signatureError());
        _submit(op);
        vm.expectRevert(IKernelV4Installs.InstallSignatureVerificationFailed.selector);
        _kernel(account).installModule(true, approval.nonce, approval.installs, approval.signature);
        assertFalse(_installed(account, DEVICE_ID));
        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), approval.nonce);

        Approval memory renewed = _approve(account, NEW_ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        _submit(_selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, renewed, DEVICE_KEY));
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);

        vm.revertToState(initial);
        vm.chainId(8453);
        _submit(_selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY));
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
    }

    /// @dev A chain where the account has no code is one of those: the account is created there in
    ///      its creation state, whose root is the first root passkey whatever replaced it since.
    ///      That root's approvals install there, and the new root's do not.
    function testAReplacedRootStillApprovesDevicesWhereTheAccountHasNoCode() public {
        Approval memory approval = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        Approval memory renewed = _approve(fresh, NEW_ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        uint256 initial = vm.snapshotState();

        kernelFactory.deploy(packages, INDEX);
        _submit(_rootCall(fresh, ROOT_KEY, _rootReplacement(NEW_ROOT_KEY)));
        PackedUserOperation memory op = _selfInstall(fresh, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY);
        vm.expectRevert(_signatureError());
        _submit(op);

        vm.revertToState(initial);
        vm.chainId(8453);
        op = _selfInstall(fresh, SELF_INSTALL_MODE, _stakedInitCode(), DEVICE_ID, renewed, DEVICE_KEY);
        vm.expectRevert(_signatureError());
        _submit(op);
        _submit(_selfInstall(fresh, SELF_INSTALL_MODE, _stakedInitCode(), DEVICE_ID, approval, DEVICE_KEY));
        assertTrue(_rootIs(fresh, ROOT_KEY));
        _assertInstalled(fresh, DEVICE_ID, DEVICE_KEY);
    }

    // ==================== The open entry ====================

    /// @dev `installModule(bool, uint256, Install[], bytes)` checks no caller: whoever holds the
    ///      approval installs the device with it. That spends the approval's nonce, so the
    ///      device's enabling operation then reverts in validation with Kernel's `InvalidNonce()`
    ///      (EntryPoint's `FailedOpWithRevert`, "AA23 reverted"), and a plain operation of the
    ///      device, without the enable bits, runs.
    function testAnyoneInstallsADeviceWithItsApproval() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        PackedUserOperation memory enabling =
            _selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY);

        // The entry's own flag chooses the digest, as the mode bit does.
        vm.expectRevert(IKernelV4Installs.InstallSignatureVerificationFailed.selector);
        vm.prank(stranger);
        _kernel(account).installModule(false, approval.nonce, approval.installs, approval.signature);

        vm.prank(stranger);
        _kernel(account).installModule(true, approval.nonce, approval.installs, approval.signature);
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
        assertEq(recorder.callCount(), 0);

        vm.expectRevert(_validationRevert(IKernelV4Installs.InvalidNonce.selector));
        _submit(enabling);

        _submit(_deviceCall(account, DEVICE_ID, DEVICE_KEY, _recordCall()));
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
    }

    /// @dev KernelFactory checks no caller either, so anyone creates the account ahead of the
    ///      device's deploying operation. EntryPoint v0.9 does not refuse the operation for it (no
    ///      "AA10 sender already constructed"): it leaves the factory data unused, says so with
    ///      `IgnoredInitCode`, and validates the operation against the account that stands, which
    ///      is in the same creation state.
    function testADeployingSelfInstallStillRunsWhenTheAccountWasCreatedAheadOfIt() public {
        PackedUserOperation memory deploying = _selfInstall(
            fresh,
            SELF_INSTALL_MODE,
            _stakedInitCode(),
            DEVICE_ID,
            _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY),
            DEVICE_KEY
        );
        vm.prank(stranger);
        kernelFactory.deploy(packages, INDEX);

        vm.expectEmit(address(ENTRY_POINT));
        emit IEntryPoint.IgnoredInitCode(ENTRY_POINT.getUserOpHash(deploying), fresh, address(staker));
        (bool ran,) = _relay(deploying);

        assertTrue(ran);
        assertEq(recorder.lastCaller(), fresh);
        _assertInstalled(fresh, DEVICE_ID, DEVICE_KEY);
    }

    /// @dev Only the open entry turns the deploying operation away: with the account created and
    ///      the approval handed in ahead of it, it reverts on the spent nonce like any enabling
    ///      operation, and the device's plain operation runs.
    function testADeployingSelfInstallFailsOnceItsApprovalWasHandedIn() public {
        Approval memory approval = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        PackedUserOperation memory deploying =
            _selfInstall(fresh, SELF_INSTALL_MODE, _stakedInitCode(), DEVICE_ID, approval, DEVICE_KEY);
        vm.startPrank(stranger);
        kernelFactory.deploy(packages, INDEX);
        _kernel(fresh).installModule(true, approval.nonce, approval.installs, approval.signature);
        vm.stopPrank();

        vm.expectRevert(_validationRevert(IKernelV4Installs.InvalidNonce.selector));
        _submit(deploying);

        _submit(_deviceCall(fresh, DEVICE_ID, DEVICE_KEY, _recordCall()));
        assertEq(recorder.lastCaller(), fresh);
    }

    // ==================== Full authority ====================

    /// @dev What an account change needs of a device on a chain, in one later operation of the
    ///      installed device: another device's permission installed, the account's first device
    ///      uninstalled, and the approval of a device that never arrived there burned. Each is the
    ///      account's call to itself inside `execute`, the one selector the permission is granted,
    ///      and DevicePolicy passes every call.
    function testAnInstalledDeviceInstallsAndRemovesOtherDevices() public {
        _submit(
            _selfInstall(
                account,
                SELF_INSTALL_MODE,
                "",
                DEVICE_ID,
                _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY),
                DEVICE_KEY
            )
        );
        Approval memory third = _approve(account, ROOT_KEY, THIRD_DEVICE_ID, THIRD_DEVICE_KEY);

        KernelInstall[] memory first = _device(FIRST_DEVICE_ID, FIRST_DEVICE_KEY);
        address[] memory targets = new address[](4);
        bytes[] memory data = new bytes[](4);
        for (uint256 i = 0; i < targets.length; i++) {
            targets[i] = account;
        }
        data[0] = abi.encodeCall(IKernelV4Account.installModule, (_device(OTHER_DEVICE_ID, OTHER_DEVICE_KEY)));
        data[1] = _uninstall(first[0]);
        data[2] = _uninstall(first[1]);
        data[3] = abi.encodeCall(IKernelV4Installs.setNonce, (_approvalKey(THIRD_DEVICE_ID), 1));
        (bool ran,) = _relay(_deviceCall(account, DEVICE_ID, DEVICE_KEY, _batch(targets, data)));

        assertTrue(ran);
        _assertInstalled(account, OTHER_DEVICE_ID, OTHER_DEVICE_KEY);
        assertFalse(_installed(account, FIRST_DEVICE_ID));
        vm.expectRevert(IKernelV4Installs.InvalidNonce.selector);
        _kernel(account).installModule(true, third.nonce, third.installs, third.signature);

        // The device it installed signs, and the one it removed no longer does.
        _submit(_deviceCall(account, OTHER_DEVICE_ID, OTHER_DEVICE_KEY, _recordCall()));
        assertEq(recorder.callCount(), 2);
        PackedUserOperation memory removed = _deviceCall(account, FIRST_DEVICE_ID, FIRST_DEVICE_KEY, _recordCall());
        vm.expectRevert(
            _validationRevert(
                abi.encodeWithSelector(
                    IKernelV4Installs.InvalidVid.selector, bytes21(abi.encodePacked(bytes1(0x02), FIRST_DEVICE_ID))
                )
            )
        );
        _submit(removed);
    }

    /// @dev The device's first operation can be the change itself: the permission is installed
    ///      before Kernel checks the operation's selector against it.
    function testADevicesFirstOperationCanItselfRemoveAnotherDevice() public {
        KernelInstall[] memory first = _device(FIRST_DEVICE_ID, FIRST_DEVICE_KEY);
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        (targets[0], targets[1]) = (account, account);
        (data[0], data[1]) = (_uninstall(first[0]), _uninstall(first[1]));
        PackedUserOperation memory op = _unsignedSelfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID);
        op.callData = _batch(targets, data);
        _signSelfInstall(op, _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY), DEVICE_KEY);

        (bool ran,) = _relay(op);

        assertTrue(ran);
        _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
        assertFalse(_installed(account, FIRST_DEVICE_ID));
    }

    /// @dev The root itself is within a device's reach: the rotation is two calls to the root
    ///      validator inside `execute`.
    function testAnInstalledDeviceReplacesTheRootPasskey() public {
        _submit(
            _selfInstall(
                account,
                SELF_INSTALL_MODE,
                "",
                DEVICE_ID,
                _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY),
                DEVICE_KEY
            )
        );

        _submit(_deviceCall(account, DEVICE_ID, DEVICE_KEY, _rootReplacement(NEW_ROOT_KEY)));

        assertTrue(_rootIs(account, NEW_ROOT_KEY));
        _submit(_rootCall(account, NEW_ROOT_KEY, _recordCall()));
        assertEq(recorder.callCount(), 2);
    }

    /// @dev What is refused is the same change as the operation's own call. The permission is
    ///      granted `execute` alone, and Kernel reverts an operation whose calldata starts with
    ///      any other selector: `UnauthorizedCallData()` in validation.
    function testADevicesOperationReachesKernelsInstallOnlyThroughExecute() public {
        _submit(
            _selfInstall(
                account,
                SELF_INSTALL_MODE,
                "",
                DEVICE_ID,
                _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY),
                DEVICE_KEY
            )
        );
        bytes memory install =
            abi.encodeCall(IKernelV4Account.installModule, (_device(OTHER_DEVICE_ID, OTHER_DEVICE_KEY)));

        PackedUserOperation memory direct = _deviceCall(account, DEVICE_ID, DEVICE_KEY, install);
        vm.expectRevert(_validationRevert(IKernelV4Installs.UnauthorizedCallData.selector));
        _submit(direct);

        _submit(_deviceCall(account, DEVICE_ID, DEVICE_KEY, _selfCall(account, install)));
        _assertInstalled(account, OTHER_DEVICE_ID, OTHER_DEVICE_KEY);
    }

    // ==================== A replayable operation that enables ====================

    /// @dev Mode 0x4C sets both replayable bits: the approval and the operation are each signed
    ///      without the chain id, so one complete operation, the device's signature included,
    ///      installs the device and runs on every chain where the account stands the same, and
    ///      another one does where it is yet to be created.
    function testAReplayableOperationThatAlsoEnablesRunsOnEveryChain() public {
        PackedUserOperation memory op = _selfInstall(
            account,
            REPLAYABLE_SELF_INSTALL_MODE,
            "",
            DEVICE_ID,
            _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY),
            DEVICE_KEY
        );
        PackedUserOperation memory deploying = _selfInstall(
            fresh,
            REPLAYABLE_SELF_INSTALL_MODE,
            _stakedInitCode(),
            DEVICE_ID,
            _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY),
            DEVICE_KEY
        );
        uint256 initial = vm.snapshotState();

        uint64[3] memory chains = [uint64(1), 8453, 10];
        for (uint256 i = 0; i < chains.length; i++) {
            vm.revertToState(initial);
            vm.chainId(chains[i]);

            _submit(op);
            _submit(deploying);

            _assertInstalled(account, DEVICE_ID, DEVICE_KEY);
            _assertInstalled(fresh, DEVICE_ID, DEVICE_KEY);
            assertEq(recorder.callCount(), 2);
        }
    }

    /// @dev The price of 0x4C is the one every replayable operation pays (ZeroFeeAccountChange):
    ///      to build the chain-agnostic hash Kernel asks EntryPoint for its EIP-712 domain during
    ///      validation, a call ERC-7562 forbids the sender (OP-054). Under 0x0C Kernel takes the
    ///      hash EntryPoint hands it and builds the approval's digest from its own name and
    ///      version, and makes no call into EntryPoint.
    function testOnlyAReplayableSelfInstallCallsEntryPointDuringValidation() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        uint256 initial = vm.snapshotState();

        bytes4[] memory calls = this.entryPointCalls(
            _selfInstall(account, REPLAYABLE_SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY)
        );
        assertEq(calls.length, 1);
        assertEq(calls[0], bytes4(keccak256("eip712Domain()")));

        vm.revertToState(initial);
        calls = this.entryPointCalls(_selfInstall(account, SELF_INSTALL_MODE, "", DEVICE_ID, approval, DEVICE_KEY));
        assertEq(calls.length, 0);
    }

    /// @dev The selector of every call into EntryPoint while `op` is validated. A call of its own
    ///      for each operation, so one trace's memory is released before the next is recorded.
    function entryPointCalls(PackedUserOperation calldata op) external returns (bytes4[] memory) {
        return _entryPointCalls(_traceValidation(op));
    }

    // ==================== ERC-7562 ====================

    /// @dev A bundler validates the operation in a sandbox. Under 0x0C on a deployed account the
    ///      root validator reads the root passkey to check the approval, and the device's signer
    ///      writes the device's passkey and reads it back: storage associated with the account,
    ///      both. DevicePolicy touches none, the only other storage touched is the account's own,
    ///      nothing reads the environment, and Kernel makes no call into EntryPoint.
    function testASelfInstallsValidationStaysInAssociatedStorageAndCallsNoEntryPoint() public {
        Vm.DebugStep[] memory steps = _validation(
            _selfInstall(
                account,
                SELF_INSTALL_MODE,
                "",
                DEVICE_ID,
                _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY),
                DEVICE_KEY
            )
        );

        Erc7562Trace.Report memory report = _assertFollowsTheRules(steps, account, address(rootValidator));
        assertGt(report.reads, 0);
        assertEq(report.writes, 0);
        report = _assertFollowsTheRules(steps, account, address(webAuthnSigner));
        assertGt(report.reads, 0);
        assertGt(report.writes, 0);
        report = _assertFollowsTheRules(steps, account, address(devicePolicy));
        assertEq(report.reads + report.writes, 0);
        _assertNoOtherStorageIsTouched(steps, account, address(0));
        assertEq(_entryPointCalls(steps).length, 0);
    }

    /// @dev The same when the operation creates the account, where the modules also write the
    ///      creation state: the root passkey and the first device. ERC-7562 allows a module the
    ///      account's associated storage during the account's creation only if the operation's
    ///      factory is staked (STO-022), which is why the factory data names Slice's Staker and
    ///      not KernelFactory. The Staker reads one slot of its own, its approval of
    ///      KernelFactory, as a staked entity may (STO-031). KernelFactory holds no storage, and
    ///      its `CREATE2` of the sender is the one creation the rules allow (OP-031).
    function testADeployingSelfInstallsValidationFollowsTheRulesThroughTheStakedFactory() public {
        Vm.DebugStep[] memory steps = _validation(
            _selfInstall(
                fresh,
                SELF_INSTALL_MODE,
                _stakedInitCode(),
                DEVICE_ID,
                _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY),
                DEVICE_KEY
            )
        );

        Erc7562Trace.Report memory report = _assertFollowsTheRules(steps, fresh, address(rootValidator));
        assertGt(report.writes, 0);
        report = _assertFollowsTheRules(steps, fresh, address(webAuthnSigner));
        assertGt(report.writes, 0);
        report = _assertFollowsTheRules(steps, fresh, address(devicePolicy));
        assertEq(report.reads + report.writes, 0);
        _assertNoOtherStorageIsTouched(steps, fresh, address(staker));
        assertEq(_entryPointCalls(steps).length, 0);

        assertTrue(ENTRY_POINT.getDepositInfo(address(staker)).staked);
        report = Erc7562Trace.inspect(steps, fresh, address(staker));
        assertEq(report.reads, 1);
        assertEq(report.writes, 0);
        assertFalse(report.usedBlockedOpcode);
        report = Erc7562Trace.inspect(steps, fresh, address(kernelFactory));
        assertTrue(report.usedBlockedOpcode);
        assertEq(report.blockedOpcode, 0xf5);
    }

    // ==================== Gas ====================

    /// @dev What a self-install takes, next to the same operation without one, so limits can be
    ///      sized: the gas of the operation's `handleOps` as the EVM counts it for that call, and
    ///      the least `verificationGasLimit` and `callGasLimit` it can be signed with and still
    ///      run. From storage committed in `setUp`, so each pays cold accesses as a transaction
    ///      does. The operation's call is `CallRecorder.record`; the passkeys' signatures are
    ///      checked by the P-256 precompile, two of them in a self-install (the root's approval
    ///      and the device's operation). The operations without an install are the first
    ///      device's, whose permission is the same two modules. Creation goes through the Staker.
    ///      The install is all validation: it adds nothing to the call's gas.
    function testGasOfADevicesSelfInstall() public {
        (uint256 laterVerification, uint256 laterCall) = _measure("later operation", Measured.LaterOperation);
        (uint256 verification, uint256 call) = _measure("self-install", Measured.SelfInstall);
        assertLt(verification, 320_000);
        // The root's approval is a WeightedValidator message approval: about 231,600 in all.
        assertLt(verification - laterVerification, 240_000);
        assertEq(call, laterCall);

        (laterVerification, laterCall) = _measure("deployment", Measured.Deployment);
        (verification, call) = _measure("deploying self-install", Measured.DeployingSelfInstall);
        assertLt(verification, 740_000);
        assertLt(verification - laterVerification, 240_000);
        assertEq(call, laterCall);
    }

    function _measure(string memory label, Measured measured) private returns (uint256 verification, uint256 call) {
        address sender = _deploys(measured) ? fresh : account;
        PackedUserOperation memory op = _measuredOp(measured, 3_000_000, 1_000_000);
        uint256 initial = vm.snapshotState();

        _submit(op);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        assertEq(recorder.lastCaller(), sender);
        if (_selfInstalls(measured)) _assertInstalled(sender, DEVICE_ID, DEVICE_KEY);
        vm.revertToState(initial);

        verification = _least(measured, false);
        call = _least(measured, true);

        emit log_named_uint(string.concat(label, ": handleOps"), used);
        emit log_named_uint(string.concat(label, ": least verificationGasLimit"), verification);
        emit log_named_uint(string.concat(label, ": least callGasLimit"), call);
        emit log_named_uint(string.concat(label, ": signature bytes"), op.signature.length);
        assertLt(call, 130_000);
    }

    /// @dev The least value of one limit with which the operation still runs its call, by
    ///      bisection, each try from the same state. The limits are signed, so each try is signed
    ///      again.
    function _least(Measured measured, bool call) private returns (uint256 high) {
        uint256 initial = vm.snapshotState();
        uint256 low = 0;
        high = 3_000_000;
        while (high - low > 1) {
            uint256 tried = (low + high) / 2;
            vm.revertToState(initial);
            PackedUserOperation[] memory ops = new PackedUserOperation[](1);
            ops[0] = call ? _measuredOp(measured, 3_000_000, tried) : _measuredOp(measured, tried, 1_000_000);
            bool ran;
            vm.prank(submitter, submitter);
            try ENTRY_POINT.handleOps(ops, payable(submitter)) {
                ran = recorder.callCount() == 1;
            } catch {}
            if (ran) high = tried;
            else low = tried;
        }
        vm.revertToState(initial);
    }

    function _measuredOp(Measured measured, uint256 verificationGasLimit, uint256 callGasLimit)
        private
        view
        returns (PackedUserOperation memory op)
    {
        address sender = _deploys(measured) ? fresh : account;
        bytes memory initCode = _deploys(measured) ? _stakedInitCode() : bytes("");
        op = _selfInstalls(measured)
            ? _unsignedSelfInstall(sender, SELF_INSTALL_MODE, initCode, DEVICE_ID)
            : _op(sender, _deviceNonce(0, FIRST_DEVICE_ID, 0), initCode, _recordCall());
        op.accountGasLimits = bytes32(verificationGasLimit << 128 | callGasLimit);
        if (_selfInstalls(measured)) {
            _signSelfInstall(op, _approve(sender, ROOT_KEY, DEVICE_ID, DEVICE_KEY), DEVICE_KEY);
        } else {
            op.signature = _permissionSignature(1, _webAuthnSignature(FIRST_DEVICE_KEY, _signingHash(op)));
        }
    }

    function _deploys(Measured measured) private pure returns (bool) {
        return measured == Measured.Deployment || measured == Measured.DeployingSelfInstall;
    }

    function _selfInstalls(Measured measured) private pure returns (bool) {
        return measured == Measured.SelfInstall || measured == Measured.DeployingSelfInstall;
    }

    // ==================== The wallet SDK's encoding ====================

    /// @dev What `@slicekit/wallet` builds for one device, as the helpers above build it for the
    ///      Kernel these tests run: the same literals are asserted in the SDK's
    ///      `deviceApproval.test.ts`. The account, the device (permission id 0xf2fd7058, key
    ///      coordinates 1 and 2) and the signatures are placeholders; the modules are at the
    ///      addresses Slice's manifest pins.
    function testTheWalletSdksDeviceApprovalEncodingIsTheOneKernelChecks() public view {
        address owner = 0x2222222222222222222222222222222222222222;
        bytes4 id = 0xf2fd7058;
        string memory manifest = vm.readFile("deployments/addresses.json");
        KernelInstall[] memory installs = new KernelInstall[](2);
        installs[0] = _policyInstall(id, vm.parseJsonAddress(manifest, ".contracts.devicePolicy.address"), "");
        installs[1] = _signerInstall(
            id,
            vm.parseJsonAddress(manifest, ".contracts.webAuthnSigner.address"),
            abi.encode(
                uint256(1), uint256(2), bytes32(0x1111111111111111111111111111111111111111111111111111111111111111)
            )
        );

        // The device's install-nonce key and its approval's nonce, for its first two approvals.
        assertEq(_approvalKey(id, 0), 0x01f2fd705800000000000000000000000000000000000000);
        assertEq(_approvalNonce(id, 0), 0x01f2fd7058000000000000000000000000000000000000000000000000000000);
        assertEq(_approvalNonce(id, 1), 0x01f2fd7058000000000000000000000000000000000000010000000000000000);
        // The digest the root passkey signs, with no chain id in its domain.
        assertEq(
            _anyChainInstallDigest(owner, _approvalNonce(id, 0), installs),
            0xff274de4eeb221e5b887c9fd4f568c2420e7c441379402ae9616495b5a1c44b7
        );
        assertEq(
            _anyChainInstallDigest(owner, _approvalNonce(id, 1), installs),
            0x8905f5b66e5ef3c03c7532dc13b42d45dbcbe1544f4527d85f3b2c876d164735
        );
        // The enabling operation's nonce, and the replayable form's.
        assertEq(
            _deviceNonce(SELF_INSTALL_MODE, id, 0), 0x0c02f2fd70580000000000000000000000000000000000000000000000000000
        );
        assertEq(
            _deviceNonce(REPLAYABLE_SELF_INSTALL_MODE, id, 0),
            0x4c02f2fd70580000000000000000000000000000000000000000000000000000
        );
        // The enable envelope around the device's own signature.
        bytes memory envelope = _enableSignature(
            _approvalNonce(id, 0), installs, _filled(0xaa, 40), _permissionSignature(1, _filled(0xbb, 40))
        );
        assertEq(envelope.length, 1216);
        assertEq(keccak256(envelope), 0x7b9287ae8d1f07a1405c0d9966f4c58dbaeadf8a52bb39d8a8d20fb5443a7855);
    }

    function _filled(bytes1 value, uint256 length) private pure returns (bytes memory filled) {
        filled = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            filled[i] = value;
        }
    }

    // ==================== Approvals ====================

    /// @dev A device's permission as Slice ID installs it: DevicePolicy, then the passkey's signer.
    function _device(bytes4 id, uint256 key) private view returns (KernelInstall[] memory installs) {
        installs = new KernelInstall[](2);
        installs[0] = _policyInstall(id, address(devicePolicy), "");
        installs[1] = _signerInstall(id, address(webAuthnSigner), _webAuthnInstallData(key));
    }

    /// @dev The device's own install-nonce key, as the wallet SDK derives it
    ///      (`getSliceWalletDeviceInstallNonceKey`): `[1B 0x01][4B permission id][15B zero][4B
    ///      approval index]`. The first byte keeps it apart from key 0, the index tells apart the
    ///      approvals of a passkey that is added again. Kernel's install nonces are `[24B
    ///      key][8B sequence]`, apart from EntryPoint's.
    function _approvalKey(bytes4 id, uint32 index) private pure returns (uint192) {
        return uint192(1) << 184 | uint192(uint32(id)) << 152 | index;
    }

    function _approvalKey(bytes4 id) private pure returns (uint192) {
        return _approvalKey(id, 0);
    }

    /// @dev A key's first nonce: where every chain's sequence starts.
    function _approvalNonce(bytes4 id, uint32 index) private pure returns (uint256) {
        return uint256(_approvalKey(id, index)) << 64;
    }

    function _approvalNonce(bytes4 id) private pure returns (uint256) {
        return _approvalNonce(id, 0);
    }

    /// @dev The root's approval of a device for every chain, at the first nonce of its key.
    function _approve(address owner, uint256 rootKey, bytes4 id, uint256 deviceKey)
        private
        view
        returns (Approval memory)
    {
        return _approveAt(owner, rootKey, id, deviceKey, _approvalNonce(id), false);
    }

    /// @dev The root's approval at `installNonce`: for every chain, or `chainBound` to the current
    ///      one as the harness signs app grants' approvals.
    function _approveAt(
        address owner,
        uint256 rootKey,
        bytes4 id,
        uint256 deviceKey,
        uint256 installNonce,
        bool chainBound
    ) private view returns (Approval memory approval) {
        approval.nonce = installNonce;
        approval.installs = _device(id, deviceKey);
        approval.signature = _passkeyRootMessageSignature(
            address(rootValidator),
            owner,
            chainBound
                ? _installDigest(owner, installNonce, approval.installs)
                : _anyChainInstallDigest(owner, installNonce, approval.installs),
            rootKey
        );
    }

    /// @dev Kernel's `InstallPackages` digest in replayable form (`_hashTypedDataSansChainId`):
    ///      the same struct under `EIP712Domain(string name,string version,address
    ///      verifyingContract)`, "Kernel", "0.4.0" and the account, with no chain id.
    function _anyChainInstallDigest(address owner, uint256 installNonce, KernelInstall[] memory installs)
        private
        pure
        returns (bytes32)
    {
        bytes32[] memory hashes = new bytes32[](installs.length);
        for (uint256 i = 0; i < installs.length; i++) {
            hashes[i] = keccak256(
                abi.encode(
                    INSTALL_TYPEHASH,
                    installs[i].moduleType,
                    installs[i].module,
                    keccak256(installs[i].moduleData),
                    keccak256(installs[i].internalData)
                )
            );
        }
        return _typedDataHash(
            keccak256(abi.encode(ANY_CHAIN_DOMAIN_TYPEHASH, keccak256("Kernel"), keccak256("0.4.0"), owner)),
            keccak256(abi.encode(INSTALL_PACKAGES_TYPEHASH, installNonce, keccak256(abi.encodePacked(hashes))))
        );
    }

    // ==================== Operations ====================

    /// @dev `[1B mode][1B type 0x02][4B permission id][16B zero][2B key 0][8B sequence]`. The mode
    ///      is part of EntryPoint's 192-bit key, so a permission's enabling operations and its
    ///      plain ones (mode 0x00) run on sequences of their own, each from 0.
    function _deviceNonce(uint256 mode, bytes4 id, uint64 sequence) private pure returns (uint256) {
        return mode << 248 | _permissionNonce(id, sequence, false);
    }

    /// @dev A device's first operation under `mode`, calling the recorder, and unsigned.
    function _unsignedSelfInstall(address sender, uint256 mode, bytes memory initCode, bytes4 id)
        private
        view
        returns (PackedUserOperation memory)
    {
        return _op(sender, _deviceNonce(mode, id, 0), initCode, _recordCall());
    }

    /// @dev The enable signature: `abi.encode(installNonce, installs, the root's approval, the
    ///      permission's signature)`, the last being `abi.encode([DevicePolicy's empty signature,
    ///      the device passkey's assertion])` over the hash Kernel checks for the nonce's mode.
    function _signSelfInstall(PackedUserOperation memory op, Approval memory approval, uint256 deviceKey) private view {
        op.signature = _enableSignature(
            approval.nonce,
            approval.installs,
            approval.signature,
            _permissionSignature(1, _webAuthnSignature(deviceKey, _signingHash(op)))
        );
    }

    function _selfInstall(
        address sender,
        uint256 mode,
        bytes memory initCode,
        bytes4 id,
        Approval memory approval,
        uint256 deviceKey
    ) private view returns (PackedUserOperation memory op) {
        op = _unsignedSelfInstall(sender, mode, initCode, id);
        _signSelfInstall(op, approval, deviceKey);
    }

    /// @dev An installed device's plain operation, at its permission's next nonce.
    function _deviceCall(address sender, bytes4 id, uint256 key, bytes memory callData)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(sender, ENTRY_POINT.getNonce(sender, uint192(_deviceNonce(0, id, 0) >> 64)), "", callData);
        op.signature = _permissionSignature(1, _webAuthnSignature(key, _signingHash(op)));
    }

    function _rootCall(address sender, uint256 rootKey, bytes memory callData)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(sender, ENTRY_POINT.getNonce(sender, 0), "", callData);
        op.signature = _passkeyRootSignature(address(rootValidator), op, rootKey);
    }

    function _recordCall() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }

    function _selfCall(address owner, bytes memory data) private pure returns (bytes memory) {
        return _single(owner, 0, data);
    }

    /// @dev The root passkey's replacement as Slice ID's recovery makes it: the root validator
    ///      forgets the account's key and takes the new one.
    function _rootReplacement(uint256 key) private view returns (bytes memory) {
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        (targets[0], targets[1]) = (address(rootValidator), address(rootValidator));
        data[0] = abi.encodeCall(WeightedValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WeightedValidator.onInstall, (_passkeyRootData(key)));
        return _batch(targets, data);
    }

    function _uninstall(KernelInstall memory install) private pure returns (bytes memory) {
        return abi.encodeCall(
            IKernelV4Installs.uninstallModule,
            (install.moduleType, install.module, abi.encode(install.moduleData, install.internalData))
        );
    }

    /// @dev The account removes a device: its policy, then its signer.
    function _remove(address owner, KernelInstall[] memory installs) private {
        for (uint256 i = 0; i < installs.length; i++) {
            vm.prank(owner);
            (bool success,) = owner.call(_uninstall(installs[i]));
            assertTrue(success);
        }
    }

    /// @dev The creation through Slice's Staker: `deployWithFactory(KernelFactory, deploy(...))`.
    function _stakedInitCode() private view returns (bytes memory) {
        return abi.encodePacked(
            address(staker),
            abi.encodeCall(
                Staker.deployWithFactory,
                (address(kernelFactory), abi.encodeCall(IKernelV4Factory.deploy, (packages, INDEX)))
            )
        );
    }

    /// @dev `op` in `handleOps`: whether its call ran, and what EntryPoint charged for it.
    function _relay(PackedUserOperation memory op) private returns (bool ran, uint256 charged) {
        vm.recordLogs();
        _submit(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] != IEntryPoint.UserOperationEvent.selector) continue;
            (, ran, charged,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            return (ran, charged);
        }
        revert("handleOps included no operation");
    }

    function _signatureError() private pure returns (bytes memory) {
        return abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error");
    }

    function _validationRevert(bytes4 selector) private pure returns (bytes memory) {
        return _validationRevert(abi.encodeWithSelector(selector));
    }

    function _validationRevert(bytes memory reason) private pure returns (bytes memory) {
        return abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", reason);
    }

    // ==================== State ====================

    function _kernel(address owner) private pure returns (IKernelV4Installs) {
        return IKernelV4Installs(owner);
    }

    function _permission(address owner, bytes4 id) private view returns (IKernelV4Installs.ValidationInfo memory) {
        return _kernel(owner).validationInfo(bytes21(abi.encodePacked(bytes1(0x02), id)));
    }

    function _installed(address owner, bytes4 id) private view returns (bool) {
        return _permission(owner, id).installed;
    }

    function _assertInstalled(address owner, bytes4 id, uint256 key) private view {
        IKernelV4Installs.ValidationInfo memory info = _permission(owner, id);
        assertTrue(info.installed);
        assertEq(info.signer, address(webAuthnSigner));
        assertEq(info.policies.length, 1);
        assertEq(info.policies[0], address(devicePolicy));
        (uint256 x, uint256 y) = webAuthnSigner.webAuthnSignerStorage(bytes32(id), owner);
        (uint256 keyX, uint256 keyY) = _webAuthnKey(key);
        assertEq(x, keyX);
        assertEq(y, keyY);
    }

    function _rootIs(address owner, uint256 key) private view returns (bool) {
        return _kernel(owner).root() == bytes21(abi.encodePacked(bytes1(0x01), address(rootValidator)))
            && _rootIsPasskey(address(rootValidator), owner, key);
    }

    // ==================== Traces ====================

    /// @dev `op` runs through `handleOps`; then, from the state it started in, the opcodes of its
    ///      validation, the sender's creation included.
    function _validation(PackedUserOperation memory op) private returns (Vm.DebugStep[] memory steps) {
        uint256 initial = vm.snapshotState();
        _submit(op);
        assertEq(recorder.lastCaller(), op.sender);
        vm.revertToState(initial);
        return _traceValidation(op);
    }

    function _assertFollowsTheRules(Vm.DebugStep[] memory steps, address owner, address module)
        private
        pure
        returns (Erc7562Trace.Report memory report)
    {
        report = Erc7562Trace.inspect(steps, owner, module);
        assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
        assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
    }

    /// @dev Besides the root validator and the devices' signer, checked apart, storage is touched
    ///      only by the sender, whose own it is, and by `factory` where the operation names one.
    ///      The sender's frames, Kernel's code, read nothing of the environment either.
    function _assertNoOtherStorageIsTouched(Vm.DebugStep[] memory steps, address sender, address factory) private view {
        for (uint256 i = 0; i < steps.length; i++) {
            uint8 opcode = steps[i].opcode;
            if (opcode != 0x54 && opcode != 0x55 && opcode != 0x5c && opcode != 0x5d) continue;
            address user = steps[i].contractAddr;
            // This contract's frame is the recording's own, around the validation.
            if (user == sender || user == factory || user == address(this)) continue;
            assertTrue(user == address(rootValidator) || user == address(webAuthnSigner), vm.toString(user));
        }
        assertFalse(Erc7562Trace.inspect(steps, sender, sender).usedBlockedOpcode);
    }

    /// @dev The selector of every call into EntryPoint among `steps`: `CALL`, `CALLCODE`,
    ///      `DELEGATECALL` and `STATICCALL` name their target second on the stack.
    function _entryPointCalls(Vm.DebugStep[] memory steps) private pure returns (bytes4[] memory selectors) {
        uint256 count;
        for (uint256 pass = 0; pass < 2; pass++) {
            if (pass == 1) selectors = new bytes4[](count);
            count = 0;
            for (uint256 i = 0; i < steps.length; i++) {
                uint8 opcode = steps[i].opcode;
                if (opcode != 0xf1 && opcode != 0xf2 && opcode != 0xf4 && opcode != 0xfa) continue;
                if (address(uint160(steps[i].stack[1])) != address(ENTRY_POINT)) continue;
                if (pass == 1) selectors[count] = bytes4(steps[i].memoryInput);
                count++;
            }
        }
    }
}
