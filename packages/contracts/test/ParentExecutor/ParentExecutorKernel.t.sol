// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ParentExecutor} from "../../src/executors/ParentExecutor.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {IKernelV4Modules} from "../AppGrant/AppGrantFixture.sol";
import {CallRecorder} from "../utils/KernelV4Harness.sol";
import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

contract ParentExecutorKernelTest is WeightedOwnersFixture {
    ParentExecutor private executor;
    CallRecorder private recorder;
    address private parent;
    address private child;

    function setUp() public {
        _deployKernelV4();
        _owners();
        executor = new ParentExecutor();
        recorder = new CallRecorder();
        KernelInstall[] memory packages = new KernelInstall[](1);
        packages[0] = _rootInstall(address(validator), _config(ALICE, 0));
        parent = kernelFactory.deploy(packages, 0);
        packages = new KernelInstall[](2);
        packages[0] = _rootInstall(address(validator), _config(BOB, 1));
        packages[1] = KernelInstall(2, address(executor), abi.encode(parent, uint256(0)), "");
        child = kernelFactory.deploy(packages, 0);
        assertEq(executor.parent(child), parent);
    }

    function testParentAccountTakesBackChildThroughExecutor() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(validator), 0, abi.encodeCall(WeightedValidator.onUninstall, ("")));
        calls[1] = Execution(address(validator), 0, abi.encodeCall(WeightedValidator.onInstall, (_config(ALICE, 0))));
        PackedUserOperation memory op = _op(
            parent,
            0,
            "",
            _single(
                address(executor), 0, abi.encodeCall(ParentExecutor.execute, (child, BATCH_MODE, abi.encode(calls)))
            )
        );
        op.signature = _rootSignature(op, ALICE, 0, _configHash(ALICE, 0));
        _submit(op);
        assertEq(validator.configurationHash(child), _configHash(ALICE, 0));
        (uint24 oldWeight,) = validator.guardian(_owner(BOB, 1), child);
        (uint24 newWeight,) = validator.guardian(_owner(ALICE, 0), child);
        assertEq(oldWeight, 0);
        assertEq(newWeight, 1);
        op = _op(child, 0, "", _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (5, parent))));
        op.signature = _rootSignature(op, BOB, 1, _configHash(ALICE, 0));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        op.signature = _rootSignature(op, ALICE, 0, _configHash(ALICE, 0));
        _submit(op);
        assertEq(recorder.lastCaller(), child);
        assertEq(recorder.callCount(), 1);
    }

    function testUnrelatedCallerCannotExecuteEvenWithParentAddressInCalldata() public {
        vm.expectRevert(ParentExecutor.Unauthorized.selector);
        executor.execute(child, SINGLE_MODE, abi.encodePacked(parent, uint256(0), hex""));
        vm.expectRevert(ParentExecutor.Unauthorized.selector);
        vm.prank(child);
        executor.execute(child, SINGLE_MODE, abi.encodePacked(parent, uint256(0), hex""));
    }

    function testRevokingExecutorEndsParentsAuthority() public {
        vm.expectEmit(address(executor));
        emit ParentExecutor.ParentSet(child, address(0), _next(child, 0));
        vm.prank(child);
        IKernelV4Modules(child).uninstallModule(2, address(executor), abi.encode(bytes(""), bytes("")));
        assertEq(executor.parent(child), address(0));
        assertEq(executor.generation(child), _next(child, 0));
        vm.expectRevert(ParentExecutor.Unauthorized.selector);
        vm.prank(parent);
        executor.execute(child, SINGLE_MODE, abi.encodePacked(parent, uint256(0), hex""));
    }

    function testForwardedValueIsExecutedAsChildAndNothingIsHeldByExecutor() public {
        vm.deal(parent, 1 ether);
        vm.prank(parent);
        executor.execute{value: 1 ether}(child, SINGLE_MODE, abi.encodePacked(address(0xBEEF), uint256(1 ether), hex""));
        assertEq(address(0xBEEF).balance, 1 ether);
        assertEq(address(executor).balance, 0);
        assertEq(child.balance, 0);
    }

    /// @dev A wallet account's link and unlink are logged; anything else's link is not.
    function testOnlyWalletAccountsLogTheirParent() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        vm.expectEmit(address(executor));
        emit ParentExecutor.ParentSet(wallet, parent, 0);
        vm.prank(wallet);
        executor.onInstall(abi.encode(parent, uint256(0)));
        vm.expectEmit(address(executor));
        emit ParentExecutor.ParentSet(wallet, address(0), _next(wallet, 0));
        vm.prank(wallet);
        executor.onUninstall("");
        vm.recordLogs();
        executor.onInstall(abi.encode(parent, uint256(0)));
        assertEq(executor.parent(address(this)), parent);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function testInstallationRejectsSelfZeroAndOverwritingParent() public {
        vm.expectRevert(ParentExecutor.InvalidParent.selector);
        executor.onInstall(abi.encode(address(0), uint256(0)));
        vm.expectRevert(ParentExecutor.InvalidParent.selector);
        executor.onInstall(abi.encode(address(this), uint256(0)));
        executor.onInstall(abi.encode(parent, uint256(0)));
        vm.expectRevert(abi.encodeWithSelector(ParentExecutor.AlreadyInitialized.selector, address(this)));
        executor.onInstall(abi.encode(child, uint256(0)));
        assertEq(executor.parent(address(this)), parent);
    }

    function testInstallMustNameTheCurrentGeneration() public {
        vm.expectRevert(abi.encodeWithSelector(ParentExecutor.StaleLink.selector, address(this), 0));
        executor.onInstall(abi.encode(parent, uint256(1)));
        executor.onInstall(abi.encode(parent, uint256(0)));
        executor.onUninstall("");
        uint256 next = _next(address(this), 0);
        vm.expectRevert(abi.encodeWithSelector(ParentExecutor.NotInitialized.selector, address(this)));
        executor.onUninstall("");
        vm.expectRevert(abi.encodeWithSelector(ParentExecutor.StaleLink.selector, address(this), next));
        executor.onInstall(abi.encode(parent, uint256(0)));
        executor.onInstall(abi.encode(parent, next));
        assertEq(executor.parent(address(this)), parent);
        assertEq(executor.generation(address(this)), next);
    }

    /// @dev Generations differ per chain: an approval naming the generation one chain reached after a
    ///      removal (signed chain-agnostic) can't restore the link after another chain's removal.
    function testAGenerationFromAnotherChainIsStale() public {
        uint256 initial = vm.snapshotState();
        vm.chainId(10);
        executor.onInstall(abi.encode(parent, uint256(0)));
        executor.onUninstall("");
        uint256 optimism = executor.generation(address(this));

        vm.revertToState(initial);
        vm.chainId(8453);
        executor.onInstall(abi.encode(parent, uint256(0)));
        executor.onUninstall("");
        uint256 base = executor.generation(address(this));
        assertTrue(base != optimism);
        vm.expectRevert(abi.encodeWithSelector(ParentExecutor.StaleLink.selector, address(this), base));
        executor.onInstall(abi.encode(parent, optimism));
        executor.onInstall(abi.encode(parent, base));
        assertEq(executor.parent(address(this)), parent);
    }

    /// @dev The child's root approved the same link twice and one approval was spent. After the
    ///      root removes the link, the unspent approval no longer restores it; a new approval
    ///      naming the current generation does.
    function testUnspentRootApprovalCannotRelinkARemovedParent() public {
        KernelInstall[] memory link = new KernelInstall[](1);
        link[0] = KernelInstall(2, address(executor), abi.encode(parent, uint256(0)), "");
        uint256 stale = IKernelV4Modules(child).nonce(6);
        bytes memory staleApproval = _linkApproval(stale, link);

        vm.prank(child);
        IKernelV4Modules(child).uninstallModule(2, address(executor), abi.encode(bytes(""), bytes("")));
        assertEq(IKernelV4Modules(child).nonce(6), stale);

        vm.expectRevert(IKernelV4Modules.ModuleInstallFailed.selector);
        vm.prank(address(0x51A9));
        IKernelV4Modules(child).installModule(false, stale, link, staleApproval);
        assertEq(executor.parent(child), address(0));
        vm.expectRevert(ParentExecutor.Unauthorized.selector);
        vm.prank(parent);
        executor.execute(child, SINGLE_MODE, abi.encodePacked(address(recorder), uint256(0), hex""));

        link[0] = KernelInstall(2, address(executor), abi.encode(parent, executor.generation(child)), "");
        bytes memory current = _linkApproval(stale, link);
        vm.prank(address(0x51A9));
        IKernelV4Modules(child).installModule(false, stale, link, current);
        assertEq(executor.parent(child), parent);
    }

    /// @dev A removal holds on the chains it reaches. The creation configuration is part of the
    ///      child's address, so wherever the child has no code anyone can create it with the link
    ///      to the removed parent, which then acts as the child. Removing a parent link therefore
    ///      creates the child and uninstalls the link on every supported chain, as root rotations
    ///      and device removals do: one operation of the child's root does both.
    function testARemovalHoldsOnlyOnTheChainsItReaches() public {
        KernelInstall[] memory packages = new KernelInstall[](2);
        packages[0] = _rootInstall(address(validator), _config(BOB, 1));
        packages[1] = KernelInstall(2, address(executor), abi.encode(parent, uint256(0)), "");
        address sibling = kernelFactory.getAddress(packages, 1);
        vm.deal(sibling, 1 ether);
        uint256 initial = vm.snapshotState();

        vm.chainId(8453);
        PackedUserOperation memory op = _op(
            sibling,
            ENTRY_POINT.getNonce(sibling, 0),
            _initCode(packages, 1),
            abi.encodeCall(IKernelV4Modules.uninstallModule, (2, address(executor), abi.encode(bytes(""), bytes(""))))
        );
        op.signature = _rootSignature(op, BOB, 1, _configHash(BOB, 1));
        _submit(op);
        assertEq(executor.parent(sibling), address(0));
        vm.expectRevert(ParentExecutor.Unauthorized.selector);
        vm.prank(parent);
        executor.execute(sibling, SINGLE_MODE, abi.encodePacked(parent, uint256(0.5 ether), hex""));

        vm.revertToState(initial);
        vm.chainId(10);
        vm.prank(address(0x51A9));
        kernelFactory.deploy(packages, 1);
        assertEq(executor.parent(sibling), parent);
        vm.prank(parent);
        executor.execute(sibling, SINGLE_MODE, abi.encodePacked(parent, uint256(1 ether), hex""));
        assertEq(parent.balance, 1 ether);
    }

    function _next(address account, uint256 previous) private view returns (uint256) {
        return uint96(uint256(keccak256(abi.encode(block.chainid, account, previous))));
    }

    function _linkApproval(uint256 installNonce, KernelInstall[] memory link) private view returns (bytes memory) {
        return _one(BOB, 1, _rootMessage(_installDigest(child, installNonce, link), validator.configurationHash(child)));
    }
}
