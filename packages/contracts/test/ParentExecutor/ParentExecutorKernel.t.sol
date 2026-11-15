// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ParentExecutor} from "../../src/executors/ParentExecutor.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {IKernelV4Modules} from "../CallPolicy/AppGrantFixture.sol";
import {CallRecorder} from "../utils/KernelV4Harness.sol";
import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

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
        packages[1] = KernelInstall(2, address(executor), abi.encode(parent), "");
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
        op.signature = _rootSignature(op, ALICE, 0, 1);
        _submit(op);
        assertEq(validator.configurationEpoch(child), 2);
        (uint24 oldWeight,) = validator.guardian(_owner(BOB, 1), child);
        (uint24 newWeight,) = validator.guardian(_owner(ALICE, 0), child);
        assertEq(oldWeight, 0);
        assertEq(newWeight, 1);
        op = _op(child, 0, "", _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (5, parent))));
        op.signature = _rootSignature(op, BOB, 1, 2);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        op.signature = _rootSignature(op, ALICE, 0, 2);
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
        vm.prank(child);
        IKernelV4Modules(child).uninstallModule(2, address(executor), abi.encode(bytes(""), bytes("")));
        assertEq(executor.parent(child), address(0));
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

    function testInstallationRejectsSelfZeroAndOverwritingParent() public {
        vm.expectRevert(ParentExecutor.InvalidParent.selector);
        executor.onInstall(abi.encode(address(0)));
        vm.expectRevert(ParentExecutor.InvalidParent.selector);
        executor.onInstall(abi.encode(address(this)));
        executor.onInstall(abi.encode(parent));
        vm.expectRevert(abi.encodeWithSelector(ParentExecutor.AlreadyInitialized.selector, address(this)));
        executor.onInstall(abi.encode(child));
        assertEq(executor.parent(address(this)), parent);
    }
}
