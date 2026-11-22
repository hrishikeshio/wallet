// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {CallRecorder} from "../utils/KernelV4Harness.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {IWeightedMessageAccount, WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";

/// @dev Owner changes through a Kernel v4 account: one approval of every chain's operation, each
///      with its own fees, and the other owners' approvals surviving the change.
contract WeightedOwnerChangesKernelTest is WeightedOwnersFixture {
    uint256 private constant ROLLUP = 8453;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        _owners();
        recorder = new CallRecorder();
        packages.push(_rootInstall(address(validator), _config(BOB, 1)));
        account = _accountAddress(packages, 0);
        kernelFactory.deploy(packages, 0);
        vm.deal(account, 1 ether);
    }

    function _addAlice() private view returns (bytes memory) {
        return _single(address(validator), 0, abi.encodeCall(WeightedValidator.addOwner, (_owner(ALICE, 0), 1)));
    }

    /// @dev The account's operation on `chainId` with that chain's fees, its final hash and its
    ///      proposal hash.
    function _onChain(uint256 chainId, uint128 priorityFee, uint128 maxFee, bytes memory callData)
        private
        returns (PackedUserOperation memory op, bytes32 leaf, bytes32 proposal)
    {
        uint256 home = block.chainid;
        vm.chainId(chainId);
        op = _withFees(_op(account, _rootNonce(0, false), "", callData), priorityFee, maxFee);
        leaf = _finalDigest(address(validator), false, _signingHash(op), op.nonce, validator.installHash(account));
        proposal = _proposal(address(validator), false, op, bytes32(0), validator.installHash(account));
        vm.chainId(home);
    }

    function _pair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @dev One approval of several operations: the final root with this operation's proof, then
    ///      its own proposal hash with no proof, which one approval leaves unsigned.
    function _operations(bytes32 root, bytes32 sibling, bytes32 proposal, bytes memory approval)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(bytes1(0xff), root, uint8(1), sibling, proposal, uint8(0), approval);
    }

    function _operationsDigest(bytes32 root) private view returns (bytes32) {
        return _typedDataHash(
            _weightedDomain(address(validator), false, true),
            keccak256(abi.encode(keccak256("WeightedUserOperations(bytes32 root)"), root))
        );
    }

    /// @dev Ethereum's and a rollup's operations for `callData`, each at its chain's fees, signed by
    ///      BOB with one approval of both.
    function _signedOnBoth(bytes memory callData)
        private
        returns (PackedUserOperation memory l1, PackedUserOperation memory l2)
    {
        bytes32 l1Leaf;
        bytes32 l2Leaf;
        bytes32 proposal;
        (l1, l1Leaf, proposal) = _onChain(1, 2 gwei, 30 gwei, callData);
        bytes32 l2Proposal;
        (l2, l2Leaf, l2Proposal) = _onChain(ROLLUP, 0.001 gwei, 0.01 gwei, callData);
        bytes32 root = _pair(l1Leaf, l2Leaf);
        bytes memory approval = _one(BOB, 1, _operationsDigest(root));
        l1.signature = _operations(root, l2Leaf, proposal, approval);
        l2.signature = _operations(root, l1Leaf, l2Proposal, approval);
    }

    /// @dev BOB approves once; Ethereum and a rollup each run their own operation at their own fees,
    ///      ALICE becomes an owner on both, and a message BOB signed before still verifies.
    function testOneApprovalAddsAnOwnerOnEveryChainAndKeepsSignatures() public {
        bytes32 message = keccak256("signed in");
        (PackedUserOperation memory l1, PackedUserOperation memory l2) = _signedOnBoth(_addAlice());
        assertTrue(l1.gasFees != l2.gasFees);
        uint256 snapshot = vm.snapshotState();
        uint256[2] memory chains = [uint256(1), ROLLUP];
        for (uint256 i; i < chains.length; i++) {
            vm.revertToState(snapshot);
            vm.chainId(chains[i]);
            // Kernel's message domain names the chain, so BOB signs on each before the change.
            bytes32 digest = _typedDataHash(
                _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), message))
            );
            bytes memory signedBefore =
                bytes.concat(hex"00", _one(BOB, 1, _rootMessage(digest, validator.installHash(account))));
            _submit(i == 0 ? l1 : l2);
            (uint24 weight,,) = validator.owners(_owner(ALICE, 0), account);
            assertEq(weight, 1);
            assertEq(IWeightedMessageAccount(account).isValidSignature(message, signedBefore), MAGIC);
            PackedUserOperation memory next = _op(account, _rootNonce(1, false), "", _record());
            next.signature = _rootSignature(next, ALICE, 0, validator.installHash(account));
            _submit(next);
            assertEq(recorder.callCount(), 1);
        }
    }

    /// @dev Removing BOB's key through the account: its approvals stop counting, ALICE's stand.
    function testRemovalThroughTheAccountVoidsOnlyTheRemovedKey() public {
        PackedUserOperation memory op = _op(account, _rootNonce(0, false), "", _addAlice());
        op.signature = _rootSignature(op, BOB, 1, validator.installHash(account));
        _submit(op);
        bytes32 message = keccak256("signed in");
        bytes32 digest = _typedDataHash(
            _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), message))
        );
        bytes memory bob = bytes.concat(hex"00", _one(BOB, 1, _rootMessage(digest, validator.installHash(account))));
        bytes memory alice = bytes.concat(hex"00", _one(ALICE, 0, _rootMessage(digest, validator.installHash(account))));
        op = _op(
            account,
            _rootNonce(1, false),
            "",
            _single(address(validator), 0, abi.encodeCall(WeightedValidator.removeOwner, (_owner(BOB, 1))))
        );
        op.signature = _rootSignature(op, ALICE, 0, validator.installHash(account));
        _submit(op);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message, bob), INVALID);
        assertEq(IWeightedMessageAccount(account).isValidSignature(message, alice), MAGIC);
    }

    /// @dev Validating an operation under one approval of several touches only the account's storage.
    function testSeveralOperationsValidateWithAccountAssociatedStorage() public {
        (PackedUserOperation memory l1, bytes32 l1Leaf, bytes32 l1Proposal) =
            _onChain(block.chainid, 1 gwei, 2 gwei, _addAlice());
        bytes32 sibling = keccak256("another chain's operation");
        bytes32 root = _pair(l1Leaf, sibling);
        l1.signature = _operations(root, sibling, l1Proposal, _one(BOB, 1, _operationsDigest(root)));
        Vm.DebugStep[] memory steps = _traceValidation(l1);
        Erc7562Trace.Report memory report = Erc7562Trace.inspect(steps, account, address(validator));
        assertGt(report.reads, 0);
        assertFalse(report.touchedUnassociatedStorage);
        assertFalse(report.usedBlockedOpcode);
        _submit(l1);
        (uint24 weight,,) = validator.owners(_owner(ALICE, 0), account);
        assertEq(weight, 1);
    }

    function _record() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }
}
