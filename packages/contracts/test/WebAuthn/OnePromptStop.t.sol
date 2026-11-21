// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {INonceManager} from "account-abstraction/interfaces/INonceManager.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ScopedCallPolicy, ParamRule, Permission} from "../../src/policies/ScopedCallPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {GuardianSignatures} from "../WeightedOwners/GuardianSignatures.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IKernelV4Stop {
    function setValidNonceFrom(uint64 sequence) external payable;
}

/// @dev The stop of a recovery request that one passkey signs once for every chain, whatever each
///      chain ran before, through Kernel v4 (c960b42) and EntryPoint v0.9 `handleOps`.
///
///      It is one operation of the root in Kernel's replayable mode (nonce bit 0x40) with a zero
///      fee, whose only calls are EntryPoint's `incrementNonce`, twice, on the request's own key.
///      Any of the root's owners signs it: the passkey the account was created with, or one added
///      since (`WeightedValidator.addOwner`). Unlike the stop of ZeroFeeAccountChange.t.sol, which
///      runs on nonce key 0 of the root's replayable key, beside every other account change, it
///      runs on a key of its own: the root's replayable key under the request's own two-byte nonce
///      key. Nothing else of the account is signed there, so the key stands at sequence 0 on
///      every chain and the one signature serves them all. An EOA that holds none of the
///      account's keys sends it and pays for the transaction. The account holds no ETH and no
///      EntryPoint deposit, and the block has a base fee.
contract OnePromptStopTest is KernelV4Harness {
    bytes4 private constant RECOVERY_ID = 0x7ec0ae42;
    /// @dev The request's own nonce key under the recovery permission, 1 to 65,535.
    uint16 private constant REQUEST_KEY = 0x51ce;
    uint48 private constant DELAY = 3 days;
    uint48 private constant EXPIRATION = 30 days;
    /// @dev The passkey the account is created with.
    uint256 private constant ROOT_KEY = 0xA11CE;
    /// @dev A passkey `account` adds as an owner of its root.
    uint256 private constant ADDED_KEY = 0xADDED;
    uint256 private constant NEW_ROOT_KEY = 0xB0B;
    uint256 private constant GUARDIAN_KEY = 0xC0FFEE;
    uint256 private constant RECOVERY_POLICIES = 2;
    uint256 private constant BASE_FEE = 30 gwei;
    /// @dev The verification gas a stop is signed with.
    uint256 private constant VERIFICATION_GAS = 800_000;
    uint256 private constant CALL_GAS = 1_000_000;

    enum Proposed {
        Nowhere,
        Pending,
        PastItsDelay
    }

    WeightedValidator private rootValidator;
    ScopedCallPolicy private callPolicy;
    TimelockPolicy private timelock;
    WeightedSigner private guardians;
    KernelInstall[] private packages;
    address private account;
    /// @dev The same account at another index, with no code.
    address private fresh;
    address private relayer = makeAddr("Slice relayer");
    address private stranger = makeAddr("stranger");

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        callPolicy = new ScopedCallPolicy();
        timelock = new TimelockPolicy();
        guardians = new WeightedSigner();
        submitter = relayer;
        vm.deal(relayer, 1 ether);
        vm.fee(BASE_FEE);

        packages.push(_rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY)));
        KernelInstall[] memory method = _recoveryMethod();
        for (uint256 i = 0; i < method.length; i++) {
            packages.push(method[i]);
        }
        account = kernelFactory.deploy(packages, 0);
        _addPasskeyOwner(address(rootValidator), account, ADDED_KEY);
        fresh = kernelFactory.getAddress(packages, 7);
    }

    // ==================== The stop's own key ====================

    function testAStopSignedByTheCreationsPasskeyRunsOnTheRequestsOwnKey() public {
        _assertAStopRuns(ROOT_KEY);
    }

    function testAStopSignedByAnAddedPasskeyRunsOnTheRequestsOwnKey() public {
        _assertAStopRuns(ADDED_KEY);
    }

    /// @dev The stop's key is the root's replayable key with the request's own two-byte key in the
    ///      nonce's key field, `0x40 ‖ 0x00 ‖ 20 zero bytes ‖ request key`, whichever owner signs
    ///      it. EntryPoint counts each 192-bit key on its own, so the stop moves neither the key
    ///      the root's account changes run on (nonce key 0) nor the request's.
    function testAStopsKeyIsNeitherTheRootsChangeKeyNorTheRequests() public pure {
        assertEq(_stopKey(), uint192(0x40) << 184 | REQUEST_KEY);
        assertEq(_requestKey(), uint192(0x4002) << 176 | uint192(uint32(RECOVERY_ID)) << 144 | REQUEST_KEY);
        assertTrue(_stopKey() != _changeKey());
        assertTrue(_stopKey() != _requestKey());
    }

    // ==================== Every chain, however it stands ====================

    /// @dev Signed once, before any chain is chosen, by either owner. The same bytes then run on
    ///      chains that stand differently: the root's own account changes at sequence 0, 1 or 3 of
    ///      nonce key 0; the request's proposal never sent, pending, or past its delay and
    ///      executable; and the request's key already burned by an earlier stop. Each
    ///      `incrementNonce` moves the request's key by one from wherever it stands, so it ends two
    ///      past where it stood: at 2 or more everywhere, past both of the request's nonces. The
    ///      proposal (sequence 0) and the execution (sequence 1) are then refused by EntryPoint for
    ///      good.
    function testTheSameSignedStopRunsOnChainsThatStandDifferently() public {
        uint256[2] memory keys = [ROOT_KEY, ADDED_KEY];
        PackedUserOperation[2] memory stops = [_stop(ROOT_KEY), _stop(ADDED_KEY)];
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(account, 0);
        uint256 initial = vm.snapshotState();
        uint64[4] memory chains = [uint64(1), 10, 8453, 42161];
        uint8[3] memory changes = [0, 1, 3];
        uint256 run;

        for (uint256 signer = 0; signer < 2; signer++) {
            for (uint256 c = 0; c < changes.length; c++) {
                for (uint256 p = 0; p < 3; p++) {
                    for (uint256 burned = 0; burned < 2; burned++) {
                        vm.revertToState(initial);
                        vm.chainId(chains[run++ % chains.length]);

                        // The root's own account changes on nonce key 0, before the stop.
                        for (uint64 i = 0; i < changes[c]; i++) {
                            _submit(_change(keys[signer], i));
                        }
                        assertEq(_sequence(_changeKey()), changes[c]);
                        // Where the request stands.
                        if (Proposed(p) != Proposed.Nowhere) _submit(propose);
                        if (Proposed(p) == Proposed.PastItsDelay) vm.warp(block.timestamp + DELAY + 1);
                        if (burned == 1) _burnAsAnEarlierStop();
                        uint64 before = _sequence(_requestKey());
                        assertEq(before, (Proposed(p) == Proposed.Nowhere ? 0 : 1) + 2 * burned);

                        (bool ran, uint256 charged) = _relay(stops[signer]);

                        assertTrue(ran);
                        assertEq(charged, 0);
                        assertEq(_sequence(_requestKey()), before + 2);
                        assertEq(_sequence(_stopKey()), 1);
                        assertEq(_sequence(_changeKey()), changes[c]);
                        assertEq(account.balance, 0);
                        assertEq(ENTRY_POINT.balanceOf(account), 0);
                        // Neither of the request's operations validates again, now or later.
                        _assertRefused(propose);
                        _assertRefused(execute);
                        vm.warp(block.timestamp + DELAY + 1);
                        _assertRefused(execute);
                        assertTrue(_rootUnchanged());
                    }
                }
            }
        }
        assertEq(run, 36);
    }

    // ==================== Where it does not run ====================

    /// @dev EntryPoint's sequences only grow: the same bytes run once on a chain. Every owner's stop
    ///      of a request takes the same key at the same sequence, so once one ran, another owner's
    ///      is refused too.
    function testAStopRunsOnceOnAChain() public {
        PackedUserOperation memory stop = _stop(ROOT_KEY);
        _submit(stop);
        _assertRefused(stop);
        _assertRefused(_stop(ADDED_KEY));
        assertEq(_sequence(_requestKey()), 2);
        assertEq(_sequence(_stopKey()), 1);
    }

    /// @dev Once the recovery ran, the recovered passkey is the root's only owner: the rotation's
    ///      `onUninstall` takes out every earlier owner, the added one too. Each earlier owner's
    ///      stop is then a signature of a key the account no longer holds: refused, with its nonce
    ///      unspent.
    function testNoEarlierOwnersStopRunsOnceTheRecoveryExecuted() public {
        PackedUserOperation[2] memory stops = [_stop(ROOT_KEY), _stop(ADDED_KEY)];
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(account, 0);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);
        _submit(execute);
        assertTrue(_rootIsPasskey(address(rootValidator), account, NEW_ROOT_KEY));
        assertEq(_sequence(_requestKey()), 2);

        for (uint256 i = 0; i < stops.length; i++) {
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _submit(stops[i]);
        }
        assertEq(_sequence(_stopKey()), 0);
        assertEq(_sequence(_requestKey()), 2);
        assertTrue(_rootIsPasskey(address(rootValidator), account, NEW_ROOT_KEY));
    }

    /// @dev A passkey the account removed from its root on a chain stops nothing there: its weight
    ///      is gone, and the root refuses its approval with the nonce unspent. The other owner's
    ///      stop, signed before the removal, still runs: `removeOwner` keeps the install hash its
    ///      approval signs.
    function testAStopSignedByAnOwnerTheChainRemovedDoesNotRun() public {
        PackedUserOperation memory removed = _stop(ADDED_KEY);
        PackedUserOperation memory kept = _stop(ROOT_KEY);
        vm.prank(account);
        rootValidator.removeOwner(_passkeyOwner(ADDED_KEY));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(removed);
        assertEq(_sequence(_stopKey()), 0);
        assertEq(_sequence(_requestKey()), 0);

        (bool ran,) = _relay(kept);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 2);
    }

    /// @dev Where the account has no code EntryPoint refuses every operation of it without
    ///      `initCode`, and a replayable operation carries none. KernelFactory checks no caller:
    ///      once anyone creates the account there, the same bytes run. The passkey here is the one
    ///      the account is created with.
    function testAStopRunsWhereTheAccountHasNoCodeOnlyOnceItIsDeployed() public {
        PackedUserOperation memory stop = _stopOf(fresh, ROOT_KEY, _stopNonce(0));
        assertEq(fresh.code.length, 0);

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA20 account not deployed"));
        _submit(stop);

        vm.prank(stranger);
        kernelFactory.deploy(packages, 7);
        (bool ran, uint256 charged) = _relayOf(fresh, stop);
        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(uint64(ENTRY_POINT.getNonce(fresh, _requestKey())), 2);
        assertEq(fresh.balance, 0);
    }

    /// @dev Why a stop is worth keeping for a chain where the account has no code. A recoverer can
    ///      create the account there (it starts with the recovery it was created with) and send
    ///      the request's proposal. The stop signed long before, for no chain in particular, still
    ///      runs then: the request's key goes from 1 to 3 and the execution never validates.
    function testAStopSignedBeforeTheAccountExistsEndsARequestStartedThereLater() public {
        PackedUserOperation memory stop = _stopOf(fresh, ROOT_KEY, _stopNonce(0));
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(fresh, 0);

        vm.prank(stranger);
        kernelFactory.deploy(packages, 7);
        _submit(propose);
        assertEq(uint64(ENTRY_POINT.getNonce(fresh, _requestKey())), 1);

        (bool ran, uint256 charged) = _relayOf(fresh, stop);
        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(uint64(ENTRY_POINT.getNonce(fresh, _requestKey())), 3);
        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(execute);
        assertTrue(_rootIsPasskey(address(rootValidator), fresh, ROOT_KEY));
    }

    /// @dev A passkey added on one chain signs the stop before every chain holds it. Where the
    ///      account exists but the add has not run, the root refuses its approval and the
    ///      request's key stays where it was. Once the add lands there (here the account's own
    ///      `addOwner`), the same bytes run: still one signature of the added passkey.
    function testAStopSignedByAnAddedPasskeyRunsOnceTheAddLandsOnTheChain() public {
        PackedUserOperation memory stop = _stopOf(fresh, ADDED_KEY, _stopNonce(0));
        vm.prank(stranger);
        kernelFactory.deploy(packages, 7);

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(stop);
        assertEq(uint64(ENTRY_POINT.getNonce(fresh, _requestKey())), 0);

        _addPasskeyOwner(address(rootValidator), fresh, ADDED_KEY);
        (bool ran, uint256 charged) = _relayOf(fresh, stop);
        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(uint64(ENTRY_POINT.getNonce(fresh, _requestKey())), 2);
    }

    /// @dev Kernel's floor under its install nonces (`setValidNonceFrom`, which Slice never
    ///      raises) ends every unused install approval. It is no part of an operation's
    ///      validation: a stop still runs under it, whichever owner signed it.
    function testARaisedInstallNonceFloorStopsNoStop() public {
        vm.prank(account);
        IKernelV4Stop(account).setValidNonceFrom(5);
        uint256 raised = vm.snapshotState();

        uint256[2] memory keys = [ROOT_KEY, ADDED_KEY];
        for (uint256 i = 0; i < keys.length; i++) {
            vm.revertToState(raised);
            (bool ran,) = _relay(_stop(keys[i]));
            assertTrue(ran);
            assertEq(_sequence(_requestKey()), 2);
        }
    }

    // ==================== The proposal left pending ====================

    /// @dev The stop cancels nothing: where the request's proposal ran, TimelockPolicy still
    ///      holds it as pending, with its window. It can never run: only the operation at the
    ///      proposal's own nonce executes it, and EntryPoint is past that nonce for good. The
    ///      same calls signed by the guardian at the key's next nonce are another operation, which
    ///      TimelockPolicy takes for no proposal. The record stays pending past its expiry, since
    ///      nothing writes it; the account can still cancel it, which only tidies the record.
    function testAProposalLeftPendingByAStopCanNeverRun() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(account, 0);
        _submit(propose);
        (bool ran,) = _relay(_stop(ROOT_KEY));
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 3);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Pending));

        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(execute);
        // The same rotation at the key's next nonce: no proposal of TimelockPolicy's.
        PackedUserOperation memory again = _op(account, _requestNonce(3), "", execute.callData);
        _guardianSign(again);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(again);
        assertTrue(_rootUnchanged());

        vm.warp(block.timestamp + EXPIRATION + 1);
        _assertRefused(execute);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Pending));

        vm.prank(account);
        timelock.cancelProposal(bytes32(RECOVERY_ID), account, execute.callData, execute.nonce);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Cancelled));
    }

    /// @dev A stop ends the request, not the key. The guardians can sign another request on the
    ///      same key from where it now stands (here 3 and 4), and its proposal runs. The first
    ///      stop's bytes are spent on this chain; a second stop is at sequence 1 of the same stop
    ///      key here, and at sequence 0 on a chain the first never reached. There the first stop's
    ///      bytes still run, and bring that chain to sequence 1.
    function testARequestSignedAgainOnAStoppedKeyTakesAnotherStop() public {
        PackedUserOperation memory first = _stop(ROOT_KEY);
        PackedUserOperation memory second = _stopOf(account, ROOT_KEY, _stopNonce(1));
        (PackedUserOperation memory propose,) = _recovery(account, 0);
        (PackedUserOperation memory proposeAgain, PackedUserOperation memory executeAgain) = _recovery(account, 3);
        uint256 missed = vm.snapshotState();

        _submit(propose);
        _submit(first);
        assertEq(_sequence(_requestKey()), 3);
        _submit(proposeAgain);
        assertEq(uint256(_proposalStatus(executeAgain)), uint256(TimelockPolicy.ProposalStatus.Pending));
        _assertRefused(first);
        (bool ran,) = _relay(second);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 6);
        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(executeAgain);

        // A chain the first stop never reached: the second waits for the first.
        vm.revertToState(missed);
        _assertRefused(second);
        _submit(first);
        (ran,) = _relay(second);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 4);
        _assertRefused(proposeAgain);
    }

    // ==================== What Kernel reads of the key ====================

    /// @dev Of a nonce's key Kernel reads the mode byte and the validation type. The rest only
    ///      tells EntryPoint's sequences apart: a stop validates the same with the request's key in
    ///      the two-byte field, and with any bytes in the twenty Kernel ignores, whichever owner
    ///      signs it. The plan uses the two-byte field alone; the wider field is free.
    function testKernelReadsNothingOfAStopsKeyButItsValidation() public {
        uint256 initial = vm.snapshotState();
        uint256[2] memory nonces = [
            uint256(0x40) << 248 | uint256(uint160(uint256(keccak256("any bytes")))) << 80 | uint256(REQUEST_KEY) << 64,
            uint256(0x40) << 248 | uint256(type(uint160).max) << 80 | uint256(type(uint16).max) << 64
        ];
        uint256[2] memory keys = [ROOT_KEY, ADDED_KEY];
        for (uint256 i = 0; i < 4; i++) {
            vm.revertToState(initial);
            uint256 nonce = nonces[i % 2];
            (bool ran, uint256 charged) = _relay(_stopOf(account, keys[i / 2], nonce));
            assertTrue(ran);
            assertEq(charged, 0);
            assertEq(_sequence(_requestKey()), 2);
            assertEq(_sequence(uint192(nonce >> 64)), 1);
        }
    }

    // ==================== ERC-7562 ====================

    /// @dev The stop's validation is that of every replayable operation: Kernel asks EntryPoint
    ///      for its EIP-712 domain once (`Lib4337.chainAgnosticUserOpHash`, OP-054), and nothing
    ///      else calls EntryPoint. The root validator reads the signer's weight from storage
    ///      associated with the account and writes nothing, whichever owner signed. The custom
    ///      key adds no call and no storage.
    function testAStopOnItsOwnKeyValidatesLikeAnyReplayableOperation() public {
        uint256[2] memory keys = [ROOT_KEY, ADDED_KEY];
        for (uint256 i = 0; i < keys.length; i++) {
            bytes4[] memory calls = this.entryPointCalls(_stop(keys[i]));
            assertEq(calls.length, 1);
            assertEq(calls[0], bytes4(keccak256("eip712Domain()")));
            bytes4[] memory ordinary = this.entryPointCalls(_change(keys[i], 0));
            assertEq(ordinary.length, 1);
            assertEq(ordinary[0], calls[0]);

            Vm.DebugStep[] memory steps = _traceValidation(_stop(keys[i]));
            assertGt(_assertFollowsTheRules(steps, address(rootValidator)).reads, 0);
        }
    }

    function entryPointCalls(PackedUserOperation calldata op) external returns (bytes4[] memory) {
        return _entryPointCalls(_traceValidation(op));
    }

    // ==================== Helpers ====================

    function _assertAStopRuns(uint256 key) private {
        PackedUserOperation memory stop = _stop(key);
        assertEq(stop.gasFees, bytes32(0));
        assertEq(stop.preVerificationGas, 0);
        assertEq(stop.accountGasLimits, bytes32(VERIFICATION_GAS << 128 | CALL_GAS));
        assertEq(stop.paymasterAndData.length, 0);
        assertEq(stop.initCode.length, 0);
        assertEq(uint64(stop.nonce), 0);
        assertEq(block.basefee, BASE_FEE);
        assertEq(account.balance, 0);
        assertEq(ENTRY_POINT.balanceOf(account), 0);
        uint256 balance = relayer.balance;

        (bool ran, uint256 charged) = _relay(stop);

        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(_sequence(_requestKey()), 2);
        assertEq(_sequence(_stopKey()), 1);
        assertEq(_sequence(_changeKey()), 0);
        assertEq(account.balance, 0);
        assertEq(ENTRY_POINT.balanceOf(account), 0);
        assertEq(relayer.balance, balance);
    }

    function _relay(PackedUserOperation memory op) private returns (bool ran, uint256 charged) {
        return _relayOf(account, op);
    }

    /// @dev `op` in the relayer's `handleOps`: whether its calls ran, and what EntryPoint charged.
    function _relayOf(address, PackedUserOperation memory op) private returns (bool ran, uint256 charged) {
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

    function _assertRefused(PackedUserOperation memory op) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _submit(op);
    }

    /// @dev The request's EntryPoint key: the recovery permission's replayable key under the
    ///      request's own two-byte nonce key.
    function _requestKey() private pure returns (uint192) {
        return uint192(_requestNonce(0) >> 64);
    }

    function _requestNonce(uint64 sequence) private pure returns (uint256) {
        return _permissionNonce(RECOVERY_ID, sequence, true) | uint256(REQUEST_KEY) << 64;
    }

    /// @dev The stop's nonce: the root's replayable key under the request's own nonce key.
    function _stopNonce(uint64 sequence) private pure returns (uint256) {
        return _rootNonce(sequence, true) | uint256(REQUEST_KEY) << 64;
    }

    function _stopKey() private pure returns (uint192) {
        return uint192(_stopNonce(0) >> 64);
    }

    /// @dev The key the root's account changes run on: its replayable key, nonce key 0.
    function _changeKey() private pure returns (uint192) {
        return uint192(_rootNonce(0, true) >> 64);
    }

    function _sequence(uint192 key) private view returns (uint64) {
        return uint64(ENTRY_POINT.getNonce(account, key));
    }

    /// @dev The stop's whole call data: `incrementNonce` of the request's key, twice.
    function _burns() private pure returns (bytes memory) {
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        for (uint256 i = 0; i < 2; i++) {
            targets[i] = address(ENTRY_POINT);
            data[i] = abi.encodeCall(INonceManager.incrementNonce, (_requestKey()));
        }
        return _batch(targets, data);
    }

    function _stopOf(address owner, uint256 key, uint256 nonce) private view returns (PackedUserOperation memory op) {
        op = _op(owner, nonce, "", _burns());
        op.accountGasLimits = bytes32(VERIFICATION_GAS << 128 | CALL_GAS);
        op.preVerificationGas = 0;
        _sign(op, key);
    }

    function _stop(uint256 key) private view returns (PackedUserOperation memory) {
        return _stopOf(account, key, _stopNonce(0));
    }

    /// @dev One of the root's own account changes: a replayable operation on nonce key 0, here a
    ///      call that does nothing.
    function _change(uint256 key, uint64 sequence) private view returns (PackedUserOperation memory op) {
        op = _op(account, _rootNonce(sequence, true), "", _single(stranger, 0, ""));
        _sign(op, key);
    }

    /// @dev `key`'s approval as an owner of the root, over the creation's install hash, which every
    ///      account here shares, whether or not the account has code yet.
    function _sign(PackedUserOperation memory op, uint256 key) private view {
        op.signature = _passkeyRootSignature(address(rootValidator), op, key, keccak256(_passkeyRootData(ROOT_KEY)));
    }

    /// @dev What an earlier stop of the same request leaves: the account's own two burns.
    function _burnAsAnEarlierStop() private {
        vm.startPrank(account);
        ENTRY_POINT.incrementNonce(_requestKey());
        ENTRY_POINT.incrementNonce(_requestKey());
        vm.stopPrank();
    }

    /// @dev Both passkeys are still the root's owners: no recovery ran.
    function _rootUnchanged() private view returns (bool) {
        return _rootHoldsPasskey(address(rootValidator), account, ROOT_KEY)
            && _rootHoldsPasskey(address(rootValidator), account, ADDED_KEY);
    }

    // ==================== Recovery ====================

    function _recoveryMethod() private view returns (KernelInstall[] memory installs) {
        Permission[] memory permissions = new Permission[](3);
        permissions[0] = _allow(address(timelock), TimelockPolicy.createProposal.selector);
        permissions[1] = _allow(address(rootValidator), WeightedValidator.onUninstall.selector);
        permissions[2] = _allow(address(rootValidator), WeightedValidator.onInstall.selector);
        installs = new KernelInstall[](RECOVERY_POLICIES + 1);
        installs[0] = _policyInstall(RECOVERY_ID, address(callPolicy), abi.encode(permissions));
        installs[1] = _policyInstall(RECOVERY_ID, address(timelock), abi.encode(DELAY, EXPIRATION, address(0)));
        installs[2] = _signerInstall(RECOVERY_ID, address(guardians), _guardianData());
    }

    /// @dev The guardian alone, under the first generation's salt.
    function _guardianData() private pure returns (bytes memory) {
        address[] memory signers = new address[](1);
        signers[0] = vm.addr(GUARDIAN_KEY);
        uint24[] memory weights = new uint24[](1);
        weights[0] = 1;
        return GuardianSignatures.config(signers, weights, 1, bytes32(0));
    }

    function _allow(address target, bytes4 selector) private pure returns (Permission memory) {
        return Permission({
            callType: CallType.wrap(0x00), target: target, selector: selector, valueLimit: 0, rules: new ParamRule[](0)
        });
    }

    /// @dev A request on the request key from sequence `start`: its proposal there and the root's
    ///      rotation it proposes at the next, both signed now by the guardian, replayable and at
    ///      no fee. Slice's own requests start at 0.
    function _recovery(address owner, uint64 start)
        private
        view
        returns (PackedUserOperation memory propose, PackedUserOperation memory execute)
    {
        address[] memory targets = new address[](2);
        targets[0] = address(rootValidator);
        targets[1] = address(rootValidator);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(WeightedValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WeightedValidator.onInstall, (_passkeyRootData(NEW_ROOT_KEY)));
        execute = _op(owner, _requestNonce(start + 1), "", _batch(targets, data));
        propose = _op(
            owner,
            _requestNonce(start),
            "",
            _single(
                address(timelock),
                0,
                abi.encodeCall(TimelockPolicy.createProposal, (bytes32(RECOVERY_ID), execute.callData, execute.nonce))
            )
        );
        _guardianSign(propose);
        _guardianSign(execute);
    }

    function _guardianSign(PackedUserOperation memory op) private view {
        op.signature = _permissionSignature(
            RECOVERY_POLICIES,
            GuardianSignatures.sign(
                GUARDIAN_KEY,
                GuardianSignatures.finalDigest(address(guardians), _signingHash(op), keccak256(_guardianData()), true)
            )
        );
    }

    function _proposalStatus(PackedUserOperation memory execute) private view returns (TimelockPolicy.ProposalStatus) {
        (TimelockPolicy.ProposalStatus status,,) =
            timelock.getProposal(account, execute.callData, execute.nonce, bytes32(RECOVERY_ID), account);
        return status;
    }

    // ==================== Traces ====================

    function _assertFollowsTheRules(Vm.DebugStep[] memory steps, address module)
        private
        view
        returns (Erc7562Trace.Report memory report)
    {
        report = Erc7562Trace.inspect(steps, account, module);
        assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
        assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
        assertEq(report.writes, 0);
    }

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
