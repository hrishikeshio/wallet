// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {INonceManager} from "account-abstraction/interfaces/INonceManager.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {
    CallPolicy,
    ParamRule,
    Permission
} from "../../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {SudoPolicy} from "../../src/kernel-7579-plugins/src/policies/SudoPolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedECDSASigner} from "../../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {WebAuthnValidator} from "../../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {GuardianSignatures} from "../WeightedECDSASigner/GuardianSignatures.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

/// @dev An account change that charges the account nothing, signed by one of the account's own
///      passkeys, through Kernel v4 (c960b42) and EntryPoint v0.9 `handleOps`. The change is the
///      stop of a recovery request: EntryPoint's `incrementNonce` twice on the request's key and,
///      where the request's proposal is pending, TimelockPolicy's `cancelProposal` before them.
///      It is one operation in Kernel's replayable mode (nonce bit 0x40) with a zero fee, of the
///      root passkey or of a device passkey's permission (SudoPolicy and WebAuthnSigner), and an
///      EOA that holds none of the account's keys sends it and pays for the transaction, as
///      recovery operations already are (TimelockPolicyKernel.t.sol). The account holds no ETH
///      and no EntryPoint deposit, and the block has a base fee.
contract ZeroFeeAccountChangeTest is KernelV4Harness {
    bytes4 private constant DEVICE_ID = 0xde71ce01;
    bytes4 private constant RECOVERY_ID = 0x7ec0ae42;
    /// @dev The request's own nonce key under the recovery permission, 1 to 65,535.
    uint16 private constant REQUEST_KEY = 1;
    uint48 private constant DELAY = 3 days;
    uint48 private constant EXPIRATION = 30 days;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant DEVICE_KEY = 0xDE71CE;
    uint256 private constant NEW_ROOT_KEY = 0xB0B;
    uint256 private constant GUARDIAN_KEY = 0xC0FFEE;
    uint256 private constant RECOVERY_POLICIES = 2;
    uint256 private constant BASE_FEE = 30 gwei;
    bool private constant ROOT = false;
    bool private constant DEVICE = true;

    enum Limit {
        Verification,
        Call,
        Transaction
    }

    WebAuthnValidator private rootValidator;
    SudoPolicy private sudoPolicy;
    WebAuthnSigner private webAuthnSigner;
    CallPolicy private callPolicy;
    TimelockPolicy private timelock;
    WeightedECDSASigner private guardians;
    KernelInstall[] private packages;
    address private account;
    /// @dev The same account at another index, its recovery already proposed in `setUp`.
    address private recovering;
    address private relayer = makeAddr("Slice relayer");

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WebAuthnValidator();
        sudoPolicy = new SudoPolicy();
        webAuthnSigner = new WebAuthnSigner();
        callPolicy = new CallPolicy();
        timelock = new TimelockPolicy();
        guardians = new WeightedECDSASigner();
        submitter = relayer;
        vm.deal(relayer, 1 ether);
        vm.fee(BASE_FEE);

        packages.push(_rootInstall(address(rootValidator), _webAuthnInstallData(ROOT_KEY)));
        packages.push(_policyInstall(DEVICE_ID, address(sudoPolicy), ""));
        packages.push(_signerInstall(DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(DEVICE_KEY)));
        KernelInstall[] memory method = _recoveryMethod();
        for (uint256 i = 0; i < method.length; i++) {
            packages.push(method[i]);
        }

        // The account whose recovery is proposed, then the one the tests start from.
        account = kernelFactory.deploy(packages, 1);
        (PackedUserOperation memory propose,) = _recovery();
        _submit(propose);
        recovering = account;
        account = kernelFactory.deploy(packages, 0);
    }

    // ==================== A stranger's handleOps ====================

    function testAZeroFeeStopSignedByTheRootPasskeyRunsFromAStrangersHandleOps() public {
        _assertAZeroFeeStopRuns(ROOT);
    }

    /// @dev The device passkey's permission is granted Kernel's `execute`, the stop's selector.
    function testAZeroFeeStopSignedByADevicePasskeyRunsFromAStrangersHandleOps() public {
        _assertAZeroFeeStopRuns(DEVICE);
    }

    /// @dev EntryPoint v0.9 takes `handleOps` only from the transaction's origin, and only while
    ///      that account has no code. An EOA that delegates (EIP-7702) holds its 23-byte
    ///      designation as code, and is refused like a contract.
    function testAnEoaWithEip7702CodeCannotSendAZeroFeeStop() public {
        PackedUserOperation memory stop = _stop(ROOT, true, _burns());
        vm.etch(relayer, abi.encodePacked(hex"ef0100", makeAddr("delegate")));

        vm.expectRevert(bytes4(keccak256("Reentrancy()")));
        _submit(stop);
    }

    // ==================== Every chain ====================

    /// @dev Signed once, on no chain in particular: Kernel checks its chain-agnostic hash, so the
    ///      same bytes run wherever the account stands at their nonce.
    function testTheSameSignedZeroFeeStopRunsOnEveryChain() public {
        PackedUserOperation[2] memory stops = [_stop(ROOT, true, _burns()), _stop(DEVICE, true, _burns())];
        uint256 initial = vm.snapshotState();

        uint64[3] memory chains = [uint64(1), 8453, 10];
        for (uint256 i = 0; i < chains.length; i++) {
            for (uint256 j = 0; j < stops.length; j++) {
                vm.revertToState(initial);
                vm.chainId(chains[i]);
                (bool ran, uint256 charged) = _relay(stops[j]);
                assertTrue(ran);
                assertEq(charged, 0);
                assertEq(_sequence(_requestKey()), 2);
            }
        }
    }

    /// @dev Without the replayable bit Kernel checks EntryPoint's own hash, which names the chain:
    ///      anywhere else the passkey's assertion is over another challenge.
    function testAChainBoundZeroFeeStopRunsOnlyOnItsChain() public {
        vm.chainId(8453);
        PackedUserOperation[2] memory stops = [_stop(ROOT, false, _burns()), _stop(DEVICE, false, _burns())];
        uint256 initial = vm.snapshotState();

        for (uint256 i = 0; i < stops.length; i++) {
            vm.revertToState(initial);
            vm.chainId(8453);
            (bool ran,) = _relay(stops[i]);
            assertTrue(ran);
            assertEq(_sequence(_requestKey()), 2);

            vm.revertToState(initial);
            vm.chainId(1);
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _submit(stops[i]);
        }
    }

    // ==================== What the stop ends ====================

    /// @dev The request's proposal is pending, and left alone its execution rotates the root once
    ///      the delay has passed. The stop cancels the proposal and moves the request's key from
    ///      1 to 3, past both of the request's nonces.
    function testAZeroFeeStopLeavesAPendingRecoverysExecutionRefusedAfterTheDelay() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery();
        _submit(propose);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Pending));
        uint256 pending = vm.snapshotState();

        vm.warp(block.timestamp + DELAY + 1);
        _submit(execute);
        assertTrue(_rootIs(NEW_ROOT_KEY));
        vm.revertToState(pending);

        (bool ran, uint256 charged) = _relay(_stop(ROOT, true, _cancelAndBurns(execute)));
        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(_sequence(_requestKey()), 3);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Cancelled));

        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(execute);
        _assertRefused(propose);
        assertTrue(_rootIs(ROOT_KEY));
    }

    /// @dev The burns alone end the request wherever it stands, here signed by the device passkey.
    ///      A chain its proposal never reached ends at 2 and takes neither operation. A chain
    ///      where it is pending ends at 3: TimelockPolicy still holds the proposal, and EntryPoint
    ///      refuses its execution's nonce.
    function testAZeroFeeStopThatOnlyBurnsTheKeyRefusesTheRequestWhereverItStands() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery();
        PackedUserOperation memory stop = _stop(DEVICE, true, _burns());
        uint256 initial = vm.snapshotState();

        (bool ran,) = _relay(stop);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 2);
        _assertRefused(propose);
        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(execute);

        vm.revertToState(initial);
        _submit(propose);
        (ran,) = _relay(stop);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 3);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Pending));
        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(execute);
        assertTrue(_rootIs(ROOT_KEY));
    }

    /// @dev A stop that also cancels serves only a chain where the proposal is pending. Anywhere
    ///      else `cancelProposal` reverts and Kernel's batch with it. The operation validated, so
    ///      EntryPoint still includes it: the relayer's transaction succeeds, the passkey's nonce
    ///      is spent, and the request's key has not moved. `UserOperationEvent` alone says so.
    function testAZeroFeeStopThatCancelsWhereNoProposalIsPendingBurnsNothing() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery();
        PackedUserOperation memory stop = _stop(ROOT, true, _cancelAndBurns(execute));

        (bool ran, uint256 charged) = _relay(stop);

        assertFalse(ran);
        assertEq(charged, 0);
        assertEq(_sequence(uint192(stop.nonce >> 64)), 1);
        assertEq(_sequence(_requestKey()), 0);
        _submit(propose);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Pending));
    }

    // ==================== ERC-7562 ====================

    /// @dev A relayer's own `handleOps` passes no bundler. Were the stop sent through one, the
    ///      modules that validate it keep to the rules: the root validator and the device's signer
    ///      read the passkey from storage associated with the account, SudoPolicy touches none,
    ///      and none writes or reads the environment.
    function testTheModulesThatValidateAZeroFeeStopStayInAssociatedStorage() public {
        Vm.DebugStep[] memory steps = _traceValidation(_stop(ROOT, true, _burns()));
        assertGt(_assertFollowsTheRules(steps, address(rootValidator)).reads, 0);

        steps = _traceValidation(_stop(DEVICE, true, _burns()));
        assertGt(_assertFollowsTheRules(steps, address(webAuthnSigner)).reads, 0);
        assertEq(_assertFollowsTheRules(steps, address(sudoPolicy)).reads, 0);
    }

    /// @dev Kernel itself breaks one rule in replayable mode. To build the chain-agnostic hash it
    ///      asks EntryPoint for its EIP-712 domain during validation
    ///      (`Lib4337.chainAgnosticUserOpHash`), and ERC-7562 allows the sender no call into
    ///      EntryPoint then but `depositTo`, `incrementNonce` and the fallback (OP-054). Every
    ///      replayable operation makes that call, a recovery's included, whatever it pays; a
    ///      chain-bound one does not. A bundler that holds to OP-054 refuses it, and a relayer's
    ///      own `handleOps` is held to no such rule.
    function testKernelCallsEntryPointToValidateAReplayableOperation() public {
        bool[2] memory authorities = [ROOT, DEVICE];
        for (uint256 i = 0; i < authorities.length; i++) {
            bytes4[] memory calls = this.entryPointCalls(_stop(authorities[i], true, _burns()));
            assertEq(calls.length, 1);
            assertEq(calls[0], bytes4(keccak256("eip712Domain()")));

            assertEq(this.entryPointCalls(_stop(authorities[i], false, _burns())).length, 0);
        }
        (PackedUserOperation memory propose,) = _recovery();
        assertEq(this.entryPointCalls(propose).length, 1);
    }

    /// @dev The selector of every call into EntryPoint while `op` is validated. A call of its own
    ///      for each operation, so one trace's memory is released before the next is recorded.
    function entryPointCalls(PackedUserOperation calldata op) external returns (bytes4[] memory) {
        return _entryPointCalls(_traceValidation(op));
    }

    // ==================== Gas ====================

    /// @dev What a zero-fee stop takes, from storage committed in `setUp`, so it pays cold accesses
    ///      as a later transaction does: the gas of its `handleOps` as the EVM counts it for that
    ///      call, the least `verificationGasLimit` and `callGasLimit` it can be signed with and
    ///      still run, and the least gas its `handleOps` can be given under the limits it was
    ///      signed with here (`_op`: 3,000,000 and 1,000,000). EntryPoint wants the whole signed
    ///      `callGasLimit` on hand before it calls the account, so the last follows the signed
    ///      limit and not the gas used. The passkey's signature is checked by the P-256
    ///      precompile, and each stop is the first operation on its passkey's replayable key.
    function testGasOfAZeroFeeStop() public {
        _measure("root passkey, burns", ROOT, false);
        _measure("device passkey, burns", DEVICE, false);
        account = recovering;
        _measure("root passkey, cancel and burns", ROOT, true);
        _measure("device passkey, cancel and burns", DEVICE, true);
    }

    function _measure(string memory label, bool device, bool cancel) private {
        (, PackedUserOperation memory execute) = _recovery();
        bytes memory calls = cancel ? _cancelAndBurns(execute) : _burns();
        // Where the request's key ends: nothing reads it before the stop, which meets it cold.
        uint64 burned = cancel ? 3 : 2;
        uint256 initial = vm.snapshotState();

        _submit(_stop(device, true, calls));
        uint256 used = vm.lastCallGas().gasTotalUsed;
        assertEq(_sequence(_requestKey()), burned);
        vm.revertToState(initial);

        uint256 verification = _least(Limit.Verification, device, calls, burned);
        uint256 call = _least(Limit.Call, device, calls, burned);
        uint256 transaction = _least(Limit.Transaction, device, calls, burned);

        emit log_named_uint(string.concat(label, ": handleOps"), used);
        emit log_named_uint(string.concat(label, ": least verificationGasLimit"), verification);
        emit log_named_uint(string.concat(label, ": least callGasLimit"), call);
        emit log_named_uint(string.concat(label, ": least gas for handleOps"), transaction);
        assertLt(used, 140_000);
        assertLt(verification, 100_000);
        assertLt(call, 35_000);
        assertGt(transaction, 1_000_000);
    }

    /// @dev The least value of `limit` with which the stop still runs and leaves the request's key
    ///      at `burned`, by bisection, each try from the same state. The operation's limits are
    ///      signed, so each try is signed again.
    function _least(Limit limit, bool device, bytes memory calls, uint64 burned) private returns (uint256 high) {
        uint256 initial = vm.snapshotState();
        uint256 low = 0;
        high = 4_000_000;
        while (high - low > 1) {
            uint256 tried = (low + high) / 2;
            vm.revertToState(initial);
            PackedUserOperation memory stop = _unsignedStop(device, true, calls);
            if (limit == Limit.Verification) stop.accountGasLimits = bytes32(tried << 128 | 1_000_000);
            if (limit == Limit.Call) stop.accountGasLimits = bytes32(uint256(3_000_000) << 128 | tried);
            _sign(stop, device);
            bool ran =
                _tryToRelay(stop, limit == Limit.Transaction ? tried : 8_000_000) && _sequence(_requestKey()) == burned;
            if (ran) high = tried;
            else low = tried;
        }
        vm.revertToState(initial);
    }

    function _tryToRelay(PackedUserOperation memory op, uint256 gas) private returns (bool) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(relayer, relayer);
        try ENTRY_POINT.handleOps{gas: gas}(ops, payable(relayer)) {
            return true;
        } catch {
            return false;
        }
    }

    // ==================== Helpers ====================

    /// @dev The stop runs from the relayer's `handleOps`: the request's key moves by two and the
    ///      passkey's by one. The account paid nothing, and EntryPoint paid the relayer nothing:
    ///      the transaction is the relayer's own cost.
    function _assertAZeroFeeStopRuns(bool device) private {
        PackedUserOperation memory stop = _stop(device, true, _burns());
        assertEq(stop.gasFees, bytes32(0));
        assertEq(stop.paymasterAndData.length, 0);
        assertEq(block.basefee, BASE_FEE);
        assertEq(account.balance, 0);
        assertEq(ENTRY_POINT.balanceOf(account), 0);
        assertEq(_sequence(_requestKey()), 0);
        uint256 balance = relayer.balance;

        (bool ran, uint256 charged) = _relay(stop);

        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 2);
        assertEq(_sequence(uint192(stop.nonce >> 64)), 1);
        assertEq(charged, 0);
        assertEq(account.balance, 0);
        assertEq(ENTRY_POINT.balanceOf(account), 0);
        assertEq(relayer.balance, balance);
    }

    /// @dev `op` in the relayer's `handleOps`, which names the relayer its beneficiary: whether
    ///      the operation's calls ran, and what EntryPoint charged for it.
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

    /// @dev EntryPoint's sequences only grow: past an operation's nonce it never runs again.
    function _assertRefused(PackedUserOperation memory op) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _submit(op);
    }

    /// @dev The request's nonces: the recovery permission's replayable key under the request's
    ///      own two-byte nonce key, which nothing else uses. Its proposal is at sequence 0 and its
    ///      execution at 1.
    function _requestNonce(uint64 sequence) private pure returns (uint256) {
        return _permissionNonce(RECOVERY_ID, sequence, true) | uint256(REQUEST_KEY) << 64;
    }

    function _requestKey() private pure returns (uint192) {
        return uint192(_requestNonce(0) >> 64);
    }

    function _sequence(uint192 key) private view returns (uint64) {
        return uint64(ENTRY_POINT.getNonce(account, key));
    }

    /// @dev One `incrementNonce` for each of the request's two nonces.
    function _burns() private view returns (bytes memory) {
        return _stopCalls("");
    }

    /// @dev The account's `cancelProposal` of the request's proposal, then the burns.
    function _cancelAndBurns(PackedUserOperation memory execute) private view returns (bytes memory) {
        return _stopCalls(
            abi.encodeCall(
                TimelockPolicy.cancelProposal, (bytes32(RECOVERY_ID), account, execute.callData, execute.nonce)
            )
        );
    }

    function _stopCalls(bytes memory cancel) private view returns (bytes memory) {
        uint256 first = cancel.length == 0 ? 0 : 1;
        address[] memory targets = new address[](first + 2);
        bytes[] memory data = new bytes[](first + 2);
        if (first == 1) (targets[0], data[0]) = (address(timelock), cancel);
        for (uint256 i = first; i < targets.length; i++) {
            targets[i] = address(ENTRY_POINT);
            data[i] = abi.encodeCall(INonceManager.incrementNonce, (_requestKey()));
        }
        return _batch(targets, data);
    }

    /// @dev The stop as one of the account's passkeys signs it: the root's at the root's first
    ///      nonce, or the device's at its permission's. `_op` leaves the fees at zero.
    function _stop(bool device, bool replayable, bytes memory calls)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _unsignedStop(device, replayable, calls);
        _sign(op, device);
    }

    function _unsignedStop(bool device, bool replayable, bytes memory calls)
        private
        view
        returns (PackedUserOperation memory)
    {
        uint256 nonce = device ? _permissionNonce(DEVICE_ID, 0, replayable) : _rootNonce(0, replayable);
        return _op(account, nonce, "", calls);
    }

    function _sign(PackedUserOperation memory op, bool device) private view {
        bytes memory assertion = _webAuthnSignature(device ? DEVICE_KEY : ROOT_KEY, _signingHash(op));
        op.signature = device ? _permissionSignature(1, assertion) : assertion;
    }

    function _rootIs(uint256 key) private view returns (bool) {
        (uint256 x, uint256 y) = rootValidator.webAuthnValidatorStorage(account);
        (uint256 keyX, uint256 keyY) = _webAuthnKey(key);
        return x == keyX && y == keyY;
    }

    // ==================== Recovery ====================

    /// @dev Slice's recovery method as TimelockPolicyKernel.t.sol installs it: CallPolicy admitting
    ///      `createProposal` and the root's rotation, TimelockPolicy, and a 1-of-1 guardian.
    function _recoveryMethod() private view returns (KernelInstall[] memory installs) {
        Permission[] memory permissions = new Permission[](3);
        permissions[0] = _allow(address(timelock), TimelockPolicy.createProposal.selector);
        permissions[1] = _allow(address(rootValidator), WebAuthnValidator.onUninstall.selector);
        permissions[2] = _allow(address(rootValidator), WebAuthnValidator.onInstall.selector);
        address[] memory signers = new address[](1);
        signers[0] = vm.addr(GUARDIAN_KEY);
        uint24[] memory weights = new uint24[](1);
        weights[0] = 1;
        installs = new KernelInstall[](RECOVERY_POLICIES + 1);
        installs[0] = _policyInstall(RECOVERY_ID, address(callPolicy), abi.encode(permissions));
        installs[1] = _policyInstall(RECOVERY_ID, address(timelock), abi.encode(DELAY, EXPIRATION, address(0)));
        installs[2] = _signerInstall(RECOVERY_ID, address(guardians), abi.encode(signers, weights, uint24(1)));
    }

    function _allow(address target, bytes4 selector) private pure returns (Permission memory) {
        return Permission({
            callType: CallType.wrap(0x00), target: target, selector: selector, valueLimit: 0, rules: new ParamRule[](0)
        });
    }

    /// @dev The request: the proposal and the root's rotation it proposes, both signed now by the
    ///      guardian, replayable and at no fee.
    function _recovery() private view returns (PackedUserOperation memory propose, PackedUserOperation memory execute) {
        address[] memory targets = new address[](2);
        targets[0] = address(rootValidator);
        targets[1] = address(rootValidator);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(WebAuthnValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WebAuthnValidator.onInstall, (_webAuthnInstallData(NEW_ROOT_KEY)));
        execute = _op(account, _requestNonce(1), "", _batch(targets, data));
        propose = _op(
            account,
            _requestNonce(0),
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
                GUARDIAN_KEY, GuardianSignatures.finalDigest(address(guardians), _signingHash(op), 1, true)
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
