// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/console2.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {P256} from "solady/utils/P256.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ScopedCallPolicy, ParamRule, Permission} from "../../src/policies/ScopedCallPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";
import {SOLADY_P256_VERIFIER} from "../utils/P256VerifierEtcher.sol";
import {SOLADY_P256_VERIFIER_CODE} from "./SoladyP256VerifierCode.sol";

interface IKernelV4Change {
    function installModule(KernelInstall[] calldata packages) external payable;
    function setNonce(uint192 key, uint64 sequence) external payable;
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
}

interface IEntryPointNonces {
    function incrementNonce(uint192 key) external;
}

/// @dev What an account change the account pays for costs, where Slice's relayer sends it: one
///      operation of the root in Kernel's replayable mode (nonce bit 0x40), signed once for every
///      chain by one of the root's owners (the passkey the account was created with, or one added
///      since), with fees, in `handleOps` from an EOA that is its beneficiary. EntryPoint
///      charges the account `actualGasUsed` at `min(maxFeePerGas, basefee + maxPriorityFeePerGas)`
///      and repays the beneficiary as much.
///
///      Slice ID signs a change with gas fixed by its shape (the wallet SDK's
///      `getSliceWalletAccountChangeGas`: the number of calls, and whether the chain has the P-256
///      precompile), mirrored here as `_callGasBudget` and the `VERIFICATION_*` constants. Each
///      test measures, by bisection on a fresh copy of the chain, the least `verificationGasLimit`
///      that validates (EntryPoint refuses past it, `AA26`) and the least `callGasLimit` whose
///      calls run (short of gas, the batch reverts and `success` is false), and checks the budget
///      covers it. Without the precompile, Solady's `P256` asks its verifier contract, whose cost
///      varies with the signature: the most over several signatures is taken.
contract AccountChangeGasTest is KernelV4Harness {
    bytes4 private constant RECOVERY_ID = 0x7ec0ae42;
    bytes4 private constant NEXT_RECOVERY_ID = 0x7ec0ae43;
    /// @dev The passkey the account is created with.
    uint256 private constant ROOT_KEY = 0xA11CE;
    /// @dev A passkey the account added as an owner of its root, which signs changes too.
    uint256 private constant SECOND_KEY = 0x5EC0;
    /// @dev An owner a removal takes off, beside the signing one.
    uint256 private constant REMOVED_KEY = 0x2E30;
    /// @dev A passkey a change adds.
    uint256 private constant ADDED_KEY = 0xADDED;
    uint256 private constant NEW_ROOT_KEY = 0xB0B;
    uint48 private constant DELAY = 3 days;
    uint48 private constant EXPIRATION = 30 days;
    /// @dev The most guardians a recovery method names (`sliceWalletRecoveryGuardianLimit`).
    uint256 private constant MAX_GUARDIANS = 16;
    /// @dev Ethereum-like prices: the next block's base fee and the tip the relayer pays.
    uint256 private constant BASE_FEE = 0.1 gwei;
    uint256 private constant TIP = 0.01 gwei;
    /// @dev Slice's margin: the operation's priority fee is the tip and 15% of the expected price.
    uint256 private constant MARGIN_PERCENT = 15;

    /// @dev The SDK's budgets (`sliceWalletAccountChangeGas`, copied from
    ///      packages/slicekit-wallet/src/rotation/estimate.ts).
    uint256 private constant VERIFICATION_PRECOMPILE = 170_000;
    uint256 private constant VERIFICATION_SOLIDITY = 385_000;
    /// @dev An operation that deploys the account: its creation within validation.
    uint256 private constant DEPLOYMENT_GAS = 400_000;
    uint256 private constant BATCH_GAS = 40_000;
    uint256 private constant BURN_GAS = 35_000;
    uint256 private constant MARKER_GAS = 35_000;
    uint256 private constant OWNER_ADDITION_GAS = 55_000;
    uint256 private constant OWNER_REMOVAL_GAS = 35_000;
    uint256 private constant OWNER_REMOVAL_PER_OWNER_GAS = 3_000;
    uint256 private constant RECOVERY_INSTALL_GAS = 700_000;
    uint256 private constant RECOVERY_INSTALL_PER_GUARDIAN_GAS = 30_000;
    uint256 private constant RECOVERY_UNINSTALL_GAS = 90_000;
    /// @dev The owners `account`'s root holds before a change: its creation's passkey and the
    ///      two `_deployAccount` adds.
    uint256 private constant OWNERS = 3;
    /// @dev The relay's cap on the call gas of an operation the account pays for
    ///      (`sliceWalletRelayLimits.operation.callGasLimit`, copied from
    ///      packages/slicekit-wallet/src/relay/limits.ts).
    uint256 private constant RELAY_CALL_GAS_CAP = 1_300_000;
    /// @dev The relay's cap on an operation's verification gas
    ///      (`sliceWalletRelayLimits.operation.verificationGasLimit`).
    uint256 private constant RELAY_VERIFICATION_CAP = 1_600_000;
    /// @dev What `preVerificationGas` covers besides an operation's bytes, and each byte
    ///      (`sliceWalletRelayLimits.preVerificationGas`, copied from
    ///      packages/slicekit-wallet/src/relay/limits.ts).
    uint256 private constant PRE_VERIFICATION_FIXED = 85_000;
    uint256 private constant PRE_VERIFICATION_PER_BYTE = 20;

    WeightedValidator private rootValidator;
    ScopedCallPolicy private callPolicy;
    TimelockPolicy private timelock;
    WeightedSigner private guardians;
    KernelInstall[] private packages;
    address private account;
    address private relayer = makeAddr("Slice relayer");
    /// @dev Whether the chain `_try` runs on has the precompile (`_withoutPrecompile` otherwise).
    bool private precompiled = true;
    /// @dev The account the calls `_shape` and `_calls` build are for.
    address private changing;

    /// @dev `account` holds the passkey it was created with and a recovery method of 16 guardians,
    ///      has added two more passkeys as owners of its root, and holds 1 ETH to pay its own
    ///      changes.
    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        callPolicy = new ScopedCallPolicy();
        timelock = new TimelockPolicy();
        guardians = new WeightedSigner();
        submitter = relayer;
        vm.deal(relayer, 1 ether);
        vm.fee(BASE_FEE);
        vm.etch(SOLADY_P256_VERIFIER, SOLADY_P256_VERIFIER_CODE);

        packages.push(_rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY)));
        _push(_recoveryMethod(RECOVERY_ID, MAX_GUARDIANS));
        account = _deployAccount(0);
        changing = account;
    }

    /// @dev The account at `index`, with the passkeys added since its creation and 1 ETH.
    function _deployAccount(uint256 index) private returns (address deployed) {
        deployed = kernelFactory.deploy(packages, index);
        _addPasskeyOwner(address(rootValidator), deployed, SECOND_KEY);
        _addPasskeyOwner(address(rootValidator), deployed, REMOVED_KEY);
        vm.deal(deployed, 1 ether);
    }

    // ==================== The budgets ====================

    /// @dev The passkey's signature, by either owner, on a change of ten calls (the most call
    ///      data a change signs), with and without the precompile.
    function testVerificationGasIsWithinTheBudgets() public {
        bytes memory change = _shape(10);
        for (uint256 i = 0; i < 4; i++) {
            bool added = i % 2 == 1;
            bool precompile = i < 2;
            (uint256 verification,, uint256 used) = _limits(change, added ? SECOND_KEY : ROOT_KEY, precompile);
            console2.log(
                string.concat(
                    added ? "added passkey" : "creation's passkey", precompile ? ", precompile" : ", solidity"
                ),
                verification,
                used
            );
            assertLe(verification, precompile ? VERIFICATION_PRECOMPILE : VERIFICATION_SOLIDITY);
        }
    }

    /// @dev Each number of calls, in the heaviest mix a change of that many makes (`_shape`): its
    ///      calls run under the budget.
    function testEachShapeRunsWithinItsCallGasBudget() public {
        for (uint256 count = 1; count <= 10; count++) {
            (, uint256 call, uint256 used) = _limits(_shape(count), ROOT_KEY, true);
            console2.log(count, call, used, _callGasBudget(count));
            assertLe(call, _callGasBudget(count));
            assertLe(_callGasBudget(count), RELAY_CALL_GAS_CAP);
        }
    }

    /// @dev An operation that deploys the account runs its creation in validation: the proxy's
    ///      deployment, the root's install and a recovery method of 16 guardians. With the
    ///      creation's passkey's approval of a passkey's addition, it validates within the
    ///      verification the SDK signs it with.
    function testAnOperationThatDeploysTheAccountValidatesWithinItsBudget() public {
        address fresh = _accountAddress(packages, 1);
        vm.deal(fresh, 1 ether);
        bytes memory callData = _shape(1);
        for (uint256 i = 0; i < 2; i++) {
            precompiled = i == 0;
            uint256 low = 1;
            uint256 high = 5_000_000;
            while (low < high) {
                uint256 middle = (low + high) / 2;
                (bool taken,,) = _try(_deploying(fresh, callData, middle));
                if (taken) high = middle;
                else low = middle + 1;
            }
            // The SDK's sum of budgets, which it signs within the relay's cap.
            uint256 budget = (precompiled ? VERIFICATION_PRECOMPILE : VERIFICATION_SOLIDITY) + DEPLOYMENT_GAS
                + RECOVERY_INSTALL_GAS + RECOVERY_INSTALL_PER_GUARDIAN_GAS * (MAX_GUARDIANS - 1);
            if (budget > RELAY_VERIFICATION_CAP) budget = RELAY_VERIFICATION_CAP;
            console2.log(precompiled ? "deploying, precompile" : "deploying, solidity", low, budget);
            assertLe(low, budget);
        }
        precompiled = true;
    }

    /// @dev Each kind of call a change makes, alone in an operation the creation's passkey signs. A
    ///      recovery method's install is by far the heaviest, and grows with its guardians: with
    ///      16, it and the target's markers still fit the call gas the relay lets an operation
    ///      ask for.
    function testWhatEachCallCosts() public {
        string[8] memory names = [
            "recovery install, 1 guardian",
            "recovery install, 16 guardians",
            "recovery uninstall (3 calls), 16 guardians",
            "owner removal",
            "root rotation (2 calls)",
            "burn",
            "markers (2 calls)",
            "owner addition"
        ];
        uint256[8] memory costs;
        for (uint256 kind = 0; kind < names.length; kind++) {
            (address[] memory targets, bytes[] memory data) = _calls(kind, 1);
            (, costs[kind],) = _limits(_batch(targets, data), ROOT_KEY, true);
            console2.log(names[kind], costs[kind]);
        }
        assertLe(costs[1] + costs[6], RELAY_CALL_GAS_CAP);
    }

    // ==================== Repayment ====================

    /// @dev Sent alone, at the price Slice ID signs (the relayer's expected price and 15% more,
    ///      `preVerificationGas` from its fixed part and the operation's bytes), the account repays
    ///      the relayer more than its transaction costs: the gas EntryPoint charges covers every gas
    ///      unit of the transaction, and the margin is what remains.
    function testTheBeneficiaryIsRepaidMoreThanItsTransactionCosts() public {
        uint256[2] memory keys = [ROOT_KEY, SECOND_KEY];
        for (uint256 i = 0; i < keys.length; i++) {
            PackedUserOperation[] memory ops = new PackedUserOperation[](1);
            ops[0] = _priced(account, _shape(8), keys[i], 8);
            uint256 snapshot = vm.snapshotState();
            (uint256 transactionGas, uint256 repaid, uint256 used) = _send(ops);
            vm.revertToState(snapshot);
            uint256 cost = transactionGas * (BASE_FEE + TIP);
            console2.log(i == 1 ? "added passkey" : "creation's passkey", transactionGas, used, repaid);
            assertLe(transactionGas, used);
            assertGt(repaid, cost);
            // At least the margin on every gas unit the transaction spent.
            assertGe(repaid - cost, cost * MARGIN_PERCENT / 100);
        }
    }

    /// @dev `preVerificationGas` (its fixed part and 20 for each of the operation's bytes) covers
    ///      what EntryPoint doesn't measure of a `handleOps` that carries the operation alone: the
    ///      transaction's 21,000, its call data and EntryPoint's own handling of it, which grows
    ///      with the operation's bytes. A batch shares little of it: the second operation of a
    ///      pair adds nearly what it costs alone.
    function testPreVerificationGasCoversWhatEntryPointDoesNotMeasure() public {
        uint256[3] memory counts = [uint256(1), 3, 10];
        uint256 alone;
        for (uint256 i = 0; i < counts.length; i++) {
            bytes memory change = _shape(counts[i]);
            (uint256 verification, uint256 call,) = _limits(change, ROOT_KEY, true);
            // At the least limits nothing is left unused, so nothing is charged as a penalty.
            PackedUserOperation[] memory ops = new PackedUserOperation[](1);
            ops[0] = _change(account, change, ROOT_KEY, verification, call);
            uint256 size = 32 + 9 * 32 + 4 * 32 + _padded(change.length) + _padded(ops[0].signature.length);
            uint256 snapshot = vm.snapshotState();
            (uint256 transactionGas,, uint256 used) = _send(ops);
            vm.revertToState(snapshot);
            uint256 unmeasured = transactionGas - used;
            console2.log(counts[i], size, unmeasured, PRE_VERIFICATION_FIXED + PRE_VERIFICATION_PER_BYTE * size);
            assertLe(unmeasured, PRE_VERIFICATION_FIXED + PRE_VERIFICATION_PER_BYTE * size);
            if (counts[i] == 3) alone = unmeasured;
        }
        // Two operations in one batch: what the second adds.
        address second = _deployAccount(1);
        bytes memory one = _shape(3);
        (uint256 v, uint256 c,) = _limits(one, ROOT_KEY, true);
        PackedUserOperation[] memory pair = new PackedUserOperation[](2);
        pair[0] = _change(account, one, ROOT_KEY, v + 10_000, c + 10_000);
        changing = second;
        bytes memory two = _shape(3);
        pair[1] = _change(second, two, ROOT_KEY, v + 10_000, c + 10_000);
        changing = account;
        (uint256 pairGas,, uint256 pairUsed) = _send(pair);
        console2.log("pair", pairGas - pairUsed, alone);
        assertLt(pairGas - pairUsed, 2 * alone);
        assertGt(pairGas - pairUsed, alone);
    }

    /// @dev Two accounts' changes in one `handleOps`: both run, and both repay the relayer.
    function testTwoAccountsChangesInOneBatchBothRunAndRepay() public {
        address second = _deployAccount(1);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _priced(account, _shape(3), ROOT_KEY, 3);
        changing = second;
        ops[1] = _priced(second, _shape(3), SECOND_KEY, 3);
        uint256 balance = relayer.balance;
        vm.recordLogs();
        vm.prank(relayer, relayer);
        ENTRY_POINT.handleOps(ops, payable(relayer));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 events;
        uint256 repaid;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] != IEntryPoint.UserOperationEvent.selector) continue;
            (, bool ran, uint256 charged,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            assertTrue(ran);
            events += 1;
            repaid += charged;
        }
        assertEq(events, 2);
        assertEq(relayer.balance - balance, repaid);
    }

    /// @dev One operation that fails validation reverts the whole batch with its index
    ///      (`FailedOp` "AA24 signature error": the root reads another passkey's approval as no
    ///      owner's, without asking its verifier); without it, the rest is taken.
    function testAnInvalidOperationRevertsItsBatchAndTheRestRunsWithoutIt() public {
        address second = _deployAccount(1);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _priced(account, _shape(3), ROOT_KEY, 3);
        changing = second;
        ops[1] = _priced(second, _shape(3), ROOT_KEY, 3);
        // Another passkey's approval: the second account's root refuses it.
        ops[1].signature =
            _passkeyRootSignature(address(rootValidator), ops[1], NEW_ROOT_KEY, keccak256("another root"));
        vm.prank(relayer, relayer);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        ENTRY_POINT.handleOps(ops, payable(relayer));

        PackedUserOperation[] memory rest = new PackedUserOperation[](1);
        rest[0] = ops[0];
        (,, uint256 used) = _send(rest);
        assertGt(used, 0);
    }

    // ==================== EntryPoint 0.9's penalty ====================

    /// @dev EntryPoint 0.9 charges a tenth of the call gas an operation leaves unused, all of it
    ///      and not only what is past 40,000, once more than about 40,000 is unused (EntryPoint
    ///      counts the execution's gas a little above what the calls use); nothing below.
    ///      Verification gas left unused costs nothing.
    function testUnusedCallGasCostsATenthOfAllOfItPast40000() public {
        bytes memory change = _shape(2);
        (uint256 verification, uint256 call, uint256 used) = _limits(change, ROOT_KEY, true);
        // Nothing below the threshold.
        assertEq(_penalty(change, verification, call + 30_000, used), 0);
        // A tenth of every gas unit past it.
        assertEq(
            _penalty(change, verification, call + 500_000, used) - _penalty(change, verification, call + 100_000, used),
            40_000
        );
        // Where it starts, it is a tenth of all the unused gas: about 4,000, never a few gas.
        uint256 low = call + 30_000;
        uint256 high = call + 50_000;
        while (low < high) {
            uint256 middle = (low + high) / 2;
            if (_penalty(change, verification, middle, used) > 0) high = middle;
            else low = middle + 1;
        }
        uint256 first = _penalty(change, verification, low, used);
        console2.log(low - call, first);
        assertGe(first, 4_000);
        assertLe(first, 4_100);
        (,, uint256 roomier) = _try(_change(account, change, ROOT_KEY, verification + 500_000, call));
        assertEq(roomier, used);
    }

    /// @dev What `callGasLimit` adds to what EntryPoint charges, over `used` at the least limit.
    function _penalty(bytes memory change, uint256 verification, uint256 call, uint256 used) private returns (uint256) {
        (,, uint256 charged) = _try(_change(account, change, ROOT_KEY, verification, call));
        return charged - used;
    }

    // ==================== Shapes ====================

    /// @dev The call gas Slice ID signs a change of `count` calls with (`sliceWalletAccountChangeGas`).
    /// @dev The call gas the SDK signs `_shape(count)` with (`getSliceWalletAccountChangeGas`):
    ///      the batch and each call's kind, within the relay's cap.
    function _callGasBudget(uint256 count) private pure returns (uint256 budget) {
        budget = BATCH_GAS;
        if (count <= 2) {
            budget += OWNER_ADDITION_GAS;
            if (count == 2) budget += OWNER_REMOVAL_GAS + OWNER_REMOVAL_PER_OWNER_GAS * OWNERS;
        } else {
            // The recovery method's install and the target's two markers, then burns.
            uint256 calls = 3;
            if (count <= 5) {
                budget += RECOVERY_INSTALL_GAS + RECOVERY_INSTALL_PER_GUARDIAN_GAS * (MAX_GUARDIANS - 1);
            } else {
                // The old method's three uninstalls first, and a method of 4 guardians.
                budget += 3 * RECOVERY_UNINSTALL_GAS + RECOVERY_INSTALL_GAS + RECOVERY_INSTALL_PER_GUARDIAN_GAS * 3;
                calls = 6;
            }
            budget += 2 * MARKER_GAS + BURN_GAS * (count - calls);
        }
        if (budget > RELAY_CALL_GAS_CAP) budget = RELAY_CALL_GAS_CAP;
    }

    /// @dev The heaviest mix of calls a change of `count` calls makes:
    ///      - 1: a passkey added as an owner of the root;
    ///      - 2: that addition and another owner's removal;
    ///      - 3 to 5: turning recovery on with 16 guardians (`MAX_GUARDIANS`) and the target's two
    ///        markers, and up to two burns of a stopped request;
    ///      - 6 to 10: changing recovery from 16 guardians to 4: the old method's three uninstalls,
    ///        the new one's install and the markers, and up to four burns.
    function _shape(uint256 count) private view returns (bytes memory) {
        address[] memory targets = new address[](count);
        bytes[] memory data = new bytes[](count);
        uint256 next;
        if (count <= 2) {
            next = _append(targets, data, next, 7, 1);
            if (count == 2) next = _append(targets, data, next, 3, 1);
        } else if (count <= 5) {
            next = _append(targets, data, next, 0, MAX_GUARDIANS);
        } else {
            next = _append(targets, data, next, 2, 1);
            next = _append(targets, data, next, 0, 4);
        }
        uint256 markers = count >= 3 ? 2 : 0;
        while (next < count - markers) {
            next = _append(targets, data, next, 5, next);
        }
        if (markers != 0) _append(targets, data, next, 6, 1);
        return _batch(targets, data);
    }

    /// @dev Copies kind `kind`'s calls (`_calls`) into the arrays at `next`; answers the index after them.
    function _append(address[] memory targets, bytes[] memory data, uint256 next, uint256 kind, uint256 parameter)
        private
        view
        returns (uint256)
    {
        (address[] memory kindTargets, bytes[] memory kindData) = _calls(kind, parameter);
        for (uint256 i = 0; i < kindTargets.length; i++) {
            (targets[next + i], data[next + i]) = (kindTargets[i], kindData[i]);
        }
        return next + kindTargets.length;
    }

    /// @dev One kind of call a change makes, as the wallet SDK encodes it:
    ///      0: a recovery method's install, of `parameter` guardians;
    ///      1: a recovery method's install, of 16 guardians;
    ///      2: the uninstall of the account's recovery method (16 guardians): policies last to
    ///         first, then the signer;
    ///      3: an owner's removal, the root validator's `removeOwner`;
    ///      4: the root's rotation, the root validator's `onUninstall` and `onInstall`;
    ///      5: a burn, EntryPoint's `incrementNonce` (`parameter` picks the key);
    ///      6: the target's two markers, the account's `setNonce`;
    ///      7: an owner's addition, the root validator's `addOwner`.
    function _calls(uint256 kind, uint256 parameter)
        private
        view
        returns (address[] memory targets, bytes[] memory data)
    {
        if (kind <= 1) {
            targets = new address[](1);
            data = new bytes[](1);
            targets[0] = changing;
            data[0] = abi.encodeWithSignature(
                "installModule((uint256,address,bytes,bytes)[])",
                _recoveryMethod(NEXT_RECOVERY_ID, kind == 0 ? parameter : MAX_GUARDIANS)
            );
        } else if (kind == 2) {
            (targets, data) = _uninstalls(_recoveryMethod(RECOVERY_ID, MAX_GUARDIANS));
        } else if (kind == 3) {
            targets = new address[](1);
            data = new bytes[](1);
            (targets[0], data[0]) =
            (address(rootValidator), abi.encodeCall(WeightedValidator.removeOwner, (_passkeyOwner(REMOVED_KEY))));
        } else if (kind == 4) {
            targets = new address[](2);
            data = new bytes[](2);
            (targets[0], data[0]) = (address(rootValidator), abi.encodeCall(WeightedValidator.onUninstall, ("")));
            (targets[1], data[1]) =
            (address(rootValidator), abi.encodeCall(WeightedValidator.onInstall, (_passkeyRootData(NEW_ROOT_KEY))));
        } else if (kind == 5) {
            targets = new address[](1);
            data = new bytes[](1);
            targets[0] = address(ENTRY_POINT);
            data[0] = abi.encodeCall(IEntryPointNonces.incrementNonce, (uint192(1) << 184 | uint192(parameter)));
        } else if (kind == 6) {
            targets = new address[](2);
            data = new bytes[](2);
            (targets[0], targets[1]) = (changing, changing);
            data[0] = abi.encodeCall(IKernelV4Change.setNonce, (uint192(2) << 184, 1));
            data[1] = abi.encodeCall(
                IKernelV4Change.setNonce, (uint192(3) << 184 | uint192(uint256(keccak256("target")) >> 72), 1)
            );
        } else {
            targets = new address[](1);
            data = new bytes[](1);
            (targets[0], data[0]) =
            (address(rootValidator), abi.encodeCall(WeightedValidator.addOwner, (_passkeyOwner(ADDED_KEY), 1)));
        }
    }

    /// @dev A permission's uninstall: its policies last to first, then its signer.
    function _uninstalls(KernelInstall[] memory installs)
        private
        view
        returns (address[] memory targets, bytes[] memory data)
    {
        targets = new address[](installs.length);
        data = new bytes[](installs.length);
        for (uint256 i = 0; i < installs.length; i++) {
            KernelInstall memory install =
                i + 1 == installs.length ? installs[installs.length - 1] : installs[installs.length - 2 - i];
            targets[i] = changing;
            data[i] = abi.encodeCall(
                IKernelV4Change.uninstallModule,
                (install.moduleType, install.module, abi.encode(install.moduleData, install.internalData))
            );
        }
    }

    /// @dev Slice's recovery method, as the wallet SDK builds it: ScopedCallPolicy admitting
    ///      `createProposal` and the root's rotation, TimelockPolicy, and `count` guardians of weight
    ///      1 with a threshold of 1, under the first generation's salt.
    function _recoveryMethod(bytes4 id, uint256 count) private view returns (KernelInstall[] memory installs) {
        Permission[] memory permissions = new Permission[](3);
        permissions[0] = _allow(address(timelock), TimelockPolicy.createProposal.selector);
        permissions[1] = _allow(address(rootValidator), WeightedValidator.onUninstall.selector);
        permissions[2] = _allow(address(rootValidator), WeightedValidator.onInstall.selector);
        address[] memory signers = new address[](count);
        uint24[] memory weights = new uint24[](count);
        for (uint256 i = 0; i < count; i++) {
            signers[i] = vm.addr(0xC0FFEE + i);
            weights[i] = 1;
        }
        installs = new KernelInstall[](3);
        installs[0] = _policyInstall(id, address(callPolicy), abi.encode(permissions));
        installs[1] = _policyInstall(id, address(timelock), abi.encode(DELAY, EXPIRATION, address(0)));
        installs[2] = _signerInstall(id, address(guardians), abi.encode(signers, weights, uint24(1), bytes32(0)));
    }

    function _allow(address target, bytes4 selector) private pure returns (Permission memory) {
        return Permission({
            callType: CallType.wrap(0x00), target: target, selector: selector, valueLimit: 0, rules: new ParamRule[](0)
        });
    }

    function _push(KernelInstall[] memory installs) private {
        for (uint256 i = 0; i < installs.length; i++) {
            packages.push(installs[i]);
        }
    }

    // ==================== Operations ====================

    /// @dev `callData` as `sender`'s change, at the root's next replayable nonce and signed by
    ///      `key`'s passkey, with the given limits and no `preVerificationGas`, at Slice's price.
    function _change(address sender, bytes memory callData, uint256 key, uint256 verification, uint256 call)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(sender, ENTRY_POINT.getNonce(sender, uint192(_rootNonce(0, true) >> 64)), "", callData);
        op.accountGasLimits = bytes32(verification << 128 | call);
        op.preVerificationGas = 0;
        uint256 priority = TIP + (BASE_FEE + TIP) * MARGIN_PERCENT / 100;
        op = _withFees(op, uint128(priority), uint128(2 * BASE_FEE + priority));
        op.signature = _passkeyRootSignature(address(rootValidator), op, key);
    }

    /// @dev The creation's passkey's operation that creates `sender` (`packages` at index 1) and
    ///      makes `callData`'s calls, with `verification` gas.
    function _deploying(address sender, bytes memory callData, uint256 verification)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(sender, _rootNonce(0, false), _initCode(packages, 1), callData);
        op.accountGasLimits = bytes32(verification << 128 | 1_000_000);
        op.preVerificationGas = 0;
        uint256 priority = TIP + (BASE_FEE + TIP) * MARGIN_PERCENT / 100;
        op = _withFees(op, uint128(priority), uint128(2 * BASE_FEE + priority));
        op.signature = _passkeyRootSignature(address(rootValidator), op, ROOT_KEY);
    }

    /// @dev A change of `count` calls as Slice ID signs it on a chain with the precompile: the
    ///      budgets, and `preVerificationGas` from its fixed part and the operation's bytes.
    function _priced(address sender, bytes memory callData, uint256 key, uint256 count)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _change(sender, callData, key, VERIFICATION_PRECOMPILE, _callGasBudget(count));
        // The operation's bytes in `handleOps`, with a signature of its size.
        uint256 size = 32 + 9 * 32 + 4 * 32 + _padded(callData.length) + _padded(op.signature.length);
        op.preVerificationGas = PRE_VERIFICATION_FIXED + PRE_VERIFICATION_PER_BYTE * size;
        op.signature = _passkeyRootSignature(address(rootValidator), op, key);
    }

    function _padded(uint256 length) private pure returns (uint256) {
        return (length + 31) / 32 * 32;
    }

    /// @dev `ops` in the relayer's `handleOps`: the transaction's gas (21,000, its call data and
    ///      what the call spent, refunds left out), what EntryPoint repaid and charged in all.
    function _send(PackedUserOperation[] memory ops)
        private
        returns (uint256 transactionGas, uint256 repaid, uint256 used)
    {
        bytes memory data = abi.encodeCall(IEntryPoint.handleOps, (ops, payable(relayer)));
        uint256 zeros;
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] == 0) zeros += 1;
        }
        uint256 standard = 4 * zeros + 16 * (data.length - zeros);
        // EIP-7623's floor: what the call data costs when execution spends little.
        uint256 floor = 10 * (zeros + 4 * (data.length - zeros));
        vm.recordLogs();
        vm.prank(relayer, relayer);
        uint256 before = gasleft();
        (bool success,) = address(ENTRY_POINT).call(data);
        uint256 spent = before - gasleft();
        require(success, "handleOps reverted");
        transactionGas = 21_000 + (standard + spent > floor ? standard + spent : floor);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] != IEntryPoint.UserOperationEvent.selector) continue;
            (,, uint256 charged, uint256 gas) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            repaid += charged;
            used += gas;
        }
    }

    // ==================== Measurement ====================

    /// @dev A chain without the P-256 precompile: 0x100 answers nothing, as an empty account does,
    ///      so Solady's `P256` asks its verifier contract. Forge runs every EVM version with the
    ///      precompile and refuses to overwrite it; mocking its answer away is what remains.
    function _withoutPrecompile() private {
        vm.mockCall(address(0x100), bytes(""), bytes(""));
        assertFalse(P256.hasPrecompile());
        assertTrue(P256.hasPrecompileOrVerifier());
    }

    /// @dev `op` in the relayer's `handleOps`, on a copy of the chain that is then put back:
    ///      whether EntryPoint took it, whether its calls ran, and what it charged it for.
    function _try(PackedUserOperation memory op) private returns (bool taken, bool ran, uint256 used) {
        uint256 snapshot = vm.snapshotState();
        if (!precompiled) _withoutPrecompile();
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.recordLogs();
        vm.prank(relayer, relayer);
        try ENTRY_POINT.handleOps(ops, payable(relayer)) {
            taken = true;
            Vm.Log[] memory logs = vm.getRecordedLogs();
            for (uint256 i = 0; i < logs.length; i++) {
                if (logs[i].topics[0] != IEntryPoint.UserOperationEvent.selector) continue;
                (, ran,, used) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            }
        } catch {}
        vm.revertToState(snapshot);
        vm.clearMockedCalls();
    }

    /// @dev The least verification gas that validates `callData` (the most over several
    ///      signatures without the precompile), the least call gas under which its calls run, and
    ///      EntryPoint's `actualGasUsed` at those limits.
    function _limits(bytes memory callData, uint256 key, bool precompile)
        private
        returns (uint256 verification, uint256 call, uint256 used)
    {
        precompiled = precompile;
        uint256 samples = precompile ? 1 : 8;
        for (uint256 sample = 0; sample < samples; sample++) {
            uint256 low = 1;
            uint256 high = 3_000_000;
            while (low < high) {
                uint256 middle = (low + high) / 2;
                // Another call gas limit is another hash, so another signature.
                (bool taken,,) = _try(_change(account, callData, key, middle, 3_000_000 - sample));
                if (taken) high = middle;
                else low = middle + 1;
            }
            if (low > verification) verification = low;
        }
        // Validation's share never depends on the call gas: room for any signature's.
        uint256 validating = verification + (precompile ? 0 : 20_000);
        uint256 lowCall = 1;
        uint256 highCall = 3_000_000;
        while (lowCall < highCall) {
            uint256 middle = (lowCall + highCall) / 2;
            (bool taken, bool ran,) = _try(_change(account, callData, key, validating, middle));
            require(taken, "validation failed at its own limit");
            if (ran) highCall = middle;
            else lowCall = middle + 1;
        }
        call = lowCall;
        (,, used) = _try(_change(account, callData, key, validating, call));
        precompiled = true;
    }
}
