// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {GasPolicy} from "../../src/policies/GasPolicy.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

/// @dev GasPolicy on its own, called as Kernel calls it: by the account, with the permission id.
///      The Kernel v4 composition runs in test/SpendingLimitHook/SpendingLimitHookKernel.t.sol.
contract GasPolicyTest is Test {
    uint256 private constant SUCCESS = 0;
    uint256 private constant FAILED = 1;
    bytes32 private constant ID = bytes32(bytes4(0xa1100001));
    address private constant ACCOUNT = address(0xACC);
    address private constant SPONSOR = address(0x5905);

    GasPolicy private policy;

    function setUp() public {
        policy = new GasPolicy();
        // A time well past the first periods, which a nonce naming none would name.
        vm.warp(1_800_000_000);
    }

    /// @dev The charge is upstream's: every gas field the operation may use, paymaster's included,
    ///      at its maximum fee. A budget the account pays is charged only for what the account
    ///      pays: an operation a paymaster pays costs it nothing.
    function testEachOperationIsChargedItsMaximumCost() public {
        _install(ACCOUNT, ID, 1 ether, true, address(0));
        PackedUserOperation memory op = _op(1 gwei, _paymaster(SPONSOR, 40_000, 30_000));
        uint256 cost = (100_000 + 300_000 + 200_000 + 40_000 + 30_000) * 1 gwei;
        assertEq(_check(ACCOUNT, ID, op), SUCCESS);
        assertEq(_allowed(ACCOUNT, ID), 1 ether - cost);

        bytes32 accountPays = bytes32(bytes4(0xa1100003));
        _install(ACCOUNT, accountPays, 1 ether, false, address(0));
        assertEq(_check(ACCOUNT, accountPays, op), SUCCESS);
        assertEq(_allowed(ACCOUNT, accountPays), 1 ether);
        assertEq(_check(ACCOUNT, accountPays, _op(2 gwei, "")), SUCCESS);
        assertEq(_allowed(ACCOUNT, accountPays), 1 ether - 600_000 * 2 gwei);
    }

    /// @dev A periodic budget refills each period. The operation's nonce names its period, which
    ///      the policy can't read from the clock in validation, and gets that period's time window,
    ///      its first second included: EntryPoint takes it only then. An earlier period than the
    ///      last charged is refused.
    function testAPeriodicBudgetRefillsEachPeriodAndBindsTheOperationToIt() public {
        uint48 day = 1 days;
        _installPeriodic(ACCOUNT, ID, 600_000 gwei, day);
        uint48 today = uint48(block.timestamp / day);
        PackedUserOperation memory op = _inWindow(_op(1 gwei, ""), today);
        assertEq(_check(ACCOUNT, ID, op), _window(today, day));
        // Today's budget is spent; tomorrow's is whole, and binds tomorrow's operation to it.
        assertEq(_check(ACCOUNT, ID, op), FAILED);
        op = _inWindow(op, today + 1);
        assertEq(_check(ACCOUNT, ID, op), _window(today + 1, day));
        // Back to today, once tomorrow was charged, is refused.
        op = _inWindow(op, today);
        assertEq(_check(ACCOUNT, ID, op), FAILED);
        // A paymaster's operation costs nothing and needs no period.
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, _paymaster(SPONSOR, 0, 0))), SUCCESS);
        (,,,, uint48 window, uint128 spent) = policy.gasPolicyConfig(ID, ACCOUNT);
        assertEq(window, today + 1);
        assertEq(spent, 600_000 gwei);
    }

    function testAPeriodicBudgetChargesWithinThePeriod() public {
        uint48 week = 7 days;
        _installPeriodic(ACCOUNT, ID, 1_000_000 gwei, week);
        uint48 thisWeek = uint48(block.timestamp / week);
        PackedUserOperation memory op = _inWindow(_op(1 gwei, ""), thisWeek);
        assertEq(_check(ACCOUNT, ID, op), _window(thisWeek, week));
        // 600,000 gwei spent: 400,000 left, less than another operation's most.
        assertEq(_check(ACCOUNT, ID, op), FAILED);
        // A nonce naming no period names the first, long past.
        assertEq(_check(ACCOUNT, ID, _op(0, "")), FAILED);
        assertEq(_check(ACCOUNT, ID, _inWindow(_op(0, ""), thisWeek)), _window(thisWeek, week));
    }

    /// @dev EntryPoint reads a bound from 2^47 up as a block number: a period ending there is
    ///      refused, and the budget, its period and what it spent stay as they were.
    function testAPeriodPastTimestampBoundsIsRefused() public {
        uint48 day = 1 days;
        _installPeriodic(ACCOUNT, ID, 600_000 gwei, day);
        uint48 today = uint48(block.timestamp / day);
        assertEq(_check(ACCOUNT, ID, _inWindow(_op(1 gwei, ""), today)), _window(today, day));
        uint48 last = uint48(((uint256(1) << 47) - 1) / day) - 1;
        for (uint48 window = last + 1; window < last + 3; ++window) {
            assertEq(_check(ACCOUNT, ID, _inWindow(_op(0, ""), window)), FAILED);
        }
        // The window's raw end at uint48's maximum doesn't overflow either.
        _installPeriodic(ACCOUNT, bytes32(bytes4(0xa1100004)), 1, type(uint48).max);
        assertEq(_check(ACCOUNT, bytes32(bytes4(0xa1100004)), _inWindow(_op(0, ""), 1)), FAILED);
        (,,,, uint48 window, uint128 spent) = policy.gasPolicyConfig(ID, ACCOUNT);
        assertEq(window, today);
        assertEq(spent, 600_000 gwei);
        // The last period that ends below 2^47 is taken, from its first second.
        assertEq(_check(ACCOUNT, ID, _inWindow(_op(0, ""), last)), _window(last, day));
    }

    /// @dev A one-second period's first window would end at zero, which EntryPoint reads as no end:
    ///      it is refused, nothing charged, and a later window is taken from its first second.
    function testAWindowEndingAtZeroIsRefused() public {
        _installPeriodic(ACCOUNT, ID, 1 ether, 1);
        assertEq(_check(ACCOUNT, ID, _inWindow(_op(1 gwei, ""), 0)), FAILED);
        (,,,, uint48 window, uint128 spent) = policy.gasPolicyConfig(ID, ACCOUNT);
        assertEq(window, 0);
        assertEq(spent, 0);
        // Second 5: valid after second 4, until second 5.
        assertEq(_check(ACCOUNT, ID, _inWindow(_op(1 gwei, ""), 5)), uint256(4) << 208 | uint256(5) << 160);
        (,,,, window, spent) = policy.gasPolicyConfig(ID, ACCOUNT);
        assertEq(window, 5);
        assertEq(spent, 600_000 gwei);
    }

    function testAnOperationAboveWhatIsLeftIsRefusedAndChargesNothing() public {
        _install(ACCOUNT, ID, 600_000 gwei, false, address(0));
        assertEq(_check(ACCOUNT, ID, _op(1 gwei + 1, "")), FAILED);
        assertEq(_allowed(ACCOUNT, ID), 600_000 gwei);
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, "")), SUCCESS);
        assertEq(_allowed(ACCOUNT, ID), 0);
        assertEq(_check(ACCOUNT, ID, _op(1, "")), FAILED);
        assertEq(_check(ACCOUNT, ID, _op(0, "")), SUCCESS);
    }

    function testFuzzChargeNeverExceedsTheBudget(uint128 budget, uint64 fee, uint64 preVerificationGas) public {
        _install(ACCOUNT, ID, budget, false, address(0));
        PackedUserOperation memory op = _op(fee, "");
        op.preVerificationGas = preVerificationGas;
        uint256 cost = (uint256(preVerificationGas) + 500_000) * fee;
        uint256 result = _check(ACCOUNT, ID, op);
        assertEq(result, cost <= budget ? SUCCESS : FAILED);
        assertEq(_allowed(ACCOUNT, ID), cost <= budget ? budget - cost : budget);
    }

    function testEnforcedPaymasterMustSponsorTheOperation() public {
        _install(ACCOUNT, ID, 1 ether, true, SPONSOR);
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, "")), FAILED);
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, _paymaster(address(0xBAD), 0, 0))), FAILED);
        assertEq(_allowed(ACCOUNT, ID), 1 ether);
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, _paymaster(SPONSOR, 0, 0))), SUCCESS);
    }

    function testEnforcedPaymasterWithoutOneNamedAcceptsAnyPaymaster() public {
        _install(ACCOUNT, ID, 1 ether, true, address(0));
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, "")), FAILED);
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, _paymaster(address(0xBAD), 0, 0))), SUCCESS);
    }

    function testMalformedPaymasterFieldsAreRefused() public {
        _install(ACCOUNT, ID, 1 ether, false, address(0));
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, abi.encodePacked(SPONSOR, uint128(0)))), FAILED);
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, _paymaster(address(0), 0, 0))), FAILED);
        assertEq(_allowed(ACCOUNT, ID), 1 ether);
    }

    function testSignaturesAreAlwaysRefused() public {
        _install(ACCOUNT, ID, 1 ether, false, address(0));
        vm.prank(ACCOUNT);
        assertEq(policy.checkSignaturePolicy(ID, address(this), keccak256("message"), ""), FAILED);
    }

    function testBudgetsArePerAccountAndPermission() public {
        address other = address(0xB0B);
        bytes32 otherId = bytes32(bytes4(0xa1100002));
        _install(ACCOUNT, ID, 600_000 gwei, false, address(0));
        _install(ACCOUNT, otherId, 600_000 gwei, false, address(0));
        _install(other, ID, 600_000 gwei, false, address(0));
        assertEq(_check(ACCOUNT, ID, _op(1 gwei, "")), SUCCESS);
        assertEq(_allowed(ACCOUNT, ID), 0);
        assertEq(_allowed(ACCOUNT, otherId), 600_000 gwei);
        assertEq(_allowed(other, ID), 600_000 gwei);
    }

    /// @dev Like ScopedCallPolicy, an id is installed once: a removed permission's budget can't come back
    ///      under the same id.
    function testAnIdIsInstalledOnceAndRefusedOnceRemoved() public {
        _install(ACCOUNT, ID, 1 ether, false, address(0));
        vm.expectRevert(GasPolicy.PolicyAlreadyInstalled.selector);
        _install(ACCOUNT, ID, 1 ether, false, address(0));
        vm.prank(ACCOUNT);
        policy.onUninstall(bytes.concat(ID));
        vm.expectRevert(GasPolicy.PolicyNotLive.selector);
        _check(ACCOUNT, ID, _op(0, ""));
        vm.expectRevert(GasPolicy.PolicyNotLive.selector);
        vm.prank(ACCOUNT);
        policy.checkSignaturePolicy(ID, address(this), bytes32(0), "");
        vm.expectRevert(GasPolicy.PolicyAlreadyInstalled.selector);
        _install(ACCOUNT, ID, 1 ether, false, address(0));
    }

    /// @dev A wallet account's budgets are logged; anything else's are not.
    function testOnlyWalletAccountsLogInstallAndRemoval() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        vm.expectEmit(address(policy));
        emit GasPolicy.ConfigurationInstalled(ID, wallet, 1 ether, true, SPONSOR, 0);
        _install(wallet, ID, 1 ether, true, SPONSOR);
        vm.expectEmit(address(policy));
        emit GasPolicy.ConfigurationRemoved(ID, wallet);
        vm.prank(wallet);
        policy.onUninstall(bytes.concat(ID));
        vm.recordLogs();
        _install(ACCOUNT, ID, 1 ether, true, SPONSOR);
        vm.prank(ACCOUNT);
        policy.onUninstall(bytes.concat(ID));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function _install(address account, bytes32 id, uint128 allowed, bool enforcePaymaster, address paymaster) private {
        vm.prank(account);
        policy.onInstall(bytes.concat(id, abi.encode(allowed, enforcePaymaster, paymaster, uint48(0))));
    }

    function _installPeriodic(address account, bytes32 id, uint128 allowed, uint48 period) private {
        vm.prank(account);
        policy.onInstall(bytes.concat(id, abi.encode(allowed, false, address(0), period)));
    }

    /// @dev The validation data of an operation charged to `window`: valid only within it, from its
    ///      first second, as EntryPoint takes an operation strictly after `validAfter`.
    function _window(uint48 window, uint48 period) private pure returns (uint256) {
        uint256 start = uint256(window) * period;
        return (start == 0 ? 0 : start - 1) << 208 | (start + period - 1) << 160;
    }

    /// @dev `op` with its nonce naming `window`, in bytes 6 to 11 after Kernel's mode, type and id.
    function _inWindow(PackedUserOperation memory op, uint48 window)
        private
        pure
        returns (PackedUserOperation memory)
    {
        op.nonce = (op.nonce & ~(uint256(type(uint48).max) << 160)) | uint256(window) << 160;
        return op;
    }

    function _check(address account, bytes32 id, PackedUserOperation memory op) private returns (uint256) {
        vm.prank(account);
        return policy.checkUserOpPolicy(id, op);
    }

    function _allowed(address account, bytes32 id) private view returns (uint128 allowed) {
        (allowed,,,,,) = policy.gasPolicyConfig(id, account);
    }

    /// @dev 300,000 verification gas, 200,000 call gas and 100,000 pre-verification gas.
    function _op(uint256 maxFeePerGas, bytes memory paymasterAndData)
        private
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = ACCOUNT;
        op.accountGasLimits = bytes32(uint256(300_000) << 128 | 200_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(uint256(1 gwei) << 128 | maxFeePerGas);
        op.paymasterAndData = paymasterAndData;
    }

    function _paymaster(address paymaster, uint128 verificationGas, uint128 postOpGas)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(paymaster, verificationGas, postOpGas);
    }
}
