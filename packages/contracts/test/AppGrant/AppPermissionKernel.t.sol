// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ERC20} from "solady/tokens/ERC20.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ScopedCallPolicy, Permission} from "../../src/policies/ScopedCallPolicy.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {TestPermit2} from "../utils/TestPermit2.sol";
import {AppGrantFixture, GrantToken, SponsorPaymaster} from "./AppGrantFixture.sol";

/// @dev An app permission as `@slicekit/wallet` installs it, on Kernel v4 (437075d) through
///      EntryPoint v0.9 `handleOps`. Its call rules name what it reaches (a token's recipient or
///      spender), never how much; SpendingLimitHook counts what every call of every operation moves
///      of each limited token, per period, and lets a token it doesn't list move freely; GasPolicy
///      bounds its fees, on a budget the account pays (test/SpendingLimitHook/
///      SpendingLimitHookKernel.t.sol holds an app key's fees to it) or through a sponsor's paymaster
///      alone. test/DenySignaturePolicy covers the messages DenySignaturePolicy keeps the key from
///      signing, and AppPermissionRevocation.t.sol what revoking the grant ends.
contract AppPermissionKernelTest is AppGrantFixture {
    bytes4 private constant APP_ID = 0xa9910001;
    bytes4 private constant RATED_ID = 0xa9910002;
    bytes4 private constant SPONSORED_ID = 0xa9910003;
    bytes4 private constant DAILY_ID = 0xa9910004;
    /// @dev ScopedCallPolicy, TimestampPolicy, GasPolicy and DenySignaturePolicy, and
    ///      RateLimitPolicy where the app asked for it.
    uint256 private constant POLICIES = 4;
    uint256 private constant RATED_POLICIES = 5;
    address private constant STRANGER = address(0xdead);

    /// @dev A token the grant names and the hook doesn't list: it moves without limit.
    GrantToken private free;
    SponsorPaymaster private sponsor;
    SponsorPaymaster private otherPaymaster;
    address private account;
    address private rated;
    /// @dev An account whose grant pays its own fees up to FEE_BUDGET a day.
    address private daily;

    function setUp() public {
        _deployAppGrantModules();
        free = new GrantToken();
        sponsor = new SponsorPaymaster();
        otherPaymaster = new SponsorPaymaster();
        ENTRY_POINT.depositTo{value: 1 ether}(address(sponsor));
        ENTRY_POINT.depositTo{value: 1 ether}(address(otherPaymaster));

        address[] memory limited = new address[](1);
        limited[0] = address(token);
        KernelInstall[] memory app = _grant(
            APP_ID, _rules(), GrantOptions({rateLimit: false, sponsor: address(0), limited: limited, feePeriod: 0})
        );
        KernelInstall[] memory sponsored = _grant(
            SPONSORED_ID,
            _callRules(1),
            GrantOptions({rateLimit: false, sponsor: address(sponsor), limited: limited, feePeriod: 0})
        );
        KernelInstall[] memory grants = new KernelInstall[](app.length + sponsored.length);
        for (uint256 i = 0; i < app.length; i++) {
            grants[i] = app[i];
        }
        for (uint256 i = 0; i < sponsored.length; i++) {
            grants[app.length + i] = sponsored[i];
        }
        account = _deployAccount(grants, 0);
        free.mint(account, 1_000_000);
        vm.deal(account, 1 ether);
        rated = _deployAccount(_grant(RATED_ID, _callRules(1)), 1);
        daily = _deployAccount(
            _grant(
                DAILY_ID,
                _callRules(1),
                GrantOptions({rateLimit: false, sponsor: address(0), limited: new address[](0), feePeriod: 1 days})
            ),
            2
        );
        vm.deal(daily, 1 ether);
        _passValidAfter();
    }

    // ==================== ScopedCallPolicy ====================

    function testATransferWithinItsLimitRuns() public {
        _submit(_appOp(_transfer(60)));

        assertEq(token.balanceOf(RECIPIENT), 60);
        assertEq(_spent(account, APP_ID), 60);
    }

    /// @dev The rules hold the recipient and the spender; the amount is the hook's.
    /// @dev A spender takes the token only through Permit2, under an allowance that ends with the grant.
    function testTheRulesNameTheRecipientAndTheSpender() public {
        _expectRuleViolation(_transfer(address(token), STRANGER, 1));
        _expectRuleViolation(_execute(_single(address(token), 0, abi.encodeCall(ERC20.approve, (SPENDER, 1)))));
        _expectRuleViolation(_execute(_single(PERMIT2, 0, _allowance(STRANGER, 1, validUntil))));
        _expectRuleViolation(_execute(_single(PERMIT2, 0, _allowance(SPENDER, 1, validUntil + 1))));

        uint48 endOfDay = uint48((block.timestamp / PERIOD + 1) * PERIOD - 1);
        address[] memory targets = new address[](2);
        targets[0] = address(token);
        targets[1] = PERMIT2;
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(ERC20.approve, (PERMIT2, type(uint256).max));
        data[1] = _allowance(SPENDER, 30, endOfDay);
        _submit(_appOp(_execute(_batch(targets, data))));
        (uint160 allowed, uint48 expiration,) = TestPermit2(PERMIT2).allowance(account, address(token), SPENDER);
        assertEq(allowed, 30);
        assertEq(expiration, endOfDay);
        assertEq(_spent(account, APP_ID), 30);
    }

    /// @dev Every Permit2 spender relies on the token's approval of Permit2: the key may only set it
    ///      to the largest amount, so another spender's allowance keeps working.
    function testTheKeyNeverLowersTheTokensPermit2Approval() public {
        address other = address(0xa9901);
        vm.startPrank(account);
        token.approve(PERMIT2, type(uint256).max);
        TestPermit2(PERMIT2).approve(address(token), other, 50, uint48(block.timestamp + 1 days));
        vm.stopPrank();
        uint256[2] memory lower = [uint256(0), 49];
        for (uint256 i = 0; i < lower.length; i++) {
            _expectRuleViolation(
                _execute(_single(address(token), 0, abi.encodeCall(ERC20.approve, (PERMIT2, lower[i]))))
            );
        }
        _submit(
            _appOp(_execute(_single(address(token), 0, abi.encodeCall(ERC20.approve, (PERMIT2, type(uint256).max)))))
        );
        assertEq(token.allowance(account, PERMIT2), type(uint256).max);
        vm.prank(other);
        TestPermit2(PERMIT2).transferFrom(account, other, 50, address(token));
        assertEq(token.balanceOf(other), 50);
    }

    /// @dev Each operation names its day in GasPolicy's own signature, which Kernel passes the policy,
    ///      and EntryPoint takes it only within that day: a day's budget is spent, the next is whole.
    /// @dev The operation's nonce names its day, after the permission id, which Kernel reads alone:
    ///      the session key signs it with the rest of the operation, so no one can charge a signed
    ///      operation to another day. Each day runs from its first second.
    function testADailyFeeBudgetRefillsAndBindsEachOperationToItsDay() public {
        uint48 today = uint48(block.timestamp / 1 days);
        // At most 0.0031 ETH each: three fit in a day's 0.01 ETH.
        for (uint256 i = 0; i < 3; i++) {
            _submit(_dailyOp(today));
        }
        assertEq(token.balanceOf(RECIPIENT), 30);
        // Signed today and refused while today's budget is spent.
        PackedUserOperation memory stale = _dailyOp(today);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(stale);
        // Tomorrow is refused until it starts, then has its whole budget from its first second.
        PackedUserOperation memory op = _dailyOp(today + 1);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _submit(op);
        vm.warp(uint256(today + 1) * 1 days);
        // Today's operation, moved to tomorrow, no longer carries the key's signature.
        stale.nonce = _dailyNonce(today + 1);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(stale);
        for (uint256 i = 0; i < 3; i++) {
            _submit(_dailyOp(today + 1));
        }
        assertEq(token.balanceOf(RECIPIENT), 60);
    }

    function testAnUnlistedCallIsRejected() public {
        PackedUserOperation memory op =
            _appOp(_execute(_single(address(rootValidator), 0, abi.encodeCall(WeightedValidator.onUninstall, ("")))));
        vm.expectRevert(_validationRevert(ScopedCallPolicy.InvalidCallData.selector));
        _submit(op);
    }

    function testEveryCallOfABatchIsChecked() public {
        _submit(_appOp(_transfers(RECIPIENT, 10, 2)));
        assertEq(token.balanceOf(RECIPIENT), 20);

        address[] memory targets = new address[](2);
        targets[0] = address(token);
        targets[1] = address(token);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(ERC20.transfer, (RECIPIENT, 10));
        data[1] = abi.encodeCall(ERC20.transfer, (STRANGER, 10));
        _expectRuleViolation(_execute(_batch(targets, data)));
    }

    // ==================== SpendingLimitHook ====================

    /// @dev W-M7: three transfers of 40 in one operation, each within the day's 100, are refused
    ///      together. The operation is included and the execution reverts, so nothing moves and
    ///      nothing is counted.
    function testABatchOverThePeriodsLimitIsRefused() public {
        uint256 nonce = ENTRY_POINT.getNonce(account, _key(APP_ID));
        _submit(_appOp(_transfers(RECIPIENT, 40, 3)));
        assertEq(ENTRY_POINT.getNonce(account, _key(APP_ID)), nonce + 1);
        assertEq(token.balanceOf(RECIPIENT), 0);
        assertEq(_spent(account, APP_ID), 0);

        _submit(_appOp(_transfers(RECIPIENT, 40, 2)));
        _submit(_appOp(_transfer(20)));
        assertEq(token.balanceOf(RECIPIENT), 100);
        _submit(_appOp(_transfer(1)));
        assertEq(token.balanceOf(RECIPIENT), 100);

        // The next day's limit starts afresh.
        vm.warp((block.timestamp / PERIOD + 1) * PERIOD);
        _submit(_appOp(_transfers(RECIPIENT, 40, 2)));
        assertEq(token.balanceOf(RECIPIENT), 180);
        assertEq(_spent(account, APP_ID), 80);
    }

    /// @dev A token the hook doesn't list moves in any amount, and the limited token stays limited
    ///      beside it.
    function testAnUnlimitedTokenMovesWithoutLimit() public {
        _submit(
            _appOp(_execute(_single(address(free), 0, abi.encodeCall(ERC20.approve, (PERMIT2, type(uint256).max)))))
        );
        _submit(_appOp(_transfer(address(free), RECIPIENT, 400_000)));
        _submit(_appOp(_transfer(address(free), RECIPIENT, 600_000)));
        assertEq(free.allowance(account, PERMIT2), type(uint256).max);
        assertEq(free.balanceOf(RECIPIENT), 1_000_000);
        assertEq(_spent(account, APP_ID), 0);

        _submit(_appOp(_transfer(LIMIT + 1)));
        assertEq(token.balanceOf(RECIPIENT), 0);
    }

    // ==================== GasPolicy ====================

    /// @dev A sponsored grant runs only through its sponsor's paymaster, which pays its fees: an
    ///      operation without it, or with another, never validates.
    function testASponsoredGrantRunsOnlyThroughItsSponsor() public {
        PackedUserOperation memory unsponsored = _sponsoredOp(address(0));
        PackedUserOperation memory elsewhere = _sponsoredOp(address(otherPaymaster));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(unsponsored);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(elsewhere);
        assertEq(token.balanceOf(RECIPIENT), 0);

        uint256 deposit = ENTRY_POINT.balanceOf(address(sponsor));
        _submit(_sponsoredOp(address(sponsor)));
        assertEq(token.balanceOf(RECIPIENT), 10);
        assertEq(account.balance, 1 ether);
        assertEq(ENTRY_POINT.balanceOf(account), 0);
        assertLt(ENTRY_POINT.balanceOf(address(sponsor)), deposit);
        assertEq(ENTRY_POINT.balanceOf(address(otherPaymaster)), 1 ether);
    }

    // ==================== TimestampPolicy ====================

    function testThePermissionExpiresWithItsWindow() public {
        vm.warp(validUntil + 1);
        PackedUserOperation memory op = _appOp(_transfer(50));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _submit(op);
    }

    // ==================== RateLimitPolicy, where the app asks for it ====================

    /// @dev Operations are spaced by the interval and capped at the count, never refilled.
    function testOperationsAreSpacedAndCapped() public {
        _submit(_ratedOp(_transfer(1)));

        PackedUserOperation memory early = _ratedOp(_transfer(1));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _submit(early);

        for (uint256 i = 1; i < COUNT; i++) {
            vm.warp(block.timestamp + INTERVAL);
            _submit(_ratedOp(_transfer(1)));
        }

        vm.warp(block.timestamp + 3 * INTERVAL);
        PackedUserOperation memory extra = _ratedOp(_transfer(1));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(extra);
        assertEq(token.balanceOf(RECIPIENT), COUNT);
    }

    /// @dev Each operation's turn is counted from the grant's start, not from the operation before
    ///      it: a turn not used yet stays available, so after a pause two run back to back.
    function testATurnNotUsedYetStaysAvailable() public {
        vm.warp(block.timestamp + INTERVAL);
        _submit(_ratedOp(_transfer(1)));
        _submit(_ratedOp(_transfer(1)));
        assertEq(token.balanceOf(RECIPIENT), 2);
    }

    // ==================== Signer ====================

    function testOnlyTheSessionKeySignsForThePermission() public {
        PackedUserOperation memory op = _appOp(_transfer(50));
        op.signature = _permissionSignature(POLICIES, _webAuthnSignature(ROOT_KEY, _signingHash(op)));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
    }

    // ==================== Helpers ====================

    /// @dev The limited token's transfer to RECIPIENT, its approval of Permit2 and SPENDER's Permit2
    ///      allowance on it, and the free token's transfer and approval of Permit2.
    function _rules() private view returns (bytes memory) {
        Permission[] memory permissions = new Permission[](5);
        permissions[0] = _tokenRule(address(token), ERC20.transfer.selector, RECIPIENT);
        permissions[1] = _permit2ApprovalRule(address(token));
        permissions[2] = _tokenRule(address(free), ERC20.transfer.selector, RECIPIENT);
        permissions[3] = _permit2ApprovalRule(address(free));
        permissions[4] = _permit2Rule(address(token), SPENDER);
        return abi.encode(permissions);
    }

    function _allowance(address spender, uint160 amount, uint48 expiration) private view returns (bytes memory) {
        return abi.encodeCall(TestPermit2.approve, (address(token), spender, amount, expiration));
    }

    /// @dev `count` transfers of `amount` of the token to `to`, in one batch.
    function _transfers(address to, uint256 amount, uint256 count) private view returns (bytes memory) {
        address[] memory targets = new address[](count);
        bytes[] memory data = new bytes[](count);
        for (uint256 i = 0; i < count; i++) {
            targets[i] = address(token);
            data[i] = abi.encodeCall(ERC20.transfer, (to, amount));
        }
        return _execute(_batch(targets, data));
    }

    function _key(bytes4 id) private pure returns (uint192) {
        return uint192(_permissionNonce(id, 0, false) >> 64);
    }

    function _appOp(bytes memory callData) private view returns (PackedUserOperation memory) {
        return _grantOp(account, APP_ID, POLICIES, callData);
    }

    /// @dev The daily grant's next nonce on `day`'s key: the day in bytes 6 to 11, after the
    ///      permission id.
    function _dailyNonce(uint48 day) private view returns (uint256) {
        uint192 key = uint192((_permissionNonce(DAILY_ID, 0, false) | uint256(day) << 160) >> 64);
        return ENTRY_POINT.getNonce(daily, key);
    }

    /// @dev The daily grant's transfer of 10 at 1 gwei, 3.1M gas at most, on `day`.
    function _dailyOp(uint48 day) private view returns (PackedUserOperation memory op) {
        op = _op(daily, _dailyNonce(day), "", _transfer(10));
        op.accountGasLimits = bytes32(uint256(2_000_000) << 128 | 1_000_000);
        op.preVerificationGas = 100_000;
        op = _withFees(op, 1 gwei, 1 gwei);
        op.signature = _sessionSignature(op, POLICIES);
    }

    function _ratedOp(bytes memory callData) private view returns (PackedUserOperation memory) {
        return _grantOp(rated, RATED_ID, RATED_POLICIES, callData);
    }

    /// @dev The sponsored grant's transfer of 10, at a fee, through `paymaster` or none.
    function _sponsoredOp(address paymaster) private view returns (PackedUserOperation memory op) {
        op = _withFees(_grantOp(account, SPONSORED_ID, POLICIES, _transfer(10)), 1 gwei, 1 gwei);
        if (paymaster != address(0)) {
            op.paymasterAndData = abi.encodePacked(paymaster, uint128(100_000), uint128(50_000));
        }
        op.signature = _sessionSignature(op, POLICIES);
    }

    function _expectRuleViolation(bytes memory callData) private {
        PackedUserOperation memory op = _appOp(callData);
        vm.expectRevert(_validationRevert(ScopedCallPolicy.CallViolatesParamRule.selector));
        _submit(op);
    }

    function _validationRevert(bytes4 selector) private pure returns (bytes memory) {
        return abi.encodeWithSelector(
            IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", abi.encodeWithSelector(selector)
        );
    }
}
