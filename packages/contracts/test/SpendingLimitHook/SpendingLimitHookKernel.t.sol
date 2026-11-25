// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {ERC20} from "solady/tokens/ERC20.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {IAccountExecute} from "../../src/interfaces/IAccountExecute.sol";
import {SpendingLimitHook, SpendingLimit} from "../../src/hooks/SpendingLimitHook.sol";
import {ScopedCallPolicy, Permission, ParamRule, CallType} from "../../src/policies/ScopedCallPolicy.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {GasPolicy} from "../../src/policies/GasPolicy.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {TestPermit2} from "../utils/TestPermit2.sol";
import {IWeightedMessageAccount, WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

contract BudgetToken is ERC20 {
    function name() public pure override returns (string memory) {
        return "Budget Token";
    }

    function symbol() public pure override returns (string memory) {
        return "BGT";
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function increaseAllowance(address spender, uint256 amount) external returns (bool) {
        _approve(msg.sender, spender, allowance(msg.sender, spender) + amount);
        return true;
    }

    function decreaseAllowance(address spender, uint256 amount) external returns (bool) {
        _approve(msg.sender, spender, allowance(msg.sender, spender) - amount);
        return true;
    }

    /// @dev A standard ERC-20: its owner approves Permit2 as any spender.
    function _givePermit2InfiniteAllowance() internal pure override returns (bool) {
        return false;
    }
}

contract BudgetSpender {
    address internal constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;

    /// @dev Takes `amount` from `from` through Permit2, as a spender does on its own.
    function pull(ERC20 token, address from, uint160 amount) public {
        TestPermit2(PERMIT2).transferFrom(from, address(this), amount, address(token));
    }

    /// @dev Takes `amount` from its caller within the caller's own operation.
    function spend(ERC20 token, uint160 amount) external {
        pull(token, msg.sender, amount);
    }
}

/// @dev SpendingLimitHook on Kernel v4 as a permission's scoped hook, beside its call rules, GasPolicy
///      and DenySignaturePolicy. The hook called directly is in SpendingLimitHook.t.sol.
contract SpendingLimitHookKernelTest is WeightedOwnersFixture {
    bytes4 private constant APP_PERMISSION = 0xa1100002;
    address private constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;
    /// @dev Each permission's lifetime budget for what its operations may cost the account.
    uint128 private constant GAS_BUDGET = 0.01 ether;
    uint256 private constant POLICIES = 3;
    SpendingLimitHook private hook;
    ScopedCallPolicy private calls;
    GasPolicy private gas;
    DenySignaturePolicy private deny;
    BudgetToken private token;
    BudgetSpender private spender;
    address private account;
    uint64 private sequence;

    function setUp() public {
        _deployKernelV4();
        _owners();
        vm.warp(10 days + 1);
        hook = new SpendingLimitHook();
        calls = new ScopedCallPolicy();
        gas = new GasPolicy();
        deny = new DenySignaturePolicy();
        token = new BudgetToken();
        spender = new BudgetSpender();
        new TestPermit2().etch(vm);
        KernelInstall[] memory packages = new KernelInstall[](11);
        packages[0] = _rootInstall(address(validator), _config(BOB, 1));
        _permission(packages, 1, PERMISSION, ALICE, 0);
        _permission(packages, 6, APP_PERMISSION, CAROL, 2);
        account = kernelFactory.deploy(packages, 0);
        token.mint(account, 1000);
        vm.deal(account, 10 ether);
    }

    function testOwnerAllowanceCountsTransfersAndResetsOnlyAtPeriodBoundary() public {
        _send(_transfer(60));
        assertEq(token.balanceOf(address(0xBEEF)), 60);
        assertEq(_spent(PERMISSION), 60);
        _send(_transfer(41));
        assertEq(token.balanceOf(address(0xBEEF)), 60);
        assertEq(_spent(PERMISSION), 60);
        _send(_transfer(40));
        assertEq(token.balanceOf(address(0xBEEF)), 100);
        assertEq(_spent(PERMISSION), 100);
        vm.warp(11 days);
        _send(_transfer(100));
        assertEq(token.balanceOf(address(0xBEEF)), 200);
        assertEq(_spent(PERMISSION), 100);
    }

    function testAppPermissionHasAnIndependentBudgetAndSignsNoMessages() public {
        _send(_transfer(100));
        PackedUserOperation memory op = _op(
            account,
            _permissionNonce(APP_PERMISSION, 0, false),
            "",
            bytes.concat(IAccountExecute.executeUserOp.selector, _transfer(70))
        );
        op.signature = _permissionSignature(
            POLICIES,
            _one(CAROL, 2, _finalDigest(address(signer), true, _signingHash(op), op.nonce, _configHash(CAROL, 2)))
        );
        _submit(op);
        assertEq(_spent(PERMISSION), 100);
        assertEq(_spent(APP_PERMISSION), 70);
        assertEq(token.balanceOf(address(0xBEEF)), 170);
        bytes32 hash = keccak256("permit");
        bytes32 digest = _typedDataHash(
            _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), hash))
        );
        bytes memory sig =
            abi.encodePacked(bytes1(0x02), APP_PERMISSION, _permissionSignature(POLICIES, _one(CAROL, 2, digest)));
        assertEq(IWeightedMessageAccount(account).isValidSignature(hash, sig), INVALID);
    }

    /// @dev Each nonzero charge emits the period's running total; uncharged limits emit nothing.
    function testChargesEmitTheRunningTotalForTheirPeriod() public {
        _send(_transfer(60));
        vm.recordLogs();
        _send(_transfer(30));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 charges;
        for (uint256 i; i < logs.length; i++) {
            if (logs[i].emitter != address(hook) || logs[i].topics[0] != SpendingLimitHook.Spent.selector) continue;
            charges++;
            assertEq(logs[i].topics[1], _hookId(PERMISSION));
            assertEq(logs[i].topics[2], bytes32(uint256(uint160(account))));
            assertEq(logs[i].topics[3], bytes32(uint256(uint160(address(token)))));
            (uint256 window, uint256 amount, uint256 spent) = abi.decode(logs[i].data, (uint256, uint256, uint256));
            assertEq(window, block.timestamp / 1 days);
            assertEq(amount, 30);
            assertEq(spent, 90);
        }
        assertEq(charges, 1);
    }

    function testApprovingPermit2IsNotChargedAndGrantsNothingOnItsOwn() public {
        _send(_approvePermit2());
        assertEq(token.allowance(account, PERMIT2), type(uint256).max);
        assertEq(_spent(PERMISSION), 0);
        // Without a Permit2 allowance, the spender takes nothing.
        vm.expectRevert(abi.encodeWithSelector(TestPermit2.AllowanceExpired.selector, 0));
        spender.pull(token, account, 1);
    }

    function testAPermit2AllowanceIsChargedInFullAndCannotExceedThePeriod() public {
        _send(_approvePermit2());
        _send(_allow(80, _endOfPeriod()));
        assertEq(_allowed(), 80);
        assertEq(_spent(PERMISSION), 80);
        // Setting it again is new authority, charged in full: 30 more passes the period's 100.
        _send(_allow(30, _endOfPeriod()));
        assertEq(_allowed(), 80);
        assertEq(_spent(PERMISSION), 80);
        _send(_allow(20, _endOfPeriod()));
        assertEq(_allowed(), 20);
        assertEq(_spent(PERMISSION), 100);
    }

    /// @dev An allowance left unused ends with its period, so periods never add up: the next
    ///      period's limit is all a spender can take then.
    function testAnUnusedAllowanceEndsWithItsPeriodAndNeverAddsUp() public {
        _send(_approvePermit2());
        uint48 firstEnd = _endOfPeriod();
        _send(_allow(100, firstEnd));
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(abi.encodeWithSelector(TestPermit2.AllowanceExpired.selector, firstEnd));
        spender.pull(token, account, 1);
        // More than one period's limit is refused, whatever went unused before.
        _send(_allow(200, _endOfPeriod()));
        assertEq(_allowed(), 100);
        assertEq(_expiry(), firstEnd);
        _send(_allow(100, _endOfPeriod()));
        spender.pull(token, account, 100);
        assertEq(token.balanceOf(address(spender)), 100);
        assertEq(_spent(PERMISSION), 100);
    }

    function testAnAllowanceOutlastingItsPeriodIsRefused() public {
        _send(_approvePermit2());
        _send(_allow(10, _endOfPeriod() + 1));
        assertEq(_allowed(), 0);
        assertEq(_spent(PERMISSION), 0);
        vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
        vm.prank(account);
        hook.preCheck(_hookId(PERMISSION), address(0), 0, _allow(10, _endOfPeriod() + 1));
        // Permit2 reads zero as this block's timestamp, within the period.
        _send(_allow(10, 0));
        assertEq(_spent(PERMISSION), 10);
    }

    /// @dev Each grant is charged in full, never only its increase, so pulls between grants
    ///      can't take a period past its limit.
    function testPullsBetweenGrantsNeverPassThePeriodsLimit() public {
        _send(_approvePermit2());
        _send(_allow(60, _endOfPeriod()));
        spender.pull(token, account, 60);
        _send(_allow(60, _endOfPeriod()));
        assertEq(_allowed(), 0);
        _send(_allow(40, _endOfPeriod()));
        spender.pull(token, account, 40);
        assertEq(token.balanceOf(address(spender)), 100);
        assertEq(_spent(PERMISSION), 100);
    }

    function testAllowAndPullInOneOperationChargesTheGrantOnce() public {
        address[] memory targets = new address[](3);
        targets[0] = address(token);
        targets[1] = PERMIT2;
        targets[2] = address(spender);
        bytes[] memory data = new bytes[](3);
        data[0] = abi.encodeCall(ERC20.approve, (PERMIT2, type(uint256).max));
        data[1] = abi.encodeCall(TestPermit2.approve, (address(token), address(spender), 100, _endOfPeriod()));
        data[2] = abi.encodeCall(BudgetSpender.spend, (token, 60));
        _send(_batch(targets, data));
        assertEq(token.balanceOf(address(spender)), 60);
        assertEq(_allowed(), 40);
        assertEq(_spent(PERMISSION), 100);
    }

    function testAnUnlimitedTokensPermit2AllowanceIsNotCharged() public {
        _send(_single(PERMIT2, 0, abi.encodeCall(TestPermit2.approve, (address(0xCAFE), address(spender), 1000, 0))));
        (uint160 amount,,) = TestPermit2(PERMIT2).allowance(account, address(0xCAFE), address(spender));
        assertEq(amount, 1000);
        assertEq(_spent(PERMISSION), 0);
    }

    function testErc20ApprovalsOfAnyoneButPermit2AndAllowanceAdjustmentsAreRefused() public {
        _send(_single(address(token), 0, abi.encodeCall(ERC20.approve, (address(spender), 10))));
        assertEq(token.allowance(account, address(spender)), 0);
        address[3] memory spenders = [address(spender), account, address(0xBEEF)];
        for (uint256 i; i < spenders.length; i++) {
            vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
            vm.prank(account);
            hook.preCheck(
                _hookId(PERMISSION),
                address(0),
                0,
                _single(address(token), 0, abi.encodeCall(ERC20.approve, (spenders[i], 1)))
            );
        }
        bytes4[2] memory adjustments = [BudgetToken.increaseAllowance.selector, BudgetToken.decreaseAllowance.selector];
        for (uint256 i; i < adjustments.length; i++) {
            vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
            vm.prank(account);
            hook.preCheck(
                _hookId(PERMISSION),
                address(0),
                0,
                _single(address(token), 0, abi.encodeWithSelector(adjustments[i], address(spender), 1))
            );
        }
    }

    function testPermit2CallsOtherThanAnotherSpendersAllowanceAreRefused() public {
        bytes[2] memory refused = [
            abi.encodeCall(TestPermit2.approve, (address(token), account, 1, _endOfPeriod())),
            abi.encodeCall(TestPermit2.transferFrom, (account, address(0xBEEF), 1, address(token)))
        ];
        for (uint256 i; i < refused.length; i++) {
            vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
            vm.prank(account);
            hook.preCheck(_hookId(PERMISSION), address(0), 0, _single(PERMIT2, 0, refused[i]));
        }
    }

    function testDirectTransferFromAccountConsumesBudget() public {
        vm.prank(account);
        token.approve(account, 50);
        _send(_single(address(token), 0, abi.encodeCall(ERC20.transferFrom, (account, address(0xBEEF), 40))));
        assertEq(token.balanceOf(address(0xBEEF)), 40);
        assertEq(_spent(PERMISSION), 40);
    }

    function testSelfTransferDoesNotConsumeBudget() public {
        _send(_single(address(token), 0, abi.encodeCall(ERC20.transfer, (account, 1000))));
        assertEq(token.balanceOf(account), 1000);
        assertEq(_spent(PERMISSION), 0);
    }

    function testRevertingTransferRollsBackBudgetAndActiveContext() public {
        vm.prank(account);
        token.transfer(address(0xF00D), 980);
        _send(_transfer(50));
        assertEq(token.balanceOf(account), 20);
        assertEq(token.balanceOf(address(0xBEEF)), 0);
        assertEq(_spent(PERMISSION), 0);
        _send(_transfer(20));
        assertEq(_spent(PERMISSION), 20);
    }

    function testHookRejectsUnsupportedTokenCallsAndSelfApprovals() public {
        vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
        vm.prank(account);
        hook.preCheck(
            _hookId(PERMISSION),
            address(0),
            0,
            _single(address(token), 0, abi.encodeCall(BudgetToken.mint, (account, 100)))
        );
        vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
        vm.prank(account);
        hook.preCheck(
            _hookId(PERMISSION),
            address(0),
            0,
            _single(address(token), 0, abi.encodeCall(ERC20.approve, (account, 100)))
        );
    }

    function testNativeOutflowIsBoundedAndRootCanAlwaysRecover() public {
        address receiver = address(0xBEEF);
        _send(_single(receiver, 0.7 ether, ""));
        assertEq(receiver.balance, 0.7 ether);
        _send(_single(receiver, 0.4 ether, ""));
        assertEq(receiver.balance, 0.7 ether);
        PackedUserOperation memory op = _op(account, 0, "", _transfer(200));
        op.signature = _rootSignature(op, BOB, 1, _configHash(BOB, 1));
        _submit(op);
        assertEq(token.balanceOf(receiver), 200);
        assertEq(_spent(PERMISSION), 0);
    }

    function testHookCannotBeBypassedByOmittingExecutionWrapper() public {
        PackedUserOperation memory op = _op(account, _permissionNonce(PERMISSION, sequence, false), "", _transfer(1));
        op.signature = _permissionSignature(
            POLICIES,
            _one(ALICE, 0, _finalDigest(address(signer), true, _signingHash(op), op.nonce, _configHash(ALICE, 0)))
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSignature("UnauthorizedCallData()")
            )
        );
        _submit(op);
        assertEq(token.balanceOf(address(0xBEEF)), 0);
    }

    function testDirectCallRulesStillRejectUnlistedTargetsAndSelectors() public {
        PackedUserOperation memory op = _op(
            account,
            _permissionNonce(PERMISSION, sequence, false),
            "",
            bytes.concat(
                IAccountExecute.executeUserOp.selector,
                _single(address(token), 0, abi.encodeCall(BudgetToken.mint, (account, 100)))
            )
        );
        op.signature = _permissionSignature(
            POLICIES,
            _one(ALICE, 0, _finalDigest(address(signer), true, _signingHash(op), op.nonce, _configHash(ALICE, 0)))
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(ScopedCallPolicy.InvalidCallData.selector)
            )
        );
        _submit(op);
        assertEq(token.balanceOf(account), 1000);
    }

    function testSelfCallsAndDelegateCallsAreRefusedByHookItself() public {
        vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
        vm.prank(account);
        hook.preCheck(_hookId(PERMISSION), address(0), 0, _single(account, 0, ""));
        vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
        vm.prank(account);
        hook.preCheck(
            _hookId(PERMISSION),
            address(0),
            0,
            abi.encodeWithSelector(
                EXECUTE_SELECTOR, bytes32(uint256(0xff) << 248), abi.encodePacked(address(token), hex"")
            )
        );
    }

    function testFuzzTransfersCannotExceedBudget(uint128 a, uint128 b) public {
        a = uint128(bound(a, 0, 150));
        b = uint128(bound(b, 0, 150));
        _send(_transfer(a));
        _send(_transfer(b));
        uint256 expected = a <= 100 ? a : 0;
        if (b <= 100 - expected) expected += b;
        assertEq(_spent(PERMISSION), expected);
        assertEq(token.balanceOf(address(0xBEEF)), expected);
    }

    /// @dev The holder signs its own operation, fees included, and submits it naming itself
    ///      beneficiary. Its maximum cost is far above the permission's gas budget, so it never
    ///      validates and the account pays nothing.
    function testFeesAboveTheGasBudgetAreRefused() public {
        PackedUserOperation memory op = _signed(_costly(_ownerOp(_single(address(0xBEEF), 0, ""))));
        uint256 before = _accountValue();
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        assertEq(_accountValue(), before);
        assertEq(_gasLeft(PERMISSION), GAS_BUDGET);
    }

    /// @dev The app permission's raw P-256 key is held to its own budget the same way.
    function testAppKeyFeesAreBoundedByItsOwnBudget() public {
        PackedUserOperation memory op = _costly(
            _op(
                account,
                _permissionNonce(APP_PERMISSION, 0, false),
                "",
                bytes.concat(IAccountExecute.executeUserOp.selector, _single(address(0xBEEF), 0, ""))
            )
        );
        op.signature = _permissionSignature(
            POLICIES,
            _one(CAROL, 2, _finalDigest(address(signer), true, _signingHash(op), op.nonce, _configHash(CAROL, 2)))
        );
        uint256 before = _accountValue();
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        assertEq(_accountValue(), before);
        assertEq(_gasLeft(APP_PERMISSION), GAS_BUDGET);
    }

    /// @dev Fees drawn from an existing EntryPoint deposit come off the same budget.
    function testFeesFromAnExistingDepositAreBoundedTheSameWay() public {
        vm.deal(account, 0);
        ENTRY_POINT.depositTo{value: 10 ether}(account);
        PackedUserOperation memory op = _signed(_costly(_ownerOp(_single(address(0xBEEF), 0, ""))));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        assertEq(ENTRY_POINT.balanceOf(account), 10 ether);
        assertEq(_gasLeft(PERMISSION), GAS_BUDGET);
    }

    /// @dev Each operation's maximum cost comes off the budget, so what fees take from the account
    ///      over the permission's life stays within it, however many operations the holder sends.
    function testGasBudgetBoundsWhatTheAccountPaysInFees() public {
        uint256 before = _accountValue();
        PackedUserOperation memory op;
        for (uint256 i = 0; i < 2; i++) {
            op = _signed(_withFees(_ownerOp(_transfer(10)), 1 gwei, 1 gwei));
            _submit(op);
        }
        uint256 charged = 2 * _maxCost(op);
        assertEq(_gasLeft(PERMISSION), GAS_BUDGET - charged);
        assertEq(token.balanceOf(address(0xBEEF)), 20);
        uint256 paid = before - _accountValue();
        assertGt(paid, 0);
        assertLe(paid, charged);

        op = _signed(_withFees(_ownerOp(_transfer(10)), 1 gwei, 1 gwei));
        assertGt(_maxCost(op), _gasLeft(PERMISSION));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        assertEq(before - _accountValue(), paid);
        assertEq(_gasLeft(PERMISSION), GAS_BUDGET - charged);
    }

    /// @dev The budget is written during validation, in storage associated with the account.
    function testGasBudgetStaysInAssociatedStorage() public {
        Vm.DebugStep[] memory steps = _traceValidation(_signed(_withFees(_ownerOp(_transfer(10)), 1 gwei, 1 gwei)));
        Erc7562Trace.Report memory report = Erc7562Trace.inspect(steps, account, address(gas));
        assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
        assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
        assertGt(report.writes, 0);
        report = Erc7562Trace.inspect(steps, account, address(calls));
        assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
        assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
    }

    function _permission(KernelInstall[] memory packages, uint256 start, bytes4 id, uint256 key, uint8 kind)
        private
        view
    {
        Permission[] memory rules = new Permission[](8);
        rules[0] = Permission(CallType.wrap(0), address(token), ERC20.transfer.selector, 0, new ParamRule[](0));
        rules[1] = Permission(CallType.wrap(0), address(token), ERC20.approve.selector, 0, new ParamRule[](0));
        rules[2] = Permission(CallType.wrap(0), address(spender), BudgetSpender.spend.selector, 0, new ParamRule[](0));
        rules[7] = Permission(CallType.wrap(0), PERMIT2, TestPermit2.approve.selector, 0, new ParamRule[](0));
        rules[3] = Permission(CallType.wrap(0), address(0xBEEF), bytes4(0), 1 ether, new ParamRule[](0));
        rules[4] = Permission(CallType.wrap(0), address(token), ERC20.transferFrom.selector, 0, new ParamRule[](0));
        rules[5] =
            Permission(CallType.wrap(0), address(token), BudgetToken.increaseAllowance.selector, 0, new ParamRule[](0));
        rules[6] =
            Permission(CallType.wrap(0), address(token), BudgetToken.decreaseAllowance.selector, 0, new ParamRule[](0));
        packages[start] = _policyInstall(id, address(calls), abi.encode(rules));
        packages[start + 1] = _policyInstall(id, address(gas), abi.encode(GAS_BUDGET, false, address(0), uint48(0)));
        packages[start + 2] = _policyInstall(id, address(deny), "");
        packages[start + 3] = _signerInstall(id, address(signer), _config(key, kind));
        SpendingLimit[] memory limits = new SpendingLimit[](2);
        limits[0] = SpendingLimit(address(token), 100, 1 days);
        limits[1] = SpendingLimit(address(0), 1 ether, 1 days);
        packages[start + 4] = KernelInstall(
            11,
            address(hook),
            bytes.concat(_hookId(id), abi.encode(limits)),
            abi.encodePacked(hex"0102", id, bytes16(0))
        );
    }

    function _hookId(bytes4 id) private pure returns (bytes32) {
        return bytes32(abi.encodePacked(hex"0102", id, bytes16(0)));
    }

    function _transfer(uint256 amount) private view returns (bytes memory) {
        return _single(address(token), 0, abi.encodeCall(ERC20.transfer, (address(0xBEEF), amount)));
    }

    function _approvePermit2() private view returns (bytes memory) {
        return _single(address(token), 0, abi.encodeCall(ERC20.approve, (PERMIT2, type(uint256).max)));
    }

    /// @dev The spender's Permit2 allowance of `amount`, until `expiration`.
    function _allow(uint160 amount, uint48 expiration) private view returns (bytes memory) {
        return _single(
            PERMIT2, 0, abi.encodeCall(TestPermit2.approve, (address(token), address(spender), amount, expiration))
        );
    }

    /// @dev The last second of the current day, the token limit's period.
    function _endOfPeriod() private view returns (uint48) {
        return uint48((block.timestamp / 1 days + 1) * 1 days - 1);
    }

    function _allowed() private view returns (uint160 amount) {
        (amount,,) = TestPermit2(PERMIT2).allowance(account, address(token), address(spender));
    }

    function _expiry() private view returns (uint48 expiration) {
        (, expiration,) = TestPermit2(PERMIT2).allowance(account, address(token), address(spender));
    }

    function _spent(bytes4 permission) private view returns (uint256 spent) {
        (,, spent) = hook.spendingLimit(0, _hookId(permission), account);
    }

    function _send(bytes memory data) private {
        _submit(_signed(_ownerOp(data)));
    }

    function _ownerOp(bytes memory data) private returns (PackedUserOperation memory) {
        return _op(
            account,
            _permissionNonce(PERMISSION, sequence++, false),
            "",
            bytes.concat(IAccountExecute.executeUserOp.selector, data)
        );
    }

    /// @dev The owner allowance's own approval of the whole operation, fees included.
    function _signed(PackedUserOperation memory op) private view returns (PackedUserOperation memory) {
        op.signature = _permissionSignature(
            POLICIES,
            _one(ALICE, 0, _finalDigest(address(signer), true, _signingHash(op), op.nonce, _configHash(ALICE, 0)))
        );
        return op;
    }

    /// @dev Fees of about 9.2 ETH from an account holding 10 ETH.
    function _costly(PackedUserOperation memory op) private pure returns (PackedUserOperation memory) {
        op = _withFees(op, 1000 gwei, 1000 gwei);
        op.accountGasLimits = bytes32(uint256(2_000_000) << 128 | 200_000);
        op.preVerificationGas = 7_000_000;
        return op;
    }

    function _maxCost(PackedUserOperation memory op) private pure returns (uint256) {
        uint256 limits = uint256(op.accountGasLimits);
        return (op.preVerificationGas + (limits >> 128) + uint128(limits)) * uint128(uint256(op.gasFees));
    }

    function _accountValue() private view returns (uint256) {
        return account.balance + ENTRY_POINT.balanceOf(account);
    }

    function _gasLeft(bytes4 permission) private view returns (uint128 allowed) {
        (allowed,,,,,) = gas.gasPolicyConfig(bytes32(permission), account);
    }
}
