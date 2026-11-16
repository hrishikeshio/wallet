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
    }

    /// @dev The charge is upstream's: every gas field the operation may use, paymaster's included,
    ///      at its maximum fee, which is what EntryPoint may take from the account.
    function testEachOperationIsChargedItsMaximumCost() public {
        _install(ACCOUNT, ID, 1 ether, false, address(0));
        PackedUserOperation memory op = _op(1 gwei, _paymaster(SPONSOR, 40_000, 30_000));
        uint256 cost = (100_000 + 300_000 + 200_000 + 40_000 + 30_000) * 1 gwei;
        assertEq(_check(ACCOUNT, ID, op), SUCCESS);
        assertEq(_allowed(ACCOUNT, ID), 1 ether - cost);
        assertEq(_check(ACCOUNT, ID, _op(2 gwei, "")), SUCCESS);
        assertEq(_allowed(ACCOUNT, ID), 1 ether - cost - 600_000 * 2 gwei);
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

    /// @dev Like CallPolicy and ScopedCallPolicy, an id is installed once: a removed permission's
    ///      budget can't come back under the same id.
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
        emit GasPolicy.ConfigurationInstalled(ID, wallet, 1 ether, true, SPONSOR);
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
        policy.onInstall(bytes.concat(id, abi.encode(allowed, enforcePaymaster, paymaster)));
    }

    function _check(address account, bytes32 id, PackedUserOperation memory op) private returns (uint256) {
        vm.prank(account);
        return policy.checkUserOpPolicy(id, op);
    }

    function _allowed(address account, bytes32 id) private view returns (uint128 allowed) {
        (allowed,,) = policy.gasPolicyConfig(id, account);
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
