// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "solady/tokens/ERC20.sol";
import {SpendingLimitHook, SpendingLimit} from "../../src/hooks/SpendingLimitHook.sol";
import {IERC7579Account} from "../../src/interfaces/IERC7579Account.sol";
import {WalletAccountCode} from "../utils/WalletAccountCode.sol";

/// @dev Calls the hook as an account does. `check` runs a whole check in one call, and `overlapping`
///      makes several, so they share a transaction's transient storage; it reports each one's error
///      selector (zero on success).
contract HookDriver {
    SpendingLimitHook private immutable hook;

    constructor(SpendingLimitHook hook_) {
        hook = hook_;
    }

    function install(bytes calldata data) external {
        hook.onInstall(data);
    }

    function uninstall(bytes calldata data) external {
        hook.onUninstall(data);
    }

    function preCheck(bytes32 id, bytes calldata data) external returns (bytes memory) {
        return hook.preCheck(id, address(0), 0, data);
    }

    function check(bytes32 id, bytes calldata data) external {
        hook.postCheck(id, hook.preCheck(id, address(0), 0, data));
    }

    function overlapping(bytes32 id, bytes32 otherId, bytes calldata data) external returns (bytes4[5] memory errors) {
        bytes memory context = hook.preCheck(id, address(0), 0, data);
        errors[0] = _error(abi.encodeCall(hook.preCheck, (otherId, address(0), 0, data)));
        errors[1] = _error(abi.encodeCall(hook.postCheck, (id, bytes.concat(context, hex"00"))));
        errors[2] = _error(abi.encodeCall(hook.onUninstall, (bytes.concat(id))));
        errors[3] = _error(abi.encodeCall(hook.postCheck, (id, context)));
        errors[4] = _error(abi.encodeCall(hook.postCheck, (id, context)));
    }

    function _error(bytes memory call) private returns (bytes4) {
        (bool success, bytes memory result) = address(hook).call(call);
        return success ? bytes4(0) : bytes4(result);
    }
}

/// @dev SpendingLimitHook called directly, by HookDriver or a wallet account. The token is only an
///      address: the hook charges the transfers it parses, and nothing executes them. The Kernel
///      compositions are in SpendingLimitHookKernel.t.sol.
contract SpendingLimitHookTest is Test {
    bytes32 private constant ID = bytes32(bytes4(0xa1100001));
    bytes32 private constant OTHER_ID = bytes32(bytes4(0xa1100002));
    address private constant TOKEN = address(0x70C3);
    address private constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;
    SpendingLimitHook private hook;

    function setUp() public {
        hook = new SpendingLimitHook();
    }

    function testInstallAndRemovalEmitTheConfiguration() public {
        address wallet = WalletAccountCode.give(makeAddr("wallet"));
        SpendingLimit[] memory limits = new SpendingLimit[](1);
        limits[0] = SpendingLimit(TOKEN, 100, 1 days);
        vm.expectEmit(address(hook));
        emit SpendingLimitHook.ConfigurationInstalled(ID, wallet, limits);
        vm.prank(wallet);
        hook.onInstall(bytes.concat(ID, abi.encode(limits)));
        vm.expectEmit(address(hook));
        emit SpendingLimitHook.ConfigurationRemoved(ID, wallet);
        vm.prank(wallet);
        hook.onUninstall(bytes.concat(ID));
    }

    /// @dev A contract that isn't a wallet account installs, charges and removes limits for itself,
    ///      unlogged.
    function testOnlyWalletAccountsLog() public {
        HookDriver driver = new HookDriver(hook);
        SpendingLimit[] memory limits = new SpendingLimit[](1);
        limits[0] = SpendingLimit(TOKEN, 100, 1 days);
        vm.recordLogs();
        driver.install(bytes.concat(ID, abi.encode(limits)));
        driver.check(ID, _transfer(1));
        (,, uint256 spent) = hook.spendingLimit(0, ID, address(driver));
        assertEq(spent, 1);
        driver.uninstall(bytes.concat(ID));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function testInstallRefusesInvalidLimitsAndALiveId() public {
        HookDriver driver = new HookDriver(hook);
        SpendingLimit[] memory limits = new SpendingLimit[](0);
        vm.expectRevert(SpendingLimitHook.InvalidConfiguration.selector);
        driver.install(bytes.concat(ID, abi.encode(limits)));
        limits = new SpendingLimit[](1);
        limits[0] = SpendingLimit(TOKEN, 100, 0);
        vm.expectRevert(SpendingLimitHook.InvalidConfiguration.selector);
        driver.install(bytes.concat(ID, abi.encode(limits)));
        limits = new SpendingLimit[](2);
        limits[0] = SpendingLimit(TOKEN, 100, 1 days);
        limits[1] = SpendingLimit(TOKEN, 50, 2 days);
        vm.expectRevert(SpendingLimitHook.InvalidConfiguration.selector);
        driver.install(bytes.concat(ID, abi.encode(limits)));

        vm.expectRevert(abi.encodeWithSelector(SpendingLimitHook.NotInitialized.selector, address(driver)));
        driver.uninstall(bytes.concat(ID));
        vm.expectRevert(abi.encodeWithSelector(SpendingLimitHook.NotInitialized.selector, address(driver)));
        driver.preCheck(ID, _transfer(1));

        limits = new SpendingLimit[](1);
        limits[0] = SpendingLimit(TOKEN, 100, 1 days);
        driver.install(bytes.concat(ID, abi.encode(limits)));
        vm.expectRevert(abi.encodeWithSelector(SpendingLimitHook.AlreadyInitialized.selector, address(driver)));
        driver.install(bytes.concat(ID, abi.encode(limits)));
    }

    function testAChargeOverTheAllowanceIsRefused() public {
        HookDriver driver = _driver();
        driver.check(ID, _transfer(100));
        vm.expectRevert(SpendingLimitHook.ExceedsAllowance.selector);
        driver.check(ID, _transfer(1));
    }

    /// @dev Within one transaction, a check in progress refuses a second check, a changed context
    ///      and an uninstall, and its own context closes it once.
    function testContextCannotBeReusedOrChangedAndNestedChecksFail() public {
        HookDriver driver = _driver();
        bytes4[5] memory errors = driver.overlapping(ID, OTHER_ID, _transfer(1));
        assertEq(errors[0], SpendingLimitHook.ActiveExecution.selector);
        assertEq(errors[1], SpendingLimitHook.InvalidContext.selector);
        assertEq(errors[2], SpendingLimitHook.ActiveExecution.selector);
        assertEq(errors[3], bytes4(0));
        assertEq(errors[4], SpendingLimitHook.InvalidContext.selector);
    }

    /// @dev A check opened and never closed ends with its transaction, so the account's next one
    ///      checks and uninstalls as before. Forge runs each of a test's calls as its own
    ///      transaction for transient storage.
    function testAnIncompleteCheckEndsWithItsTransaction() public {
        HookDriver driver = _driver();
        driver.preCheck(ID, _transfer(1));
        driver.preCheck(ID, _transfer(1));
        driver.uninstall(bytes.concat(ID));
        assertFalse(hook.isInitialized(address(driver)));
    }

    /// @dev An account of its own for the hook, with a token limit of 100 and a native one.
    /// @dev Permit2 reads the largest uint160 as an allowance no pull lowers: the hook refuses it
    ///      for a limited token, however large the limit, and charges the next smaller amount as any.
    function testPermit2sUnlimitedAllowanceIsRefusedForALimitedToken() public {
        HookDriver driver = new HookDriver(hook);
        SpendingLimit[] memory limits = new SpendingLimit[](1);
        limits[0] = SpendingLimit(TOKEN, type(uint256).max, 1 days);
        driver.install(bytes.concat(ID, abi.encode(limits)));
        uint48 end = uint48((block.timestamp / 1 days + 1) * 1 days - 1);
        vm.expectRevert(SpendingLimitHook.InvalidExecution.selector);
        driver.preCheck(ID, _permit2Allowance(type(uint160).max, end));
        driver.check(ID, _permit2Allowance(type(uint160).max - 1, end));
        (,, uint256 spent) = hook.spendingLimit(0, ID, address(driver));
        assertEq(spent, type(uint160).max - 1);
    }

    function _driver() private returns (HookDriver driver) {
        driver = new HookDriver(hook);
        SpendingLimit[] memory limits = new SpendingLimit[](2);
        limits[0] = SpendingLimit(TOKEN, 100, 1 days);
        limits[1] = SpendingLimit(address(0), 1 ether, 1 days);
        driver.install(bytes.concat(ID, abi.encode(limits)));
    }

    /// @dev Permit2's `approve(token, spender, amount, expiration)` of TOKEN, as the account's one call.
    function _permit2Allowance(uint160 amount, uint48 expiration) private pure returns (bytes memory) {
        return abi.encodeCall(
            IERC7579Account.execute,
            (
                bytes32(0),
                abi.encodePacked(
                    PERMIT2,
                    uint256(0),
                    abi.encodeWithSelector(bytes4(0x87517c45), TOKEN, address(0xBEEF), amount, expiration)
                )
            )
        );
    }

    function _transfer(uint256 amount) private pure returns (bytes memory) {
        return abi.encodeCall(
            IERC7579Account.execute,
            (bytes32(0), abi.encodePacked(TOKEN, uint256(0), abi.encodeCall(ERC20.transfer, (address(0xBEEF), amount))))
        );
    }
}
