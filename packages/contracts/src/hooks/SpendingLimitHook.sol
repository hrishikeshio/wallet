// SPDX-License-Identifier: MIT
// Based on zerodevapp/kernel-7579-plugins at
// 00746ff559ada1c730d0a860287c3f3b0dec31e4:
// https://github.com/zerodevapp/kernel-7579-plugins/blob/00746ff559ada1c730d0a860287c3f3b0dec31e4/hooks/spendlingLimits/src/SpendingLimit.sol
// Changes: upstream's lifetime, account-wide limit on balance
// changes becomes a per-permission, per-period budget on Kernel v4 scoped callbacks. Native
// value is still charged as net balance outflow; ERC-20 transfers are charged from the calls.
// A spender's authority goes only through Permit2: each allowance is charged in full to the
// period it is set in and must expire within it, so a spender's pull, which never reaches the
// account, can't take more in a period than that period's limit. Overlapping checks and
// self/delegate calls are rejected so execution cannot replace the configuration being checked.
// The check in progress lives in transient storage, so one that never completes ends with its
// transaction. Installs, removals and charges emit events.
pragma solidity ^0.8.30;

import {ERC20} from "solady/tokens/ERC20.sol";
import {LibBytes} from "solady/utils/LibBytes.sol";
import {IScopedExecutionHook} from "../interfaces/IERC7579Modules.sol";
import {IERC7579Account} from "../interfaces/IERC7579Account.sol";
import {Execution} from "../kernel-v3/src/types/Structs.sol";
import {ExecLib} from "../kernel-v3/src/utils/ExecLib.sol";
import {SliceAccount} from "src/utils/SliceAccount.sol";

struct SpendingLimit {
    address token;
    uint256 allowance;
    uint48 period;
}

/// @title SpendingLimitHook
/// @author jacopo.eth
/// @notice Limits native net outflow, standard ERC-20 transfers and Permit2 allowances each period.
/// @dev Compose with ScopedCallPolicy, GasPolicy and DenySignaturePolicy. A listed token's ERC-20
///      approval may name Permit2 alone, which moves tokens only under its own allowances or the
///      account's signature; each Permit2 allowance is charged in full and expires by the end of
///      the period it is set in. Call rules must exclude unlisted assets, unintended spender
///      authority and nonstandard token mutation mechanisms. Fee-on-transfer, rebasing and
///      callback tokens are unsupported. Operation gas, EntryPoint prefund and paymaster fees are
///      outside this execution budget: GasPolicy bounds what the permission's operations may cost.
contract SpendingLimitHook is IScopedExecutionHook {
    struct LimitState {
        SpendingLimit limit;
        uint256 window;
        uint256 spent;
    }

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error InvalidConfiguration();
    error InvalidExecution();
    error ActiveExecution();
    error InvalidContext();
    error ExceedsAllowance();

    mapping(bytes32 id => mapping(address account => uint256)) public listLength;
    mapping(uint256 index => mapping(bytes32 id => mapping(address account => LimitState))) public spendingLimit;
    mapping(address account => uint256) private installations;

    event ConfigurationInstalled(bytes32 indexed id, address indexed account, SpendingLimit[] limits);
    event ConfigurationRemoved(bytes32 indexed id, address indexed account);
    /// @notice An execution charged `amount` of `token` to the period `window`, which has now
    ///         spent `spent` of its allowance. Emitted only for nonzero charges: a period's total
    ///         restarts at its first execution, charged or not, so read the period from each event.
    event Spent(
        bytes32 indexed id,
        address indexed account,
        address indexed token,
        uint256 window,
        uint256 amount,
        uint256 spent
    );

    /// @dev Seed of each account's transient slot for the check in progress: the hash of the
    ///      permission id and the context `preCheck` returned, zero between checks.
    bytes32 private constant ACTIVE_CONTEXT_SEED = keccak256("slice.kernel.spending-limit-hook.active-context");

    /// @dev Uniswap's Permit2, at this address on every chain.
    address internal constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;

    /// @dev Permit2's `approve(address token, address spender, uint160 amount, uint48 expiration)`.
    bytes4 internal constant PERMIT2_APPROVE = 0x87517c45;

    function onInstall(bytes calldata data) external payable override {
        if (_activeContext(msg.sender) != 0) revert ActiveExecution();
        bytes32 id = bytes32(data[:32]);
        if (listLength[id][msg.sender] != 0) revert AlreadyInitialized(msg.sender);
        SpendingLimit[] memory limits = abi.decode(data[32:], (SpendingLimit[]));
        if (limits.length == 0) revert InvalidConfiguration();
        for (uint256 i; i < limits.length; i++) {
            if (limits[i].period == 0) revert InvalidConfiguration();
            for (uint256 j; j < i; j++) {
                if (limits[j].token == limits[i].token) revert InvalidConfiguration();
            }
            spendingLimit[i][id][msg.sender].limit = limits[i];
        }
        listLength[id][msg.sender] = limits.length;
        installations[msg.sender]++;
        if (SliceAccount.isProxy(msg.sender)) emit ConfigurationInstalled(id, msg.sender, limits);
    }

    function onUninstall(bytes calldata data) external payable override {
        if (_activeContext(msg.sender) != 0) revert ActiveExecution();
        bytes32 id = bytes32(data[:32]);
        uint256 length = listLength[id][msg.sender];
        if (length == 0) revert NotInitialized(msg.sender);
        for (uint256 i; i < length; i++) {
            delete spendingLimit[i][id][msg.sender];
        }
        delete listLength[id][msg.sender];
        installations[msg.sender]--;
        if (SliceAccount.isProxy(msg.sender)) emit ConfigurationRemoved(id, msg.sender);
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == 11;
    }

    function isInitialized(address account) external view override returns (bool) {
        return installations[account] != 0;
    }

    function preCheck(bytes32 id, address, uint256, bytes calldata data)
        external
        payable
        override
        returns (bytes memory context)
    {
        if (_activeContext(msg.sender) != 0) revert ActiveExecution();
        uint256 length = listLength[id][msg.sender];
        if (length == 0) revert NotInitialized(msg.sender);
        Execution[] memory calls = _calls(data);
        uint256[] memory spending = _spending(id, length, calls);
        for (uint256 i; i < length; i++) {
            if (spendingLimit[i][id][msg.sender].limit.token == address(0)) spending[i] = msg.sender.balance;
        }
        context = abi.encode(spending);
        _setActiveContext(msg.sender, keccak256(abi.encode(id, context)));
    }

    function postCheck(bytes32 id, bytes calldata context) external payable override {
        bytes32 active = _activeContext(msg.sender);
        if (active == 0 || active != keccak256(abi.encode(id, context))) revert InvalidContext();
        uint256[] memory spending = abi.decode(context, (uint256[]));
        uint256 length = listLength[id][msg.sender];
        bool logged = SliceAccount.isProxy(msg.sender);
        for (uint256 i; i < length; i++) {
            LimitState storage state = spendingLimit[i][id][msg.sender];
            uint256 used = spending[i];
            if (state.limit.token == address(0)) used = used > msg.sender.balance ? used - msg.sender.balance : 0;
            uint256 window = block.timestamp / state.limit.period;
            if (state.window != window) {
                state.window = window;
                state.spent = 0;
            }
            if (used > state.limit.allowance - state.spent) revert ExceedsAllowance();
            if (used != 0) {
                state.spent += used;
                if (logged) emit Spent(id, msg.sender, state.limit.token, window, used, state.spent);
            }
        }
        _setActiveContext(msg.sender, 0);
    }

    function _activeContext(address account) private view returns (bytes32 context) {
        bytes32 slot = _activeContextSlot(account);
        assembly ("memory-safe") {
            context := tload(slot)
        }
    }

    function _setActiveContext(address account, bytes32 context) private {
        bytes32 slot = _activeContextSlot(account);
        assembly ("memory-safe") {
            tstore(slot, context)
        }
    }

    function _activeContextSlot(address account) private pure returns (bytes32) {
        return keccak256(abi.encode(account, ACTIVE_CONTEXT_SEED));
    }

    function _calls(bytes calldata data) private view returns (Execution[] memory calls) {
        if (bytes4(data[:4]) != IERC7579Account.execute.selector) revert InvalidExecution();
        bytes32 mode = bytes32(data[4:36]);
        bytes calldata executionData = LibBytes.bytesInCalldata(data[4:], 32);
        if (mode == bytes32(0)) {
            (address target, uint256 value, bytes calldata callData) = ExecLib.decodeSingle(executionData);
            calls = new Execution[](1);
            calls[0] = Execution(target, value, callData);
        } else if (mode == bytes32(uint256(1) << 248)) {
            calls = abi.decode(executionData, (Execution[]));
        } else {
            revert InvalidExecution();
        }
        for (uint256 i; i < calls.length; i++) {
            if (calls[i].target == msg.sender || calls[i].target == address(this)) revert InvalidExecution();
        }
    }

    function _spending(bytes32 id, uint256 length, Execution[] memory calls)
        private
        view
        returns (uint256[] memory spending)
    {
        spending = new uint256[](length);
        for (uint256 i; i < calls.length; i++) {
            bytes memory data = calls[i].callData;
            if (calls[i].target == PERMIT2) {
                _chargePermit2Allowance(id, length, data, spending);
                continue;
            }
            uint256 index = _limitIndex(id, length, calls[i].target);
            if (index == length || calls[i].target == address(0)) continue;
            bytes4 selector = bytes4(data);
            if (selector == ERC20.transfer.selector) {
                if (data.length != 68) revert InvalidExecution();
                (address to, uint256 amount) = abi.decode(LibBytes.slice(data, 4), (address, uint256));
                if (to != msg.sender) spending[index] += amount;
            } else if (selector == ERC20.transferFrom.selector) {
                if (data.length != 100) revert InvalidExecution();
                (address from, address to, uint256 amount) =
                    abi.decode(LibBytes.slice(data, 4), (address, address, uint256));
                if (from == msg.sender && to != msg.sender) spending[index] += amount;
            } else {
                if (selector != ERC20.approve.selector || data.length != 68) revert InvalidExecution();
                (address spender,) = abi.decode(LibBytes.slice(data, 4), (address, uint256));
                // Permit2 moves the token only under its own allowances, charged below, or the
                // account's signature: approving it grants nothing on its own.
                if (spender != PERMIT2) revert InvalidExecution();
            }
        }
    }

    /// @dev Charges a Permit2 allowance on a listed token in full to the current period and
    ///      requires it to expire within that period: what a spender can take in a period is
    ///      at most what the period granted. An unlisted token is unlimited.
    function _chargePermit2Allowance(bytes32 id, uint256 length, bytes memory data, uint256[] memory spending)
        private
        view
    {
        if (bytes4(data) != PERMIT2_APPROVE || data.length != 132) revert InvalidExecution();
        (address token, address spender, uint160 amount, uint48 expiration) =
            abi.decode(LibBytes.slice(data, 4), (address, address, uint160, uint48));
        uint256 index = _limitIndex(id, length, token);
        if (index == length) return;
        // The account can transfer directly; allowing itself only aliases that authority.
        if (spender == msg.sender) revert InvalidExecution();
        // Permit2 never lowers an allowance of the largest uint160 as its spender pulls.
        if (amount == type(uint160).max) revert InvalidExecution();
        uint256 period = spendingLimit[index][id][msg.sender].limit.period;
        // Permit2 reads an expiration of zero as this block's timestamp.
        if (expiration > (block.timestamp / period + 1) * period - 1) revert InvalidExecution();
        spending[index] += amount;
    }

    function _limitIndex(bytes32 id, uint256 length, address token) private view returns (uint256 index) {
        while (index < length && spendingLimit[index][id][msg.sender].limit.token != token) {
            index++;
        }
    }
}
