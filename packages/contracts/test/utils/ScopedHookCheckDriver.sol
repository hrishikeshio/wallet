// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IScopedExecutionHook} from "../../src/interfaces/IERC7579Modules.sol";

/// @dev Kernel v4's part in a scoped execution hook's check, for the indexer's tests on a local chain that runs no
///      Kernel. Its code goes at the Kernel implementation a wallet account's proxy delegates to, and the account then
///      runs the hook's `preCheck` and `postCheck` in one transaction, as Kernel runs them around an execution: the
///      check in progress lives in transient storage, so the two can't be separate transactions.
contract ScopedHookCheckDriver {
    /// @notice As Kernel, in the account: the hook's check of the execution `data` under the scoped hook `id`.
    function check(IScopedExecutionHook hook, bytes32 id, bytes calldata data) external {
        hook.postCheck(id, hook.preCheck(id, address(0), 0, data));
    }
}
