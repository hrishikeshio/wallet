// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {LibClone} from "solady/utils/LibClone.sol";

/// @title SliceAccount
/// @author jacopo.eth
/// @notice Whether a module logs what an account installs, removes or does, for Slice's indexer.
///         Every wallet account is a Kernel v4 account behind Solady's ERC-1967 proxy, which
///         KernelFactory creates before it initializes the account, so the account has that code
///         whenever a module is called for it, at creation included. Anything else calling a module
///         (a key, any other contract) changes only its own state there, and logs nothing.
/// @dev The proxy keeps its implementation in storage, so its code is the same for every account on
///      every chain. Slice's indexer reads each account's implementation itself, once.
library SliceAccount {
    function isProxy(address account) internal view returns (bool) {
        return account.codehash == LibClone.ERC1967_CODE_HASH;
    }
}
