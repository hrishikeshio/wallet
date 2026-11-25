// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {ERC20} from "solady/tokens/ERC20.sol";

/// @dev Permit2's allowance rules, as tests need them: `approve` sets an owner's allowance for a
///      token and spender with an expiry (zero meaning this block), and `transferFrom` takes from
///      it, refusing once it expired and lowering it unless it is the largest uint160. Follows
///      https://github.com/Uniswap/permit2/blob/main/src/AllowanceTransfer.sol.
contract TestPermit2 {
    address internal constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;

    struct PackedAllowance {
        uint160 amount;
        uint48 expiration;
        uint48 nonce;
    }

    error AllowanceExpired(uint256 deadline);
    error InsufficientAllowance(uint256 amount);

    mapping(address owner => mapping(address token => mapping(address spender => PackedAllowance))) public allowance;

    /// @dev Puts this contract's code at Permit2's address.
    function etch(Vm vm) external {
        vm.etch(PERMIT2, address(this).code);
    }

    function approve(address token, address spender, uint160 amount, uint48 expiration) external {
        PackedAllowance storage allowed = allowance[msg.sender][token][spender];
        allowed.amount = amount;
        allowed.expiration = expiration == 0 ? uint48(block.timestamp) : expiration;
    }

    function transferFrom(address from, address to, uint160 amount, address token) external {
        PackedAllowance storage allowed = allowance[from][token][msg.sender];
        if (block.timestamp > allowed.expiration) revert AllowanceExpired(allowed.expiration);
        if (allowed.amount != type(uint160).max) {
            if (amount > allowed.amount) revert InsufficientAllowance(allowed.amount);
            allowed.amount -= amount;
        }
        ERC20(token).transferFrom(from, to, amount);
    }
}
