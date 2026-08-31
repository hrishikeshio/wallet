// SPDX-License-Identifier: MIT
//
// Vendored from zerodevapp/kernel at commit
// f2a84a332ec5a722e7e95a0d64601905c3c87fe9:
// https://github.com/zerodevapp/kernel/blob/f2a84a332ec5a722e7e95a0d64601905c3c87fe9/src/types/Constants.sol
// Source modification below this header:
// - Retained only constants used by Slice's Kernel v4 modules.
// - Added the validator module ID and ERC-1271 success selector for Slice's
//   origin-bound WebAuthn root validator.
pragma solidity ^0.8.0;

bytes4 constant ERC1271_MAGICVALUE = 0x1626ba7e;
bytes4 constant ERC1271_INVALID = 0xffffffff;
uint256 constant MODULE_TYPE_VALIDATOR = 1;
uint256 constant SIG_VALIDATION_FAILED_UINT = 1;
uint256 constant SIG_VALIDATION_SUCCESS_UINT = 0;
