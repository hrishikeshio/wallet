// Vendored from zerodevapp/kernel at commit
// 379417c7d4932537ec0781fe83d97239244bd11a (release/v3.1):
// https://github.com/zerodevapp/kernel/blob/379417c7d4932537ec0781fe83d97239244bd11a/src/types/Structs.sol
// No source modifications below this header.

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

struct Execution {
    address target;
    uint256 value;
    bytes callData;
}
