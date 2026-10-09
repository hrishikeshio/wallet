// Vendored from zerodevapp/kernel-7579-plugins at commit
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61):
// https://github.com/zerodevapp/kernel-7579-plugins/blob/a868ce8b83ec7022bed7e959453a17a12b2d4c4d/src/types/Types.sol
// No source modifications below this header.

type ValidAfter is uint48;

type ValidUntil is uint48;

function packValidationData(ValidAfter validAfter, ValidUntil validUntil) pure returns (uint256) {
    return uint256(ValidAfter.unwrap(validAfter)) << 208 | uint256(ValidUntil.unwrap(validUntil)) << 160;
}
