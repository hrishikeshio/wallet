// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {LeanSphincsVerifier} from "./LeanSphincsVerifier.sol";

/// @title LeanSphincsVerifierV2
/// @author Hrishikesh Huilgolkar (@hrishikeshio)
/// @notice Verifies the same leanSPHINCS signatures as LeanSphincsVerifier with specialized WOTS and Merkle loops.
/// @dev Derived from jacopo.eth's LeanSphincsVerifier.
contract LeanSphincsVerifierV2 is LeanSphincsVerifier {
    /// @dev The leaf of a one-time key whose chain values at `offset` sign `digits`: each of the 64 chains walked from
    ///      its digit's position to its end, in one loop with no call per chain, and its end put in the list.
    function _wotsLeaf(bytes32 seed, uint256 adrs, uint256 digits, uint256 offset)
        internal
        pure
        override
        returns (bytes32)
    {
        uint256 ends = _list(CHAINS);
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            // Read digits from the high end and advance the calldata, chain index and output together.
            digits := shl(128, digits)
            // The caller leaves the chain index (address bits 32 through 63) at zero.
            let chain := adrs
            let first := add(ends, 48)
            let limit := add(first, mul(CHAINS, 16))
            for { let out := first } lt(out, limit) { out := add(out, 16) } {
                let value := calldataload(offset)
                let digit := shr(254, digits)
                // A chain takes the steps from its digit through step 2, in ascending order.
                if lt(digit, 3) {
                    if lt(digit, 2) {
                        if iszero(digit) {
                            mstore(add(m, 16), chain)
                            mstore(add(m, 48), value)
                            value := keccak256(m, 64)
                        }
                        mstore(add(m, 16), or(chain, 1))
                        mstore(add(m, 48), value)
                        value := keccak256(m, 64)
                    }
                    mstore(add(m, 16), or(chain, 2))
                    mstore(add(m, 48), value)
                    value := keccak256(m, 64)
                }
                // `_put`: each end covers the half word the next one starts at.
                mstore(out, value)
                offset := add(offset, 16)
                chain := add(chain, shl(32, 1))
                digits := shl(2, digits)
            }
        }
        return _hashList(seed, adrs | WOTS_PK, ends, CHAINS);
    }

    /// @dev From `node`, number `index` at height 0, up `height` levels of the path at `offset`.
    ///      The verifier calls this only at heights 8 and 10. Each iteration uses two successive siblings.
    function _climb(bytes32 seed, uint256 adrs, bytes32 node, uint256 index, uint256 height, uint256 offset)
        internal
        pure
        override
        returns (bytes32 root)
    {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            root := node
            let limit := add(offset, shl(4, height))
            // Start at height zero. Increment the address separately for each parent.
            for {} lt(offset, limit) { offset := add(offset, 32) } {
                {
                    adrs := add(adrs, shl(32, 1))
                    let right := and(index, 1)
                    index := shr(1, index)
                    mstore(add(m, 16), or(adrs, index))
                    // Written in order: the second write covers the first one's unused half.
                    switch right
                    case 0 {
                        mstore(add(m, 48), root)
                        mstore(add(m, 64), calldataload(offset))
                    }
                    default {
                        mstore(add(m, 48), calldataload(offset))
                        mstore(add(m, 64), root)
                    }
                    root := keccak256(m, 80)
                }
                {
                    adrs := add(adrs, shl(32, 1))
                    let right := and(index, 1)
                    index := shr(1, index)
                    mstore(add(m, 16), or(adrs, index))
                    // Written in order: the second write covers the first one's unused half.
                    switch right
                    case 0 {
                        mstore(add(m, 48), root)
                        mstore(add(m, 64), calldataload(add(offset, 16)))
                    }
                    default {
                        mstore(add(m, 48), calldataload(add(offset, 16)))
                        mstore(add(m, 64), root)
                    }
                    root := keccak256(m, 80)
                }
            }
        }
    }
}
