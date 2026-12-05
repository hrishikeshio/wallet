// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";

/// @title LeanSphincsVerifier
/// @author jacopo.eth
/// @notice Verifies leanSPHINCS signatures (ERC-7913), at one address on every chain. It holds no state, has no owner
///         and reads nothing but its input.
/// @dev leanSPHINCS as ethereum/EthLib `EthLib/Cryptography/Sphincs` specifies it at c4474ed4, the parameter set that
///      EIP-8504 and EIP-8141 name, whose specification and test vectors leanEthereum/leanVM now keeps
///      (`formal/Statement/LeanSphincs.lean`, `crates/lean_sphincs`): a key is `PK.seed(16) ‖ PK.root(16)`, a
///      signature 7,740 bytes of a 32-byte message, and the hash Keccak-256. Another parameter set is another contract.
///      A key or signature of another length is refused, not reverted on.
///      A hash is the first 16 bytes of `keccak256(PK.seed ‖ ADRS ‖ payload)`, kept left-aligned in a word whose other
///      bytes are never read. An address is `layer(4) ‖ tree(12) ‖ type(4) ‖ key pair(4) ‖ word2(4) ‖ word3(4)`.
///      Signature parts are read at their calldata offset, after the length is checked; a word read at a part's
///      end may run past the signature, and only its first 16 bytes are used.
contract LeanSphincsVerifier is IERC7913SignatureVerifier {
    uint256 private constant SIGNATURE_LENGTH = 7740;
    uint256 internal constant FORS_TREES = 24;
    uint256 internal constant FORS_HEIGHT = 10;
    uint256 internal constant CHAINS = 64;
    uint256 private constant TARGET_SUM = 128;

    uint256 internal constant WOTS_PK = 1 << 96;
    uint256 private constant TREE = 2 << 96;
    uint256 internal constant FORS_TREE = 3 << 96;
    uint256 internal constant FORS_ROOTS = 4 << 96;
    uint256 private constant WOTS_ENC = 7 << 96;

    /// @dev The first two-bit digit of each nibble, and the first nibble of each byte, of a 128-bit word.
    uint256 private constant EVEN_DIGITS = 0x33333333333333333333333333333333;
    uint256 private constant EVEN_NIBBLES = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;

    /// @inheritdoc IERC7913SignatureVerifier
    /// @param key `PK.seed(16) ‖ PK.root(16)`.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external pure returns (bytes4) {
        return key.length == 32 && signature.length == SIGNATURE_LENGTH && _verify(bytes32(key), hash, signature)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }

    function _verify(bytes32 publicKey, bytes32 message, bytes calldata signature)
        internal
        pure
        virtual
        returns (bool)
    {
        unchecked {
            bytes32 seed = bytes32(bytes16(publicKey));
            bytes32 low = keccak256(abi.encodePacked(signature[:16], publicKey, message, uint32(0)));
            bytes32 high = keccak256(abi.encodePacked(signature[:16], publicKey, message, uint32(1)));
            // The digest's bytes 30 to 32 name the bottom tree (18 bits), byte 33 its leaf.
            uint256 tree = ((uint256(low) & 0xffff) << 8 | uint256(high) >> 248) & 0x3ffff;
            uint256 leaf = uint8(high[1]);
            uint256 offset;
            assembly {
                offset := signature.offset
            }

            bytes32 signed = _forsKey(seed, tree << 128 | leaf << 64, uint256(low), offset + 16);
            bool valid;
            (valid, signed) = _layer(seed, tree << 128, leaf, 8, signed, offset + 4240);
            if (!valid) return false;
            (valid, signed) = _layer(seed, 1 << 224 | tree >> 8 << 128, tree & 0xff, 8, signed, offset + 5396);
            if (!valid) return false;
            (valid, signed) = _layer(seed, 2 << 224, tree >> 8, 10, signed, offset + 6552);
            return valid && bytes16(signed) == bytes16(uint128(uint256(publicKey)));
        }
    }

    /// @dev `adrs` holds the instance's tree and key pair. An opening is `secret(16) ‖ path(160)`.
    function _forsKey(bytes32 seed, uint256 adrs, uint256 digest, uint256 offset)
        internal
        pure
        virtual
        returns (bytes32)
    {
        unchecked {
            uint256 roots = _list(FORS_TREES);
            for (uint256 k = 0; k < FORS_TREES; k++) {
                uint256 index = k << FORS_HEIGHT | (digest >> (246 - 10 * k)) & 0x3ff;
                bytes32 node = _f(seed, adrs | FORS_TREE | index, offset);
                _put(roots, k, _climb(seed, adrs | FORS_TREE, node, index, FORS_HEIGHT, offset + 16));
                offset += 176;
            }
            return _hashList(seed, adrs | FORS_ROOTS, roots, FORS_TREES);
        }
    }

    /// @dev The root of the tree that a layer's signature (`counter(4) ‖ 64 chain values ‖ path`) of `signed` leads to.
    ///      `prefix` holds the layer and the tree.
    function _layer(bytes32 seed, uint256 prefix, uint256 leaf, uint256 height, bytes32 signed, uint256 offset)
        internal
        pure
        returns (bool valid, bytes32 node)
    {
        unchecked {
            uint256 adrs = prefix | leaf << 64;
            uint256 digits = _encoding(seed, adrs | WOTS_ENC, signed, offset);
            // The digits' sum: each two digits added into their nibble, each two nibbles into their byte, at most 12,
            // and the bytes summed by the remainder by 255, as 256 leaves 1 and their sum is at most 192.
            uint256 pairs = (digits & EVEN_DIGITS) + ((digits >> 2) & EVEN_DIGITS);
            uint256 sums = (pairs + (pairs >> 4)) & EVEN_NIBBLES;
            if (sums % 255 != TARGET_SUM) return (false, 0);

            node = _wotsLeaf(seed, adrs, digits, offset + 4);
            return (true, _climb(seed, prefix | TREE, node, leaf, height, offset + 4 + CHAINS * 16));
        }
    }

    /// @dev The leaf of a one-time key whose chain values at `offset` sign `digits`: each of the 64 chains walked from
    ///      its digit's position to its end, in one loop with no call per chain, and its end put in the list.
    function _wotsLeaf(bytes32 seed, uint256 adrs, uint256 digits, uint256 offset)
        internal
        pure
        virtual
        returns (bytes32)
    {
        uint256 ends = _list(CHAINS);
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                let chain := or(adrs, shl(32, i))
                let value := calldataload(add(offset, mul(i, 16)))
                for { let step := and(shr(sub(126, mul(i, 2)), digits), 3) } lt(step, 3) { step := add(step, 1) } {
                    mstore(add(m, 16), or(chain, step))
                    mstore(add(m, 48), value)
                    value := keccak256(m, 64)
                }
                // `_put`: each end covers the half word the next one starts at.
                mstore(add(add(ends, 48), mul(i, 16)), value)
            }
        }
        return _hashList(seed, adrs | WOTS_PK, ends, CHAINS);
    }

    /// @dev The 64 two-bit digits a one-time key signs for `message` with the counter at `offset`.
    function _encoding(bytes32 seed, uint256 adrs, bytes32 message, uint256 offset)
        private
        pure
        returns (uint256 digits)
    {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            mstore(add(m, 16), adrs)
            mstore(add(m, 48), message)
            mstore(add(m, 64), calldataload(offset))
            digits := shr(128, keccak256(m, 68))
        }
    }

    /// @dev From `node`, number `index` at height 0, up `height` levels of the path at `offset`.
    function _climb(bytes32 seed, uint256 adrs, bytes32 node, uint256 index, uint256 height, uint256 offset)
        internal
        pure
        virtual
        returns (bytes32 root)
    {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            root := node
            for { let z := 1 } iszero(gt(z, height)) { z := add(z, 1) } {
                let right := and(index, 1)
                index := shr(1, index)
                mstore(add(m, 16), or(adrs, or(shl(32, z), index)))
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
                offset := add(offset, 16)
            }
        }
    }

    /// @dev `F` of the 16 bytes at `offset`.
    function _f(bytes32 seed, uint256 adrs, uint256 offset) internal pure returns (bytes32 result) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            mstore(add(m, 16), adrs)
            mstore(add(m, 48), calldataload(offset))
            result := keccak256(m, 64)
        }
    }

    /// @dev Memory for a seed, an address and `count` hashes.
    function _list(uint256 count) internal pure returns (uint256 list) {
        assembly ("memory-safe") {
            list := mload(0x40)
            mstore(0x40, add(list, add(96, mul(count, 16))))
        }
    }

    /// @dev Writes hash `i` of `list`, in ascending `i`: each write covers the half word the next one starts at.
    function _put(uint256 list, uint256 i, bytes32 value) private pure {
        assembly ("memory-safe") {
            mstore(add(add(list, 48), mul(i, 16)), value)
        }
    }

    function _hashList(bytes32 seed, uint256 adrs, uint256 list, uint256 count) internal pure returns (bytes32 result) {
        assembly ("memory-safe") {
            mstore(list, or(seed, shr(128, adrs)))
            // The address's second half, over bytes 32 to 47: the first hash is kept.
            mstore(add(list, 32), or(shl(128, adrs), shr(128, mload(add(list, 48)))))
            result := keccak256(list, add(48, mul(count, 16)))
        }
    }
}
