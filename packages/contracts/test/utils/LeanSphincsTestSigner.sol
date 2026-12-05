// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @dev A leanSPHINCS key and its signatures, for tests alone: written from ethereum/EthLib
///      `EthLib/Cryptography/Sphincs` at 4021f2d4 and checked against its known answer. A signature takes about half
///      a million hashes. A hash is left-aligned in a word whose other bytes are zero.
contract LeanSphincsTestSigner {
    uint256 private constant WOTS_HASH = 0;
    uint256 private constant WOTS_PK = 1 << 96;
    uint256 private constant TREE = 2 << 96;
    uint256 private constant FORS_TREE = 3 << 96;
    uint256 private constant FORS_ROOTS = 4 << 96;
    uint256 private constant WOTS_PRF = 5 << 96;
    uint256 private constant FORS_PRF = 6 << 96;
    uint256 private constant WOTS_ENC = 7 << 96;
    bytes32 private constant HIGH = bytes32(type(uint256).max << 128);

    bytes32 public immutable SECRET;
    bytes32 private immutable SEED;
    bytes32 private immutable PRF;
    /// @dev The top tree's nodes, 1024 leaves first, as `_merkle` lays them out.
    bytes32[] private topTree;

    constructor(bytes32 secret) {
        SECRET = secret;
        SEED = keccak256(abi.encodePacked("leanSPHINCS", secret, uint8(0))) & HIGH;
        PRF = keccak256(abi.encodePacked("leanSPHINCS", secret, uint8(1)));
        topTree = _tree(SEED, secret, 2 << 224, 10);
    }

    function publicKey() public view returns (bytes32) {
        return SEED | topTree[2046] >> 128;
    }

    function sign(bytes32 message) external view returns (bytes memory) {
        bytes32 key = publicKey();
        bytes32 randomizer =
            keccak256(abi.encodePacked(PRF, bytes16(SEED), uint8(0), uint8(11), "leanSPHINCS", message)) & HIGH;
        bytes32 low = keccak256(abi.encodePacked(bytes16(randomizer), key, message, uint32(0)));
        bytes32 high = keccak256(abi.encodePacked(bytes16(randomizer), key, message, uint32(1)));
        uint256 tree = ((uint256(low) & 0xffff) << 8 | uint256(high) >> 248) & 0x3ffff;
        uint256 leaf = uint8(high[1]);

        (bytes memory signature, bytes32 signed) = _fors(tree << 128 | leaf << 64, uint256(low));
        signature = bytes.concat(bytes16(randomizer), signature);
        bytes memory part;
        (part, signed) = _layer(tree << 128, leaf, 8, signed);
        signature = bytes.concat(signature, part);
        (part, signed) = _layer(1 << 224 | tree >> 8 << 128, tree & 0xff, 8, signed);
        signature = bytes.concat(signature, part);
        (part,) = _layer(2 << 224, tree >> 8, 10, signed);
        return bytes.concat(signature, part);
    }

    function _fors(uint256 adrs, uint256 digest) private view returns (bytes memory signature, bytes32 key) {
        bytes memory roots;
        for (uint256 k = 0; k < 24; k++) {
            uint256 index = (digest >> (246 - 10 * k)) & 0x3ff;
            bytes32[] memory nodes = _forsTree(adrs, k);
            signature = bytes.concat(
                signature, bytes16(_prf(SEED, SECRET, adrs | FORS_PRF | k << 10 | index)), _path(nodes, index, 10)
            );
            roots = bytes.concat(roots, bytes16(nodes[2046]));
        }
        key = keccak256(abi.encodePacked(bytes16(SEED), adrs | FORS_ROOTS, roots)) & HIGH;
    }

    function _forsTree(uint256 adrs, uint256 k) private view returns (bytes32[] memory nodes) {
        nodes = new bytes32[](2047);
        for (uint256 j = 0; j < 1024; j++) {
            bytes32 secret = _prf(SEED, SECRET, adrs | FORS_PRF | k << 10 | j);
            nodes[j] = _f(SEED, adrs | FORS_TREE | k << 10 | j, secret);
        }
        _merkle(SEED, adrs | FORS_TREE, nodes, 10, k);
    }

    function _layer(uint256 prefix, uint256 leaf, uint256 height, bytes32 message)
        private
        view
        returns (bytes memory signature, bytes32 root)
    {
        uint256 adrs = prefix | leaf << 64;
        uint256 counter;
        uint256 digits;
        while (true) {
            digits = uint256(
                keccak256(abi.encodePacked(bytes16(SEED), adrs | WOTS_ENC, bytes16(message), uint32(counter)))
            );
            uint256 sum;
            for (uint256 i = 0; i < 64; i++) {
                sum += (digits >> (254 - 2 * i)) & 3;
            }
            if (sum == 128) break;
            counter++;
        }
        signature = abi.encodePacked(uint32(counter));
        for (uint256 i = 0; i < 64; i++) {
            bytes32 value = _prf(SEED, SECRET, adrs | WOTS_PRF | i << 32);
            for (uint256 step = 0; step < (digits >> (254 - 2 * i)) & 3; step++) {
                value = _f(SEED, adrs | WOTS_HASH | i << 32 | step, value);
            }
            signature = bytes.concat(signature, bytes16(value));
        }
        bytes32[] memory nodes = height == 10 ? topTree : _tree(SEED, SECRET, prefix, height);
        signature = bytes.concat(signature, _path(nodes, leaf, height));
        root = nodes[nodes.length - 1];
    }

    function _tree(bytes32 seed, bytes32 secret, uint256 prefix, uint256 height)
        private
        pure
        returns (bytes32[] memory nodes)
    {
        nodes = new bytes32[]((2 << height) - 1);
        bytes memory ends = new bytes(1024);
        for (uint256 leaf = 0; leaf < 1 << height; leaf++) {
            uint256 adrs = prefix | leaf << 64;
            for (uint256 i = 0; i < 64; i++) {
                bytes32 value = _prf(seed, secret, adrs | WOTS_PRF | i << 32);
                for (uint256 step = 0; step < 3; step++) {
                    value = _f(seed, adrs | WOTS_HASH | i << 32 | step, value);
                }
                assembly ("memory-safe") {
                    // The last write ends at the array's padding: 1024 is a whole number of words.
                    let at := add(add(ends, 32), mul(i, 16))
                    mstore(at, or(value, and(mload(at), sub(shl(128, 1), 1))))
                }
            }
            nodes[leaf] = keccak256(abi.encodePacked(bytes16(seed), adrs | WOTS_PK, ends)) & HIGH;
        }
        _merkle(seed, prefix | TREE, nodes, height, 0);
    }

    /// @dev Fills every level above the leaves. `offset` counts the trees before this one at each level.
    function _merkle(bytes32 seed, uint256 adrs, bytes32[] memory nodes, uint256 height, uint256 offset) private pure {
        uint256 from;
        uint256 to = 1 << height;
        for (uint256 z = 1; z <= height; z++) {
            uint256 width = 1 << (height - z);
            for (uint256 j = 0; j < width; j++) {
                nodes[to + j] = _h(
                    seed, adrs | z << 32 | (offset << (height - z)) + j, nodes[from + 2 * j], nodes[from + 2 * j + 1]
                );
            }
            from = to;
            to += width;
        }
    }

    function _path(bytes32[] memory nodes, uint256 leaf, uint256 height) private pure returns (bytes memory path) {
        uint256 level;
        for (uint256 z = 0; z < height; z++) {
            path = bytes.concat(path, bytes16(nodes[level + (leaf >> z ^ 1)]));
            level += 1 << (height - z);
        }
    }

    function _prf(bytes32 seed, bytes32 secret, uint256 adrs) private pure returns (bytes32 result) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            mstore(add(m, 16), adrs)
            mstore(add(m, 48), secret)
            result := and(keccak256(m, 80), not(sub(shl(128, 1), 1)))
        }
    }

    function _f(bytes32 seed, uint256 adrs, bytes32 value) private pure returns (bytes32 result) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            mstore(add(m, 16), adrs)
            mstore(add(m, 48), value)
            result := and(keccak256(m, 64), not(sub(shl(128, 1), 1)))
        }
    }

    function _h(bytes32 seed, uint256 adrs, bytes32 left, bytes32 right) private pure returns (bytes32 result) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, seed)
            mstore(add(m, 16), adrs)
            mstore(add(m, 48), left)
            mstore(add(m, 64), right)
            result := and(keccak256(m, 80), not(sub(shl(128, 1), 1)))
        }
    }
}
