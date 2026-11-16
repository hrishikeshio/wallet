// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61):
// https://github.com/zerodevapp/kernel-7579-plugins/blob/a868ce8b83ec7022bed7e959453a17a12b2d4c4d/src/base/WeightedThresholdBase.sol
// Changes: packed, typed approvals instead of fixed 65-byte ECDSA slices; P-256 owners
// verified with the vendored helpers from compressed keys, and a passkey's client data
// carried from its challenge on; unknown message signers soft-fail so Kernel can try its
// replayable digest; a final approval that recovers no owner address soft-fails before
// any weight is read. Counting is unchanged.
pragma solidity ^0.8.0;

import {Base64} from "solady/utils/Base64.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {P256Validation} from "../kernel-7579-plugins/src/utils/P256Validation.sol";
import {WebAuthnValidation} from "../kernel-7579-plugins/src/utils/WebAuthnValidation.sol";

/// @title WeightedThresholdBase
/// @author taek <leekt216@gmail.com>
/// @notice Single, shared copy of the weighted-threshold signature-aggregation logic used by
///         both WeightedSigner and WeightedValidator. Adapted from the
///         (correct, EC-01-fixed) logic that previously lived in WeightedSigner.
/// @dev    Weight lookups are indirected through `_guardianWeight` so each adapter can plug in
///         its own storage layout (id-keyed for the signer, single-config for the validator)
///         without duplicating the aggregation invariants.
///
///         Approvals are concatenated. Each is a one-byte key type, then:
///         0 secp256k1: r(32) s(32) v(1).
///         1 passkey: key(33) r(32) s(32) authenticatorData length(2) authenticatorData
///           client data length(2) client data. The client data is everything after the
///           challenge; the full JSON is CLIENT_DATA_PREFIX, base64url(hash), then it, the
///           layout WebAuthnValidation already requires (type at 1, challenge at 23).
///         2 browser P-256 key: key(33) r(32) s(32) over SHA-256(hash), as WebCrypto signs.
///         Keys are SEC1-compressed points. A P-256 owner's id is the last 20 bytes of
///         keccak256(x || y), the same for both P-256 forms. Lengths are big-endian.
abstract contract WeightedThresholdBase {
    string private constant CLIENT_DATA_PREFIX = '{"type":"webauthn.get","challenge":"';
    uint256 private constant ECDSA_APPROVAL_LENGTH = 66;
    uint256 private constant P256_APPROVAL_LENGTH = 98;

    // ZeroWeightSigner() / SignersNotSorted() are declared by each concrete adapter so that
    // `<Adapter>.ZeroWeightSigner.selector` resolves in that adapter's test suite (Solidity does
    // not expose inherited errors via the derived contract name). The base reverts through the
    // hooks below; both hooks MUST revert (the base relies on that to abort aggregation).

    /// @dev Reverts the adapter's ZeroWeightSigner() error. MUST revert.
    function _revertZeroWeightSigner() internal pure virtual;

    /// @dev Reverts the adapter's SignersNotSorted() error. MUST revert.
    function _revertSignersNotSorted() internal pure virtual;

    /// @notice Returns the weight of `signer` for the given config/account.
    /// @param cfg Adapter-specific config key (permission id for the signer, bytes32(0) for the validator).
    /// @param account The smart account the guardian set belongs to.
    /// @param signer The recovered signer whose weight is requested.
    /// @return weight The guardian's weight (0 if not a guardian).
    function _guardianWeight(bytes32 cfg, address account, address signer) internal view virtual returns (uint256);

    /// @notice Verify a plain (ERC-1271 style) weighted-threshold signature over a single hash.
    /// @dev Mixed-key adaptation of the original WeightedSigner._validateSignature. Signers must be in
    ///      strictly ASCENDING order; a zero-weight signer returns false so Kernel can try
    ///      its replayable ERC-7739 digest. Threshold reached via `>=`.
    /// @return ok True iff the accumulated distinct-signer weight reaches `threshold`.
    function _verifySorted(bytes32 cfg, address account, bytes32 hash, bytes calldata sig, uint256 threshold)
        internal
        view
        returns (bool ok)
    {
        if (threshold == 0) {
            return false;
        }

        uint256[] memory ends = _approvalEnds(sig);
        uint256 sigCount = ends.length;
        if (sigCount == 0) {
            return false;
        }

        uint256 totalWeight = 0;
        address signer;
        address lastSigner = address(0);

        // Process all signatures except the last one
        for (uint256 i = 0; i < sigCount - 1; i++) {
            signer = _recoverSigner(hash, _approval(sig, ends, i));

            // Enforce sorted order to prevent signature reuse (EC-01: ordering check BEFORE counting)
            if (signer <= lastSigner) {
                return false;
            }
            lastSigner = signer;

            uint256 guardianWeight = _guardianWeight(cfg, account, signer);
            // A different ERC-7739 digest may recover a non-guardian before Kernel's fallback.
            if (guardianWeight == 0) {
                return false;
            }
            totalWeight += guardianWeight;
            if (totalWeight >= threshold) {
                return true;
            }
        }

        // Process last signature
        signer = _recoverSigner(hash, _approval(sig, ends, sigCount - 1));
        if (signer <= lastSigner) {
            return false;
        }
        uint256 lastWeight = _guardianWeight(cfg, account, signer);
        // If last signer has zero weight, return false (don't revert)
        if (lastWeight == 0) {
            return false;
        }
        totalWeight += lastWeight;
        if (totalWeight >= threshold) {
            return true;
        }

        return false;
    }

    /// @notice Verify a split UserOp weighted-threshold signature.
    /// @dev Mixed-key adaptation of the original WeightedSigner._validateUserOpSignature.
    ///      The first N-1 signatures sign `proposalHash` in strictly ASCENDING order (a non-last
    ///      zero-weight signer REVERTS ZeroWeightSigner). The LAST signature signs `finalHash` to
    ///      bind the full UserOp; a last zero-weight signer returns false (no revert). An in-memory
    ///      de-dup ensures the final signer's weight is counted at most once. Threshold via `>=`.
    /// @return ok True iff the accumulated distinct-signer weight reaches `threshold`.
    function _verifyUserOp(
        bytes32 cfg,
        address account,
        bytes32 proposalHash,
        bytes32 finalHash,
        bytes calldata sig,
        uint256 threshold
    ) internal view returns (bool ok) {
        if (threshold == 0) {
            return false;
        }

        uint256[] memory ends = _approvalEnds(sig);
        if (ends.length == 0) {
            return false;
        }

        uint256 totalWeight = 0;
        address signer;
        address lastSigner = address(0);

        // Track proposalHash signers to prevent double-counting with the finalHash signer
        address[] memory proposalSigners = new address[](ends.length - 1);

        // Process all signatures except the last one (they sign proposalHash)
        // Signers must be in strictly ascending order to prevent reuse
        // NOTE: No early return - must always verify the finalHash signature
        for (uint256 i = 0; i < ends.length - 1; i++) {
            signer = _recoverSigner(proposalHash, _approval(sig, ends, i));

            // Enforce sorted order to prevent signature reuse (EC-01: ordering check BEFORE counting)
            if (signer <= lastSigner) {
                _revertSignersNotSorted();
            }
            lastSigner = signer;
            proposalSigners[i] = signer;

            uint256 guardianWeight = _guardianWeight(cfg, account, signer);
            // Revert if non-last signer has zero weight (prevents gas griefing)
            if (guardianWeight == 0) {
                _revertZeroWeightSigner();
            }
            totalWeight += guardianWeight;
            // No early return here - must verify finalHash signature
        }

        // Last signature MUST verify finalHash to bind the full userOp
        signer = _recoverSigner(finalHash, _approval(sig, ends, ends.length - 1));
        if (signer == address(0)) {
            return false;
        }

        uint256 lastWeight = _guardianWeight(cfg, account, signer);
        // If last signer has zero weight, return false (don't revert)
        if (lastWeight == 0) {
            return false;
        }

        // Check if finalHash signer already signed proposalHash (prevent double-counting)
        bool alreadySigned = false;
        for (uint256 i = 0; i < proposalSigners.length; i++) {
            if (proposalSigners[i] == signer) {
                alreadySigned = true;
                break;
            }
        }

        // Only add weight if signer hasn't already contributed via proposalHash
        if (!alreadySigned) {
            totalWeight += lastWeight;
        }

        return totalWeight >= threshold;
    }

    /// @dev Where each approval ends. Empty when `sig` isn't exactly a sequence of whole
    ///      approvals, so a malformed signature soft-fails like a wrong one.
    function _approvalEnds(bytes calldata sig) internal pure returns (uint256[] memory ends) {
        uint256 count;
        uint256 cursor;
        while (cursor < sig.length) {
            uint256 length = _approvalLength(sig, cursor);
            if (length == 0) return new uint256[](0);
            cursor += length;
            count++;
        }
        ends = new uint256[](count);
        cursor = 0;
        for (uint256 i = 0; i < count; i++) {
            cursor += _approvalLength(sig, cursor);
            ends[i] = cursor;
        }
    }

    function _approval(bytes calldata sig, uint256[] memory ends, uint256 i) internal pure returns (bytes calldata) {
        return sig[i == 0 ? 0 : ends[i - 1]:ends[i]];
    }

    /// @dev The approval's length from `start`, or 0 if it doesn't fit in `sig`.
    function _approvalLength(bytes calldata sig, uint256 start) private pure returns (uint256) {
        uint256 remaining = sig.length - start;
        uint8 keyType = uint8(sig[start]);
        if (keyType == 0) return remaining >= ECDSA_APPROVAL_LENGTH ? ECDSA_APPROVAL_LENGTH : 0;
        if (keyType == 2) return remaining >= P256_APPROVAL_LENGTH ? P256_APPROVAL_LENGTH : 0;
        if (keyType != 1 || remaining < P256_APPROVAL_LENGTH + 4) return 0;
        uint256 clientAt = P256_APPROVAL_LENGTH + 2 + uint16(bytes2(sig[start + 98:start + 100]));
        if (remaining < clientAt + 2) return 0;
        uint256 length = clientAt + 2 + uint16(bytes2(sig[start + clientAt:start + clientAt + 2]));
        return remaining >= length ? length : 0;
    }

    /// @dev `approval` is one whole approval, as `_approvalEnds` delimits it.
    function _recoverSigner(bytes32 hash, bytes calldata approval) internal view returns (address) {
        uint8 keyType = uint8(approval[0]);
        if (keyType == 0) {
            return ECDSA.tryRecoverCalldata(hash, approval[1:]);
        }
        (uint256 x, uint256 y) = _decompress(approval[1:34]);
        if (!P256Validation.isValidPublicKey(x, y)) return address(0);
        bool valid;
        if (keyType == 2) {
            valid = P256Validation.verify(sha256(abi.encodePacked(hash)), approval[34:98], x, y);
        } else {
            uint256 clientAt = P256_APPROVAL_LENGTH + 2 + uint16(bytes2(approval[98:100]));
            string memory clientDataJSON = string.concat(
                CLIENT_DATA_PREFIX, Base64.encode(abi.encodePacked(hash), true, true), string(approval[clientAt + 2:])
            );
            valid = WebAuthnValidation.verify(
                hash,
                approval[100:clientAt],
                clientDataJSON,
                1,
                uint256(bytes32(approval[34:66])),
                uint256(bytes32(approval[66:98])),
                x,
                y
            );
        }
        return valid ? address(uint160(uint256(keccak256(abi.encode(x, y))))) : address(0);
    }

    /// @dev Expands a SEC1-compressed point; the caller checks the result is on the curve,
    ///      which also rejects an x with no square root. P-256's p ≡ 3 (mod 4), so the root
    ///      is rhs^((p + 1) / 4).
    function _decompress(bytes calldata key) private view returns (uint256 x, uint256 y) {
        uint256 prefix = uint8(key[0]);
        x = uint256(bytes32(key[1:33]));
        if ((prefix != 2 && prefix != 3) || x >= P256Validation.P) return (0, 0);
        uint256 p = P256Validation.P;
        uint256 rhs = addmod(mulmod(addmod(mulmod(x, x, p), P256Validation.A, p), x, p), P256Validation.B, p);
        uint256 exponent = (p + 1) / 4;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, 0x20)
            mstore(add(m, 0x20), 0x20)
            mstore(add(m, 0x40), 0x20)
            mstore(add(m, 0x60), rhs)
            mstore(add(m, 0x80), exponent)
            mstore(add(m, 0xa0), p)
            // modexp; a failed call leaves y = 0, which the on-curve check rejects.
            if staticcall(gas(), 0x05, m, 0xc0, m, 0x20) { y := mload(m) }
        }
        if ((y & 1) != (prefix & 1)) y = p - y;
    }
}
