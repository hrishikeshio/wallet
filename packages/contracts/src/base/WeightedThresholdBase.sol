// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61):
// https://github.com/zerodevapp/kernel-7579-plugins/blob/a868ce8b83ec7022bed7e959453a17a12b2d4c4d/src/base/WeightedThresholdBase.sol
// Changes: packed, typed approvals instead of fixed 65-byte ECDSA slices, a key of any other scheme
// checked by the ERC-7913 verifier its signer names, only once its signer holds weight; unknown message
// signers soft-fail so Kernel can try its replayable digest; a final approval that recovers no signer
// address soft-fails before any weight is read; a message's signature ends with the approval that
// reaches the threshold. Counting is otherwise unchanged.
// Upstream's guardian names renamed neutrally: `_weightOf`, signer and weight.
pragma solidity ^0.8.0;

import {ECDSA} from "solady/utils/ECDSA.sol";
import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";
import {ERC7913} from "../utils/ERC7913.sol";

/// @title WeightedThresholdBase
/// @author taek <leekt216@gmail.com>
/// @author jacopo.eth
/// @notice Weighted-threshold approval counting shared by WeightedSigner and WeightedValidator.
/// @dev    Weight lookups are indirected through `_weightOf` so each adapter can plug in
///         its own storage layout (id-keyed for the signer, single-config for the validator)
///         without duplicating the aggregation invariants.
///
///         Approvals are concatenated. Each is a one-byte kind, then:
///         0 wallet: r(32) s(32) v(1), a secp256k1 signature. The signer is the wallet's address.
///         1 key: signer length(2) signer signature length(2) signature. The signer is an ERC-7913
///           one, a verifier contract's address and then a key, and that contract checks the
///           signature. Its id is the last 20 bytes of keccak256(signer), as a wallet's address is
///           of its public key's. The id commits to the verifier: a new verifier takes a new signer,
///           and nothing can replace the one under an existing signer.
///         Lengths are big-endian.
abstract contract WeightedThresholdBase {
    uint256 private constant WALLET_APPROVAL_LENGTH = 66;
    /// @dev A key's approval up to its signer: kind and signer length.
    uint256 private constant SIGNER_OFFSET = 3;

    // Each adapter declares ZeroWeightSigner() and SignersNotSorted(), so the errors carry its
    // name, and raises them through the hooks below. Both hooks must revert: counting relies on it.

    /// @dev Reverts the adapter's ZeroWeightSigner() error. Must revert.
    function _revertZeroWeightSigner() internal pure virtual;

    /// @dev Reverts the adapter's SignersNotSorted() error. Must revert.
    function _revertSignersNotSorted() internal pure virtual;

    /// @notice Returns the weight of `signer` for the given config/account.
    /// @param cfg Adapter-specific config key (permission id for the signer, bytes32(0) for the validator).
    /// @param account The smart account the configuration belongs to.
    /// @param signer The recovered signer whose weight is requested.
    /// @return weight The signer's weight (0 if it holds none).
    function _weightOf(bytes32 cfg, address account, address signer) internal view virtual returns (uint256);

    /// @notice Verifies a weighted-threshold signature over a single hash (ERC-1271).
    /// @dev Signers must be in strictly ascending order; a zero-weight signer returns false so Kernel can try
    ///      its replayable ERC-7739 digest. Threshold reached via `>=`, by the last approval: one more after it is
    ///      refused, so a signature has no part that no check reads.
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
            signer = _recoverSigner(cfg, account, hash, _approval(sig, ends, i));

            // Strictly ascending order, checked before any weight counts, so no signer counts twice.
            if (signer <= lastSigner) {
                return false;
            }
            lastSigner = signer;

            uint256 weight = _weightOf(cfg, account, signer);
            // A different ERC-7739 digest may recover a signer without weight before Kernel's fallback.
            if (weight == 0) {
                return false;
            }
            totalWeight += weight;
            // Reached before the last approval: the rest would be bytes no check reads.
            if (totalWeight >= threshold) {
                return false;
            }
        }

        // Process last signature
        signer = _recoverSigner(cfg, account, hash, _approval(sig, ends, sigCount - 1));
        if (signer <= lastSigner) {
            return false;
        }
        uint256 lastWeight = _weightOf(cfg, account, signer);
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

    /// @notice Verifies a split weighted-threshold signature over a user operation.
    /// @dev The first N-1 signatures sign `proposalHash` in strictly ascending order (a zero-weight
    ///      signer among them reverts with ZeroWeightSigner). The last signs `finalHash` to bind the
    ///      full operation; a zero-weight last signer returns false without reverting. The final
    ///      signer's weight counts at most once. Threshold via `>=`.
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

        // All signatures but the last sign proposalHash, in strictly ascending signer order. No
        // early return: the final signature must always be verified.
        for (uint256 i = 0; i < ends.length - 1; i++) {
            signer = _recoverSigner(cfg, account, proposalHash, _approval(sig, ends, i));

            // Strictly ascending order, checked before any weight counts, so no signer counts twice.
            if (signer <= lastSigner) {
                _revertSignersNotSorted();
            }
            lastSigner = signer;
            proposalSigners[i] = signer;

            uint256 weight = _weightOf(cfg, account, signer);
            // Revert if non-last signer has zero weight (prevents gas griefing)
            if (weight == 0) {
                _revertZeroWeightSigner();
            }
            totalWeight += weight;
        }

        // The last signature must verify finalHash, which binds the full operation.
        signer = _recoverSigner(cfg, account, finalHash, _approval(sig, ends, ends.length - 1));
        if (signer == address(0)) {
            return false;
        }

        uint256 lastWeight = _weightOf(cfg, account, signer);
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

    /// @dev The approval's length from `start`, or 0 if it doesn't fit in `sig`. A signer is longer than an address,
    ///      which alone names no key.
    function _approvalLength(bytes calldata sig, uint256 start) private pure returns (uint256) {
        uint256 remaining = sig.length - start;
        uint8 kind = uint8(sig[start]);
        if (kind == 0) return remaining >= WALLET_APPROVAL_LENGTH ? WALLET_APPROVAL_LENGTH : 0;
        if (kind != 1 || remaining < SIGNER_OFFSET) return 0;
        uint256 signerLength = uint16(bytes2(sig[start + 1:start + SIGNER_OFFSET]));
        uint256 signatureAt = SIGNER_OFFSET + signerLength + 2;
        if (signerLength <= 20 || remaining < signatureAt) return 0;
        uint256 length = signatureAt + uint16(bytes2(sig[start + signatureAt - 2:start + signatureAt]));
        return remaining >= length ? length : 0;
    }

    /// @dev The signer of `approval` that holds weight in `cfg` for `account`, or address(0). A key's verifier is
    ///      called only once its signer holds weight, so only verifiers the account chose are ever called.
    function _recoverSigner(bytes32 cfg, address account, bytes32 hash, bytes calldata approval)
        internal
        view
        returns (address signer)
    {
        bool checked;
        (signer, checked) = _approvalSigner(hash, approval);
        if (!checked && (_weightOf(cfg, account, signer) == 0 || !_verifiesKey(hash, approval))) return address(0);
    }

    /// @dev `approval` is one whole approval, as `_approvalEnds` delimits it. A wallet's signer is the address its
    ///      signature recovers (`checked`); a key's is its id, which only `_verifiesKey` can vouch for.
    function _approvalSigner(bytes32 hash, bytes calldata approval)
        internal
        view
        returns (address signer, bool checked)
    {
        if (uint8(approval[0]) == 0) {
            return (ECDSA.tryRecoverCalldata(hash, approval[1:]), true);
        }
        uint256 signerEnd = SIGNER_OFFSET + uint16(bytes2(approval[1:SIGNER_OFFSET]));
        return (address(uint160(uint256(keccak256(approval[SIGNER_OFFSET:signerEnd])))), false);
    }

    /// @dev Whether a key's `approval` is right: the verifier its signer names accepts its signature of `hash`.
    function _verifiesKey(bytes32 hash, bytes calldata approval) internal view returns (bool) {
        uint256 signerEnd = SIGNER_OFFSET + uint16(bytes2(approval[1:SIGNER_OFFSET]));
        bytes calldata signer = approval[SIGNER_OFFSET:signerEnd];
        return ERC7913.verifies(
            address(bytes20(signer[:20])),
            abi.encodeCall(IERC7913SignatureVerifier.verify, (signer[20:], hash, approval[signerEnd + 2:]))
        );
    }
}
