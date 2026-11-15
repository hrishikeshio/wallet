// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61):
// https://github.com/zerodevapp/kernel-7579-plugins/blob/a868ce8b83ec7022bed7e959453a17a12b2d4c4d/src/base/WeightedThresholdBase.sol
// Changes: decode a bounded ABI array of typed approvals instead of fixed ECDSA
// slices; verify P-256/WebAuthn with the vendored helpers; soft-fail unknown message
// signers so Kernel can try its replayable digest. Counting is unchanged.
pragma solidity ^0.8.0;

import {ECDSA} from "solady/utils/ECDSA.sol";
import {LibBytes} from "solady/utils/LibBytes.sol";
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
abstract contract WeightedThresholdBase {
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
    function _verifySorted(bytes32 cfg, address account, bytes32 hash, bytes[] calldata approvals, uint256 threshold)
        internal
        view
        returns (bool ok)
    {
        if (threshold == 0) {
            return false;
        }

        uint256 sigCount = approvals.length;
        if (sigCount == 0) {
            return false;
        }

        uint256 totalWeight = 0;
        address signer;
        address lastSigner = address(0);

        // Process all signatures except the last one
        for (uint256 i = 0; i < sigCount - 1; i++) {
            signer = _recoverSigner(hash, approvals[i]);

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
        signer = _recoverSigner(hash, approvals[sigCount - 1]);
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
        bytes[] calldata approvals,
        uint256 threshold
    ) internal view returns (bool ok) {
        if (threshold == 0) {
            return false;
        }

        uint256 sigCount = approvals.length;
        if (sigCount == 0) {
            return false;
        }

        uint256 totalWeight = 0;
        address signer;
        address lastSigner = address(0);

        // Track proposalHash signers to prevent double-counting with the finalHash signer
        address[] memory proposalSigners = new address[](sigCount - 1);

        // Process all signatures except the last one (they sign proposalHash)
        // Signers must be in strictly ascending order to prevent reuse
        // NOTE: No early return - must always verify the finalHash signature
        for (uint256 i = 0; i < sigCount - 1; i++) {
            signer = _recoverSigner(proposalHash, approvals[i]);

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
        signer = _recoverSigner(finalHash, approvals[sigCount - 1]);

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

    /// @dev Approvals are abi.encode(bytes[]). Each entry is a one-byte key type followed by:
    ///      0: 65-byte ECDSA signature; 1: x || y || legacy WebAuthn assertion;
    ///      2: x || y || 64-byte P-256 signature over SHA-256(hash), as WebCrypto signs it.
    ///      A P-256 id is the last 20 bytes of keccak256(x || y), shared by both P-256 forms.
    ///      Malformed ABI reverts; a well-formed dummy last approval soft-fails.
    function _decodeApprovals(bytes calldata sig) internal pure returns (bytes[] calldata approvals) {
        if (sig.length == 0) {
            assembly ("memory-safe") {
                approvals.offset := sig.offset
                approvals.length := 0
            }
            return approvals;
        }
        bytes calldata array = LibBytes.dynamicStructInCalldata(sig, 0);
        LibBytes.checkInCalldata(array, sig);
        uint256 length = uint256(bytes32(array[0:32]));
        require(length <= (array.length - 32) / 32);
        assembly ("memory-safe") {
            approvals.offset := add(array.offset, 32)
            approvals.length := length
        }
        LibBytes.checkInCalldata(approvals, sig);
    }

    function _recoverSigner(bytes32 hash, bytes calldata approval) internal view returns (address) {
        if (approval.length == 0) return address(0);
        uint8 keyType = uint8(approval[0]);
        if (keyType == 0) {
            return approval.length == 66 ? ECDSA.tryRecoverCalldata(hash, approval[1:]) : address(0);
        }
        if (keyType > 2 || approval.length < 65) return address(0);
        (uint256 x, uint256 y) = abi.decode(approval[1:65], (uint256, uint256));
        bool valid;
        if (keyType == 2) {
            valid = P256Validation.verify(sha256(abi.encodePacked(hash)), approval[65:], x, y);
        } else {
            if (!P256Validation.isValidPublicKey(x, y)) return address(0);
            (bytes memory auth, string memory client, uint256 responseIndex, uint256 r, uint256 s,) =
                abi.decode(approval[65:], (bytes, string, uint256, uint256, uint256, bool));
            valid = WebAuthnValidation.verify(hash, auth, client, responseIndex, r, s, x, y);
        }
        return valid ? address(uint160(uint256(keccak256(approval[1:65])))) : address(0);
    }
}
