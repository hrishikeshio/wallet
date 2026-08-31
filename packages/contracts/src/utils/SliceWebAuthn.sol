// SPDX-License-Identifier: MIT
//
// Adapted from zerodevapp/kernel-7579-plugins at commit
// 332deed6eeef3d6279cde50aa1d51eff53728bd4:
// https://github.com/zerodevapp/kernel-7579-plugins/blob/332deed6eeef3d6279cde50aa1d51eff53728bd4/src/utils/WebAuthn.sol
// Intentional deviations from that baseline:
// - Accepts both WebAuthn's `webauthn.get` and SPC's `payment.get` client-data types.
// - Derives the challenge position from the exact assertion type instead of using
//   the upstream fixed WebAuthn challenge offset.
// - Requires an exact matching pair between the signed client-data origin and
//   authenticator RP-ID hash supplied by the validator's environment policy.
// - Requires a canonical browser client-data prefix and bounds both signed blobs.
// - Uses Solady's Base64 and P256 implementations; its P256 wrapper selects
//   RIP-7212 or the pinned fallback verifier and enforces low-s signatures.
// - Enforces user presence, user verification, and valid backup-state flags.
pragma solidity ^0.8.30;

import {Base64} from "solady/utils/Base64.sol";
import {P256} from "solady/utils/P256.sol";

/**
 * @title SliceWebAuthn
 * @notice Helper library for external contracts to verify WebAuthn and Secure
 * Payment Confirmation P-256 signatures.
 * @dev Adapted from the upstream WebAuthn helper identified in the file header.
 * Slice-specific changes are called out in this NatSpec and in the deviation
 * list above so the retained upstream behavior and additional checks are clear.
 */
library SliceWebAuthn {
    /**
     * @notice One exact browser origin and authenticator RP-ID pair.
     * @param origin Full serialized origin without a trailing slash.
     * @param rpIdHash SHA-256 of the corresponding RP ID (hostname only).
     * @param allowPort Whether a valid explicit port may follow `origin`.
     */
    struct OriginPolicy {
        bytes origin;
        bytes32 rpIdHash;
        bool allowPort;
    }

    /**
     * @notice Decoded assertion fields retained from the upstream validator's
     * signature ABI.
     * @param authenticatorData Authenticator output containing the RP-ID hash,
     * flags, signature counter, and any authenticator extensions.
     * @param clientDataJSON Browser-generated and signed client data.
     * @param responseTypeLocation Byte offset of the assertion type in
     * `clientDataJSON`; Slice requires the canonical value `1`.
     * @param r P-256 signature `r` coordinate.
     * @param s P-256 signature `s` coordinate.
     */
    struct Assertion {
        bytes authenticatorData;
        string clientDataJSON;
        uint256 responseTypeLocation;
        uint256 r;
        uint256 s;
    }

    uint256 private constant MAX_AUTHENTICATOR_DATA_LENGTH = 1024;
    uint256 private constant MAX_CLIENT_DATA_LENGTH = 8192;

    bytes private constant WEBAUTHN_PREFIX = '{"type":"webauthn.get","challenge":"';
    bytes private constant PAYMENT_PREFIX = '{"type":"payment.get","challenge":"';
    bytes private constant ORIGIN_MARKER = "\",\"origin\":\"";
    bytes private constant CROSS_ORIGIN_MARKER = "\",\"crossOrigin\":";
    bytes1 private constant AUTH_DATA_FLAGS_UP = 0x01; // Bit 0
    bytes1 private constant AUTH_DATA_FLAGS_UV = 0x04; // Bit 2
    bytes1 private constant AUTH_DATA_FLAGS_BE = 0x08; // Bit 3
    bytes1 private constant AUTH_DATA_FLAGS_BS = 0x10; // Bit 4

    /**
     * @notice Verifies the authenticator-data flags.
     * @dev Numbers in the inline comments correspond to the same numbered
     * verification steps in WebAuthn Level 2. Slice always requires user
     * verification, whereas the upstream helper made it configurable.
     * @param flags Authenticator flags byte.
     * @return Whether user presence, user verification, and backup-state
     * consistency checks pass.
     */
    function checkAuthFlags(bytes1 flags) internal pure returns (bool) {
        // 17. Verify that the UP bit of the flags in authData is set.
        if (flags & AUTH_DATA_FLAGS_UP != AUTH_DATA_FLAGS_UP) return false;

        // 18. Slice always requires UV because wallet root authorization must
        // be confirmed by user verification.
        if (flags & AUTH_DATA_FLAGS_UV != AUTH_DATA_FLAGS_UV) return false;

        // 19. If the BE bit is not set, verify that BS is not set.
        if (flags & AUTH_DATA_FLAGS_BE != AUTH_DATA_FLAGS_BE && flags & AUTH_DATA_FLAGS_BS == AUTH_DATA_FLAGS_BS) {
            return false;
        }

        return true;
    }

    /**
     * @notice Verifies a WebAuthn P-256 authentication assertion as described
     * in WebAuthn Level 2, or an SPC `payment.get` assertion when explicitly
     * permitted by the caller.
     * @dev As in the upstream implementation, this verifies the authenticator
     * flags, assertion type, requested challenge, and P-256 signature over
     * `authenticatorData || sha256(clientDataJSON)`.
     *
     * Slice additionally verifies:
     * - canonical placement of `webauthn.get` or `payment.get` and challenge;
     * - bounded authenticator and client-data lengths;
     * - an exact origin allowed by the calling validator; and
     * - that the authenticator RP-ID hash matches that exact origin policy.
     *   Environment-specific trust anchors deliberately live in validator
     *   contracts rather than this shared verification library.
     *
     * As in the upstream implementation, this does not verify the signature
     * counter, attestation object, or client extension outputs. It does not
     * interpret `topOrigin` onchain; the ID client validates the browser-signed
     * SPC payment object before encoding the assertion. Backup eligibility is
     * not used as wallet policy, but the impossible BS-without-BE state is
     * rejected.
     * @param challenge Exact 32-byte UserOperation or message hash requested by
     * the wallet.
     * @param assertion Decoded WebAuthn assertion.
     * @param x P-256 public-key X coordinate.
     * @param y P-256 public-key Y coordinate.
     * @param paymentAllowed Whether `payment.get` is accepted for this use.
     * @param originPolicies Exact origin/RP pairs accepted by the validator.
     * @return Whether all checks and the P-256 signature verification pass.
     */
    function verifySignature(
        bytes32 challenge,
        Assertion memory assertion,
        uint256 x,
        uint256 y,
        bool paymentAllowed,
        OriginPolicy[] memory originPolicies
    ) internal view returns (bool) {
        bytes memory clientData = bytes(assertion.clientDataJSON);
        if (
            assertion.authenticatorData.length < 37
                || assertion.authenticatorData.length > MAX_AUTHENTICATOR_DATA_LENGTH
                || clientData.length > MAX_CLIENT_DATA_LENGTH
        ) return false;

        bytes32 expectedRpIdHash =
            _validateClientData(challenge, clientData, assertion.responseTypeLocation, paymentAllowed, originPolicies);
        if (expectedRpIdHash == bytes32(0) || _bytes32At(assertion.authenticatorData, 0) != expectedRpIdHash) {
            return false;
        }

        if (!checkAuthFlags(assertion.authenticatorData[32])) return false;

        bytes32 digest = sha256(abi.encodePacked(assertion.authenticatorData, sha256(clientData)));
        return P256.verifySignature(digest, bytes32(assertion.r), bytes32(assertion.s), bytes32(x), bytes32(y));
    }

    /**
     * @notice Reports whether an assertion uses the canonical SPC response
     * type.
     * @dev Used by the validator to prevent a payment assertion from being
     * reused for ERC-1271 application-message validation.
     */
    function isPaymentAssertion(string memory clientDataJSON, uint256 responseTypeLocation)
        internal
        pure
        returns (bool)
    {
        bytes memory clientData = bytes(clientDataJSON);
        return responseTypeLocation == 1 && _matches(clientData, 0, PAYMENT_PREFIX);
    }

    /**
     * @notice Validates the canonical assertion type, challenge, and one exact
     * origin policy, returning its expected authenticator RP-ID hash.
     * @return Expected RP-ID hash, or zero when validation fails.
     */
    function _validateClientData(
        bytes32 challenge,
        bytes memory clientData,
        uint256 responseTypeLocation,
        bool paymentAllowed,
        OriginPolicy[] memory originPolicies
    ) private pure returns (bytes32) {
        if (responseTypeLocation != 1) return bytes32(0);
        bytes memory prefix;
        if (_matches(clientData, 0, WEBAUTHN_PREFIX)) {
            prefix = WEBAUTHN_PREFIX;
        } else if (paymentAllowed && _matches(clientData, 0, PAYMENT_PREFIX)) {
            prefix = PAYMENT_PREFIX;
        } else {
            return bytes32(0);
        }

        bytes memory encodedChallenge = bytes(Base64.encode(abi.encodePacked(challenge), true, true));
        uint256 cursor = prefix.length;
        if (!_matches(clientData, cursor, encodedChallenge)) return bytes32(0);
        cursor += encodedChallenge.length;
        if (!_matches(clientData, cursor, ORIGIN_MARKER)) return bytes32(0);
        cursor += ORIGIN_MARKER.length;

        // Returning the hash selected by the signed origin makes the origin and
        // authenticator RP ID one indivisible pair at the caller's comparison.
        for (uint256 i = 0; i < originPolicies.length; i++) {
            OriginPolicy memory policy = originPolicies[i];
            if (policy.allowPort) {
                bytes32 portOriginRpIdHash = _validatePortOrigin(clientData, cursor, policy.origin, policy.rpIdHash);
                if (portOriginRpIdHash != bytes32(0)) return portOriginRpIdHash;
            } else if (_matchesDelimitedOrigin(clientData, cursor, policy.origin)) {
                return policy.rpIdHash;
            }
        }
        return bytes32(0);
    }

    /**
     * @notice Matches an origin policy that may contain an explicit port.
     * @dev Ports are restricted to decimal values from 1 through 65535 and are
     * excluded from the RP ID by WebAuthn.
     */
    function _validatePortOrigin(bytes memory clientData, uint256 cursor, bytes memory origin, bytes32 rpIdHash)
        private
        pure
        returns (bytes32)
    {
        if (!_matches(clientData, cursor, origin)) return bytes32(0);

        cursor += origin.length;
        if (cursor >= clientData.length) return bytes32(0);
        if (clientData[cursor] == 0x22) {
            return _matches(clientData, cursor, CROSS_ORIGIN_MARKER) ? rpIdHash : bytes32(0);
        }
        if (clientData[cursor] != 0x3a) return bytes32(0);

        cursor++;
        uint256 port = 0;
        uint256 digits = 0;
        while (cursor < clientData.length && clientData[cursor] != 0x22) {
            uint8 character = uint8(clientData[cursor]);
            if (character < 48 || character > 57 || digits == 5) return bytes32(0);
            port = port * 10 + character - 48;
            digits++;
            cursor++;
        }
        return digits != 0 && port != 0 && port <= 65535 && _matches(clientData, cursor, CROSS_ORIGIN_MARKER)
            ? rpIdHash
            : bytes32(0);
    }

    function _matchesDelimitedOrigin(bytes memory input, uint256 offset, bytes memory origin)
        private
        pure
        returns (bool)
    {
        return _matches(input, offset, origin) && _matches(input, offset + origin.length, CROSS_ORIGIN_MARKER);
    }

    /// @notice Checks whether `expected` occurs in `input` at `offset`.
    function _matches(bytes memory input, uint256 offset, bytes memory expected) private pure returns (bool) {
        if (offset > input.length || expected.length > input.length - offset) return false;
        for (uint256 i = 0; i < expected.length; i++) {
            if (input[offset + i] != expected[i]) return false;
        }
        return true;
    }

    /// @notice Reads one bytes32 word from a bounds-checked byte array offset.
    function _bytes32At(bytes memory input, uint256 offset) private pure returns (bytes32 value) {
        assembly ("memory-safe") {
            value := mload(add(add(input, 0x20), offset))
        }
    }
}
