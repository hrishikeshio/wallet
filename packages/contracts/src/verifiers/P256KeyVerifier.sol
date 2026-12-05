// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Base64} from "solady/utils/Base64.sol";
import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";
import {P256Validation} from "../kernel-7579-plugins/src/utils/P256Validation.sol";
import {WebAuthnValidation} from "../kernel-7579-plugins/src/utils/WebAuthnValidation.sol";

/// @title P256KeyVerifier
/// @author jacopo.eth
/// @notice Checks signatures of P-256 keys (ERC-7913), a passkey's and a browser's alike, so one key is one signer
///         whichever way it signs. It holds no state and has no owner.
/// @dev A key is x(32) y(32). A signature of 64 bytes is a browser key's, r(32) s(32) over SHA-256(hash), as WebCrypto
///      signs. A longer one is a passkey's, with the person verified: r(32) s(32) authenticatorData length(2)
///      authenticatorData, then the client data after its challenge. The full JSON is CLIENT_DATA_PREFIX,
///      base64url(hash), then it, the layout WebAuthnValidation already requires (type at 1, challenge at 23). A
///      passkey's own signed message is never 32 bytes, so neither form passes for the other. In both forms s is at
///      most n/2, as Solady's P-256 check refuses a higher one: a signer's high s is sent as n - s.
contract P256KeyVerifier is IERC7913SignatureVerifier {
    string private constant CLIENT_DATA_PREFIX = '{"type":"webauthn.get","challenge":"';
    uint256 private constant RAW_SIGNATURE_LENGTH = 64;
    /// @dev Where a passkey signature's authenticator data starts.
    uint256 private constant AUTHENTICATOR_DATA_OFFSET = 66;

    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (uint256 x, uint256 y, bool valid) = P256Validation.decodePublicKey(key);
        if (valid) {
            valid = signature.length == RAW_SIGNATURE_LENGTH
                ? P256Validation.verify(sha256(abi.encodePacked(hash)), signature, x, y)
                : _verifyPasskey(hash, signature, x, y);
        }
        return valid ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
    }

    function _verifyPasskey(bytes32 hash, bytes calldata signature, uint256 x, uint256 y) private view returns (bool) {
        if (signature.length < AUTHENTICATOR_DATA_OFFSET) return false;
        uint256 clientDataAt =
            AUTHENTICATOR_DATA_OFFSET + uint16(bytes2(signature[RAW_SIGNATURE_LENGTH:AUTHENTICATOR_DATA_OFFSET]));
        if (signature.length < clientDataAt) return false;
        string memory clientDataJSON = string.concat(
            CLIENT_DATA_PREFIX, Base64.encode(abi.encodePacked(hash), true, true), string(signature[clientDataAt:])
        );
        return WebAuthnValidation.verify(
            hash,
            signature[AUTHENTICATOR_DATA_OFFSET:clientDataAt],
            clientDataJSON,
            1,
            uint256(bytes32(signature[:32])),
            uint256(bytes32(signature[32:64])),
            x,
            y
        );
    }
}
