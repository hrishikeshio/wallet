// SPDX-License-Identifier: MIT
//
// Adapted from zerodevapp/kernel-7579-plugins at commit
// 332deed6eeef3d6279cde50aa1d51eff53728bd4:
// https://github.com/zerodevapp/kernel-7579-plugins/blob/332deed6eeef3d6279cde50aa1d51eff53728bd4/src/validators/WebAuthnValidator.sol
// Intentional deviations from that baseline:
// - Uses SliceWebAuthn to bind assertions to approved Slice ID origin/RP pairs.
// - Accepts `payment.get` for ERC-4337 user operations so browser-owned Secure
//   Payment Confirmation can authorize a checkout.
// - Rejects `payment.get` for ERC-1271 so a payment assertion cannot become an
//   arbitrary application-message signature.
// - Validates that installed coordinates are a nonzero point on P-256.
// - Keeps the upstream install-data and signature ABI, including the legacy
//   `usePrecompiled` field, while verifier selection is handled by Solady.
// - Uses the Kernel v4 interface and locally declared lifecycle errors.
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IValidator} from "src/interfaces/IERC7579Modules.sol";
import {SliceWebAuthn} from "src/utils/SliceWebAuthn.sol";
import {
    ERC1271_INVALID,
    ERC1271_MAGICVALUE,
    MODULE_TYPE_VALIDATOR,
    SIG_VALIDATION_FAILED_UINT,
    SIG_VALIDATION_SUCCESS_UINT
} from "src/types/Constants.sol";

struct WebAuthnValidatorData {
    uint256 pubKeyX;
    uint256 pubKeyY;
}

/**
 * @title SliceWebAuthnValidator
 * @notice Kernel validator that uses the P-256 curve to validate Slice Wallet
 * root passkey signatures.
 * @dev Adapted from the upstream WebAuthnValidator identified in the file
 * header. Slice retains its installation and signature ABI while adding exact
 * Slice ID origin/RP binding, SPC `payment.get` support for UserOperations,
 * ERC-1271 separation, and full P-256 public-key validation. This production
 * contract trusts only `https://id.slice.so` paired with
 * `sha256("id.slice.so")`; non-production trust anchors live in the separate
 * development validator.
 */
contract SliceWebAuthnValidator is IValidator {
    bytes32 private constant PRODUCTION_RP_ID_HASH = 0x13085a59125258551c2c6c1a9a2dfe55b47f15da2771433e9280f0083916e2a4;
    bytes private constant PRODUCTION_ORIGIN = "https://id.slice.so";

    uint256 private constant P256_FIELD = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 private constant P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;

    /// @notice Reverts when a Kernel account already has this validator installed.
    error AlreadyInitialized(address smartAccount);
    /// @notice Reverts when the supplied coordinates are not a valid nonzero P-256 point.
    error InvalidPublicKey();
    /// @notice Reverts when a Kernel account does not have this validator installed.
    error NotInitialized(address smartAccount);

    /// @notice Emitted when the public key of a Kernel account is registered.
    event WebAuthnRegistered(address indexed kernel, uint256 pubKeyX, uint256 pubKeyY);

    /// @notice P-256 public key registered for each Kernel account.
    mapping(address kernel => WebAuthnValidatorData WebAuthnValidatorData) public webAuthnValidatorStorage;

    /**
     * @notice Installs the WebAuthn validator for a Kernel account.
     * @dev The Kernel account must be `msg.sender`.
     * @dev The retained upstream install format is
     * `abi.encode(WebAuthnValidatorData, bytes32)`. The trailing legacy RP-ID
     * hash remains ignored because SliceWebAuthn enforces the allowed RP IDs
     * from signed assertion data. Slice additionally checks that `(x, y)` is a
     * valid nonzero point on P-256.
     * @param data Encoded public key and legacy RP-ID hash.
     */
    function onInstall(bytes calldata data) external payable override {
        if (_isInitialized(msg.sender)) revert AlreadyInitialized(msg.sender);
        (WebAuthnValidatorData memory webAuthnData,) = abi.decode(data, (WebAuthnValidatorData, bytes32));
        if (!_isValidPublicKey(webAuthnData.pubKeyX, webAuthnData.pubKeyY)) revert InvalidPublicKey();
        webAuthnValidatorStorage[msg.sender] = webAuthnData;
        emit WebAuthnRegistered(msg.sender, webAuthnData.pubKeyX, webAuthnData.pubKeyY);
    }

    /**
     * @notice Uninstalls the WebAuthn validator from a Kernel account.
     * @dev The Kernel account must be `msg.sender`.
     */
    function onUninstall(bytes calldata) external payable override {
        if (!_isInitialized(msg.sender)) revert NotInitialized(msg.sender);
        delete webAuthnValidatorStorage[msg.sender];
    }

    /**
     * @notice Reports whether this module implements the requested ERC-7579
     * module type.
     */
    function isModuleType(uint256 typeId) external pure override returns (bool) {
        return typeId == MODULE_TYPE_VALIDATOR;
    }

    /// @notice Reports whether the validator is installed for `smartAccount`.
    function isInitialized(address smartAccount) external view override returns (bool) {
        return _isInitialized(smartAccount);
    }

    /**
     * @notice Validates an ERC-4337 UserOperation.
     * @dev Both `webauthn.get` and `payment.get` assertions are accepted here;
     * SliceWebAuthn still binds either assertion to the exact hash and an
     * approved Slice ID origin/RP pair.
     * @param userOp UserOperation whose signature carries the encoded assertion.
     * @param userOpHash Exact EntryPoint hash used as the WebAuthn challenge.
     * @return Packed ERC-4337 signature-validation result.
     */
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        payable
        override
        returns (uint256)
    {
        return _verifySignature(msg.sender, userOpHash, userOp.signature, true);
    }

    /**
     * @notice Verifies a signature for ERC-1271 validation.
     * @dev SPC `payment.get` assertions are rejected so a payment confirmation
     * cannot be reused as an arbitrary application-message signature. The
     * upstream `sender` argument remains intentionally unused.
     * @param hash Exact application-message hash used as the challenge.
     * @param data ABI-encoded WebAuthn assertion.
     * @return ERC-1271 magic value on success, or the invalid value on failure.
     */
    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata data)
        external
        view
        override
        returns (bytes4)
    {
        return _verifySignature(msg.sender, hash, data, false) == SIG_VALIDATION_SUCCESS_UINT
            ? ERC1271_MAGICVALUE
            : ERC1271_INVALID;
    }

    /// @notice Internal installation-state check retained from upstream.
    function _isInitialized(address smartAccount) private view returns (bool) {
        return webAuthnValidatorStorage[smartAccount].pubKeyX != 0;
    }

    /**
     * @notice Decodes and verifies a passkey signature against the account's
     * registered P-256 public key.
     * @param account Kernel account whose registered key must verify.
     * @param hash Exact challenge signed by the passkey.
     * @param signature ABI-encoded upstream-compatible assertion.
     * @param paymentAllowed Whether this validation context permits SPC
     * `payment.get` assertions.
     * @return Packed ERC-4337 signature-validation result.
     */
    function _verifySignature(address account, bytes32 hash, bytes calldata signature, bool paymentAllowed)
        private
        view
        returns (uint256)
    {
        SliceWebAuthn.Assertion memory assertion = _decodeAssertion(signature);

        if (
            !paymentAllowed
                && SliceWebAuthn.isPaymentAssertion(assertion.clientDataJSON, assertion.responseTypeLocation)
        ) {
            return SIG_VALIDATION_FAILED_UINT;
        }
        WebAuthnValidatorData memory webAuthnData = webAuthnValidatorStorage[account];
        return SliceWebAuthn.verifySignature(
            hash, assertion, webAuthnData.pubKeyX, webAuthnData.pubKeyY, paymentAllowed, _originPolicies()
        )
            ? SIG_VALIDATION_SUCCESS_UINT
            : SIG_VALIDATION_FAILED_UINT;
    }

    /**
     * @notice Returns the exact origin/RP pair trusted by this validator.
     * @dev Virtual solely so the local development validator can provide its
     * isolated non-production policy without adding those constants here.
     */
    function _originPolicies() internal pure virtual returns (SliceWebAuthn.OriginPolicy[] memory policies) {
        policies = new SliceWebAuthn.OriginPolicy[](1);
        policies[0] =
            SliceWebAuthn.OriginPolicy({origin: PRODUCTION_ORIGIN, rpIdHash: PRODUCTION_RP_ID_HASH, allowPort: false});
    }

    /**
     * @notice Decodes the signature ABI retained from the upstream validator.
     * @dev The legacy `usePrecompiled` field is consumed but ignored because
     * Solady selects RIP-7212 or its pinned fallback verifier.
     */
    function _decodeAssertion(bytes calldata signature)
        private
        pure
        returns (SliceWebAuthn.Assertion memory assertion)
    {
        bool usePrecompiled;
        (
            assertion.authenticatorData,
            assertion.clientDataJSON,
            assertion.responseTypeLocation,
            assertion.r,
            assertion.s,
            usePrecompiled
        ) = abi.decode(signature, (bytes, string, uint256, uint256, uint256, bool));
        usePrecompiled;
    }

    /// @notice Checks that `(x, y)` is a nonzero point on the P-256 curve.
    function _isValidPublicKey(uint256 x, uint256 y) private pure returns (bool) {
        if (x == 0 || y == 0 || x >= P256_FIELD || y >= P256_FIELD) return false;
        uint256 ySquared = mulmod(y, y, P256_FIELD);
        uint256 xSquared = mulmod(x, x, P256_FIELD);
        uint256 xCubed = mulmod(xSquared, x, P256_FIELD);
        uint256 minusThreeX = P256_FIELD - mulmod(3, x, P256_FIELD);
        return ySquared == addmod(addmod(xCubed, minusThreeX, P256_FIELD), P256_B, P256_FIELD);
    }
}
