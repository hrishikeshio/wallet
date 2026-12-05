// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ECDSA} from "solady/utils/ECDSA.sol";
import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";
import {ERC7913} from "../utils/ERC7913.sol";

/// @title CompositeKeyVerifier
/// @author jacopo.eth
/// @notice Checks signatures of composite keys (ERC-7913): keys made of member keys, a threshold of which must sign.
///         A device's passkey and its post-quantum key, both required, are one composite key. It holds no state, has
///         no owner and calls only the verifiers its key names.
/// @dev A key is `threshold(1) ‖ count(1) ‖ count × (length(2) ‖ member) ‖ salt`, the salt being whatever bytes follow
///      the members. A member is an Ethereum address (20 bytes), checked by `ecrecover`, or an ERC-7913 signer, a
///      verifier's address and then a key, checked by that verifier; it may be another composite key. A signature is,
///      for each member that signs, `index(1) ‖ length(2) ‖ signature`, in ascending index order, exactly
///      `threshold` of them and nothing after. Members sign the EIP-712 hash of `CompositeKeyApproval(bytes32 hash)`
///      under the domain `CompositeKeyVerifier`, version `1`, this contract's address and no chain id (the hash
///      already binds what the caller needs), so a wallet can sign it as typed data and an approval counts only under
///      this verifier. It doesn't name the key, so a passkey can sign before anyone knows which of an account's
///      devices it is: the same members' approval of a hash counts under every composite key that holds them.
///      Members are checked in the key's order, and the first that fails ends the check. A key with a member shorter
///      than an address, or the zero address, is refused, whether or not that member signs. Lengths are big-endian.
///      Malformed input is refused, not reverted on.
contract CompositeKeyVerifier is IERC7913SignatureVerifier {
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("CompositeKeyVerifier");
    bytes32 private constant VERSION_HASH = keccak256("1");
    bytes32 private constant APPROVAL_TYPEHASH = keccak256("CompositeKeyApproval(bytes32 hash)");
    uint256 private constant ADDRESS_LENGTH = 20;

    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _verify(key, hash, signature) ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
    }

    /// @dev Walks the key's members once; a signature entry is used when its index is the member's, so an entry out
    ///      of order, repeated or past the last member is never used and leaves the signature unfinished.
    function _verify(bytes calldata key, bytes32 hash, bytes calldata signature) private view returns (bool) {
        if (key.length < 2) return false;
        uint256 threshold = uint8(key[0]);
        uint256 count = uint8(key[1]);
        if (threshold == 0 || threshold > count) return false;
        bytes32 digest = keccak256(
            abi.encodePacked(
                hex"1901",
                keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, address(this))),
                keccak256(abi.encode(APPROVAL_TYPEHASH, hash))
            )
        );
        uint256 memberAt = 2;
        uint256 signatureAt;
        uint256 signed;
        for (uint256 index; index < count; index++) {
            if (key.length < memberAt + 2) return false;
            uint256 memberEnd = memberAt + 2 + uint16(bytes2(key[memberAt:memberAt + 2]));
            if (key.length < memberEnd || memberEnd - memberAt - 2 < ADDRESS_LENGTH) return false;
            if (memberEnd - memberAt - 2 == ADDRESS_LENGTH && bytes20(key[memberAt + 2:memberEnd]) == bytes20(0)) {
                return false;
            }
            if (signed < threshold && signatureAt < signature.length && uint8(signature[signatureAt]) == index) {
                if (signature.length < signatureAt + 3) return false;
                uint256 signatureEnd = signatureAt + 3 + uint16(bytes2(signature[signatureAt + 1:signatureAt + 3]));
                if (signature.length < signatureEnd) return false;
                if (!_verifies(key[memberAt + 2:memberEnd], digest, signature[signatureAt + 3:signatureEnd])) {
                    return false;
                }
                signatureAt = signatureEnd;
                signed++;
            }
            memberAt = memberEnd;
        }
        return signed == threshold && signatureAt == signature.length;
    }

    /// @dev Whether `member`, an address other than zero or a verifier and its key, signed `digest`. An address must
    ///      be what the signature recovers; a verifier must accept the signature (`ERC7913.verifies`).
    function _verifies(bytes calldata member, bytes32 digest, bytes calldata signature) private view returns (bool) {
        if (member.length == ADDRESS_LENGTH) {
            return ECDSA.tryRecoverCalldata(digest, signature) == address(bytes20(member));
        }
        return ERC7913.verifies(
            address(bytes20(member[:ADDRESS_LENGTH])),
            abi.encodeCall(IERC7913SignatureVerifier.verify, (member[ADDRESS_LENGTH:], digest, signature))
        );
    }
}
