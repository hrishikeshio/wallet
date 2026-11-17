// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EIP712} from "solady/utils/EIP712.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {SIG_VALIDATION_FAILED_UINT} from "../kernel-7579-plugins/src/types/Constants.sol";
import {SliceAccount} from "src/utils/SliceAccount.sol";

struct SignatureDomain {
    bytes32 nameHash;
    bytes32 versionHash;
    address verifyingContract;
}

/// @title DomainSignaturePolicy
/// @author jacopo.eth
/// @notice An expiring permission to sign messages in selected EIP-712 domains, never operations.
/// @dev Kernel v4 passes the nested ERC-7739 digest to policies. The policy slot supplies
///      abi.encode(domainIndex, nestedTypeHash, contentsHash, replayable). Rebuilding that digest
///      binds the domain; merely trusting a domain alongside a signature would not restrict it.
///      All message types within an allowed domain are authorized. This is not a type allowlist.
///      Each id installs once per account: uninstalling retires it, so a renewal takes a new id and
///      no earlier install approval can restore a revoked permission.
contract DomainSignaturePolicy is PolicyBase {
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    struct Configuration {
        uint48 validUntil;
        uint8 domainCount;
        bool retired;
    }

    error InvalidConfiguration();
    error RetiredId(bytes32 id, address account);

    event ConfigurationInstalled(
        bytes32 indexed id, address indexed account, uint48 validUntil, SignatureDomain[] domains
    );
    event ConfigurationRemoved(bytes32 indexed id, address indexed account);

    mapping(bytes32 id => mapping(address account => Configuration)) public configuration;
    mapping(uint256 index => mapping(bytes32 id => mapping(address account => SignatureDomain))) public domains;

    function _policyOninstall(bytes32 id, bytes calldata data) internal virtual override {
        (uint48 validUntil, SignatureDomain[] memory allowed) = abi.decode(data, (uint48, SignatureDomain[]));
        _configure(id, validUntil, allowed);
    }

    function _configure(bytes32 id, uint48 validUntil, SignatureDomain[] memory allowed) internal {
        Configuration memory config = configuration[id][msg.sender];
        if (config.validUntil != 0) revert AlreadyInitialized(msg.sender);
        if (config.retired) revert RetiredId(id, msg.sender);
        if (validUntil == 0 || allowed.length == 0 || allowed.length > 8) revert InvalidConfiguration();
        configuration[id][msg.sender] = Configuration(validUntil, uint8(allowed.length), false);
        for (uint256 i; i < allowed.length; i++) {
            domains[i][id][msg.sender] = allowed[i];
        }
        if (SliceAccount.isProxy(msg.sender)) emit ConfigurationInstalled(id, msg.sender, validUntil, allowed);
    }

    function _policyOnUninstall(bytes32 id, bytes calldata) internal virtual override {
        uint256 length = configuration[id][msg.sender].domainCount;
        if (length == 0) revert NotInitialized(msg.sender);
        for (uint256 i; i < length; i++) {
            delete domains[i][id][msg.sender];
        }
        configuration[id][msg.sender] = Configuration(0, 0, true);
        if (SliceAccount.isProxy(msg.sender)) emit ConfigurationRemoved(id, msg.sender);
    }

    function checkUserOpPolicy(bytes32, PackedUserOperation calldata) external payable override returns (uint256) {
        return SIG_VALIDATION_FAILED_UINT;
    }

    function checkSignaturePolicy(bytes32 id, address, bytes32 hash, bytes calldata sig)
        external
        view
        virtual
        override
        returns (uint256)
    {
        // Only the slot's canonical encoding decodes without reverting: a malformed slot fails like a
        // wrong signature.
        if (sig.length != 128 || uint256(bytes32(sig[96:128])) > 1) return SIG_VALIDATION_FAILED_UINT;
        (uint256 index, bytes32 nestedTypeHash, bytes32 contents, bool replayable) =
            abi.decode(sig, (uint256, bytes32, bytes32, bool));
        return _checkMessage(id, hash, index, nestedTypeHash, contents, replayable);
    }

    /// @dev Whether `hash` is the account's ERC-7739 digest of `contents`, of type `nestedTypeHash`, in
    ///      the allowed domain at `index`: the expiry as validation data if it is, failure otherwise.
    function _checkMessage(
        bytes32 id,
        bytes32 hash,
        uint256 index,
        bytes32 nestedTypeHash,
        bytes32 contents,
        bool replayable
    ) internal view returns (uint256) {
        Configuration memory config = configuration[id][msg.sender];
        if (config.validUntil == 0 || index >= config.domainCount) return SIG_VALIDATION_FAILED_UINT;
        SignatureDomain memory domain = domains[index][id][msg.sender];
        bytes32 separator = keccak256(
            abi.encode(DOMAIN_TYPEHASH, domain.nameHash, domain.versionHash, block.chainid, domain.verifyingContract)
        );
        bytes32 nested = _nestedHash(nestedTypeHash, contents, replayable);
        if (keccak256(abi.encodePacked(hex"1901", separator, nested)) != hash) return SIG_VALIDATION_FAILED_UINT;
        // Kernel checks the window on ERC-1271; installation also works during ERC-4337 validation.
        return uint256(config.validUntil) << 160;
    }

    function _nestedHash(bytes32 nestedTypeHash, bytes32 contents, bool replayable) private view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address account, bytes32 salt,) =
            EIP712(msg.sender).eip712Domain();
        return replayable
            ? keccak256(
                abi.encode(nestedTypeHash, contents, keccak256(bytes(name)), keccak256(bytes(version)), account, salt)
            )
            : keccak256(
                abi.encode(
                    nestedTypeHash, contents, keccak256(bytes(name)), keccak256(bytes(version)), chainId, account, salt
                )
            );
    }
}
