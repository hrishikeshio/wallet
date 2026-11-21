// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61).
// Changes: mixed-key approvals via the shared WeightedThresholdBase; every approval (operation,
// message and install) bound to the install hash, a salted hash of the install data, in place of
// upstream's configuration epoch, from canonically encoded data only; owners added, removed and
// reweighted one at a time without touching the install hash, a removed owner never returning;
// one approval for several operations through a Merkle root of their hashes; Slice module
// name/domain; uninstalling an empty configuration is a no-op; ConfigurationInstalled and
// ConfigurationRemoved events, with a configuration hash that follows every change. Weights and
// counting stay upstream's.
// Upstream's guardian names renamed for the root's owners: `owners`, `OwnerStorage`, events, errors.
// https://github.com/zerodevapp/kernel-7579-plugins/blob/a868ce8b83ec7022bed7e959453a17a12b2d4c4d/src/validators/WeightedECDSAValidator.sol
// EntryPoint v0.9 only: the final approval uses the raw userOpHash.
pragma solidity ^0.8.0;

import {EIP712} from "solady/utils/EIP712.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IValidator} from "../kernel-7579-plugins/src/interfaces/IERC7579Modules.sol";
import {WeightedThresholdBase} from "../base/WeightedThresholdBase.sol";
import {
    ERC1271_MAGICVALUE,
    ERC1271_INVALID,
    SIG_VALIDATION_FAILED_UINT,
    SIG_VALIDATION_SUCCESS_UINT,
    MODULE_TYPE_VALIDATOR
} from "../kernel-7579-plugins/src/types/Constants.sol";
import {SliceAccount} from "src/utils/SliceAccount.sol";

struct WeightedValidatorStorage {
    uint24 totalWeight;
    uint24 threshold;
    address firstOwner;
}

struct OwnerStorage {
    uint24 weight;
    address nextOwner;
    /// @dev Set by `removeOwner`. A removed owner is never added back, so approvals it signed under
    ///      the same install hash can never count again. An uninstall voids every approval by
    ///      changing the install hash instead, and clears the owners it removes.
    bool removed;
}

/// @title WeightedValidator
/// @author jacopo.eth
/// @notice Weighted key owners for Kernel v4 / EntryPoint v0.9.
/// @dev Install data is `abi.encode(address[] owners, uint24[] weights, uint24 threshold, bytes32 salt)`.
///      Every approval signs the install hash, the keccak of that data. Installing other data, even
///      the same owners under a new salt, voids every earlier approval, and every chain that
///      installed the same data accepts the same approvals, however it got there. Reinstalling
///      byte-identical data keeps them, so whoever installs picks a new salt for each install.
///
///      The account changes its owners one at a time (`addOwner`, `removeOwner`, `setWeight`,
///      `setThreshold`), calling this module itself. Those changes keep the install hash, so the
///      approvals of every other owner stand; a removed owner's approvals stop counting because its
///      weight is gone, and it can't be added or installed back. Counting always reads the current
///      weights and threshold, so approvals collected under a higher threshold may count once it
///      is lowered. `configurationHash` follows every change, as the root's state.
///
///      An operation's signature is the owners' approvals of it, or, prefixed with
///      `OPERATIONS_PREFIX`, approvals of a Merkle root over several operations' hashes with this
///      operation's proof: `0xff, root(32), count(1), count × node(32), approvals`. Pairs hash in
///      sorted order. One approval then covers the same change on several chains, each operation
///      with its own fees.
contract WeightedValidator is EIP712, WeightedThresholdBase, IValidator {
    /// @dev EIP712 typehash for the Proposal struct (id fixed to bytes32(0): one config per account).
    bytes32 private constant PROPOSAL_TYPEHASH =
        keccak256("Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 installHash)");
    bytes32 private constant USER_OP_TYPEHASH =
        keccak256("WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)");
    bytes32 private constant USER_OPS_TYPEHASH = keccak256("WeightedUserOperations(bytes32 root)");
    bytes32 private constant MESSAGE_TYPEHASH = keccak256("WeightedMessage(bytes32 hash,bytes32 installHash)");
    uint256 private constant REPLAYABLE_MODE_MASK = uint256(0x40) << 248;
    bytes1 private constant OPERATIONS_PREFIX = 0xff;

    error ZeroWeightSigner();
    error SignersNotSorted();
    error LengthMismatch();
    error EmptyOwners();
    error ZeroThreshold();
    error OwnerCannotBeSelf();
    error ZeroAddressOwner();
    error ZeroWeight();
    error OwnerAlreadyEnabled();
    error OwnerWasRemoved();
    error NotOwner();
    error ThresholdExceedsTotalWeight();
    error NonCanonicalConfiguration();

    mapping(address kernel => WeightedValidatorStorage) public weightedStorage;
    mapping(address owner => mapping(address kernel => OwnerStorage)) public owners;
    /// @notice The installed configuration's install hash: the keccak of its install data, which
    ///         every approval signs. Owner, weight and threshold changes keep it. Zero when none is.
    mapping(address kernel => bytes32) public installHash;
    /// @notice The configuration's state: the install hash at install, then the hash of the
    ///         previous state and each change's call. Zero when none is installed.
    mapping(address kernel => bytes32) public configurationHash;

    /// @notice An owner of `kernel`'s configuration added, by an install or `addOwner`, or its weight
    ///         set, with its weight.
    event OwnerAdded(address indexed owner, address indexed kernel, uint24 weight);
    /// @notice An owner of `kernel`'s configuration removed, by `removeOwner` or the uninstall.
    event OwnerRemoved(address indexed owner, address indexed kernel);
    /// @notice A configuration installed or changed: after its owners' events, its configuration
    ///         hash, threshold and total weight.
    event ConfigurationInstalled(
        address indexed kernel, bytes32 indexed configurationHash, uint24 threshold, uint24 totalWeight
    );
    /// @notice A configuration removed, after its owners' `OwnerRemoved`.
    event ConfigurationRemoved(address indexed kernel, bytes32 indexed configurationHash);

    function _domainNameAndVersion() internal pure override returns (string memory, string memory) {
        return ("WeightedValidator", "0.0.1");
    }

    function _revertZeroWeightSigner() internal pure override {
        revert ZeroWeightSigner();
    }

    function _revertSignersNotSorted() internal pure override {
        revert SignersNotSorted();
    }

    /// @notice Single-config weight lookup for the base aggregation (cfg is ignored).
    function _weightOf(bytes32, address account, address signer) internal view override returns (uint256) {
        return owners[signer][account].weight;
    }

    // ==================== install / uninstall ====================

    function onInstall(bytes calldata _data) external payable override {
        if (_isInitialized(msg.sender)) revert AlreadyInitialized(msg.sender);

        (address[] memory _owners, uint24[] memory _weights, uint24 _threshold, bytes32 _salt) =
            abi.decode(_data, (address[], uint24[], uint24, bytes32));
        // Only the canonical encoding installs, so a configuration has one hash and unsalted or
        // padded data is refused rather than installed under a hash nobody chose.
        bytes32 installed = keccak256(_data);
        require(keccak256(abi.encode(_owners, _weights, _threshold, _salt)) == installed, NonCanonicalConfiguration());
        installHash[msg.sender] = installed;
        configurationHash[msg.sender] = installed;
        require(_owners.length == _weights.length, LengthMismatch());
        require(_owners.length > 0, EmptyOwners());
        require(_threshold > 0, ZeroThreshold());

        // Sentinel: firstOwner starts as the account itself and terminates the linked list.
        // No install-time sort is required; de-dup is enforced via OwnerAlreadyEnabled.
        weightedStorage[msg.sender].firstOwner = msg.sender;
        for (uint256 i = 0; i < _owners.length; i++) {
            _link(_owners[i], _weights[i]);
        }
        require(_threshold <= weightedStorage[msg.sender].totalWeight, ThresholdExceedsTotalWeight());
        weightedStorage[msg.sender].threshold = _threshold;
        _logConfiguration();
    }

    /// @dev An empty configuration uninstalls as a no-op, so recovery's fixed
    ///      `[onUninstall, onInstall]` batch also restores an account whose root was left empty.
    ///      An empty root refuses every approval (its threshold is zero). Owners `removeOwner` took
    ///      out stay marked, so they can't be installed again either.
    function onUninstall(bytes calldata) external payable override {
        if (!_isInitialized(msg.sender)) return;
        bool logged = SliceAccount.isProxy(msg.sender);
        address currentOwner = weightedStorage[msg.sender].firstOwner;
        while (currentOwner != msg.sender) {
            address nextOwner = owners[currentOwner][msg.sender].nextOwner;
            if (logged) emit OwnerRemoved(currentOwner, msg.sender);
            delete owners[currentOwner][msg.sender];
            currentOwner = nextOwner;
        }
        delete weightedStorage[msg.sender];
        if (logged) emit ConfigurationRemoved(msg.sender, configurationHash[msg.sender]);
        delete installHash[msg.sender];
        delete configurationHash[msg.sender];
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }

    function isInitialized(address smartAccount) external view returns (bool) {
        return _isInitialized(smartAccount);
    }

    function _isInitialized(address smartAccount) internal view returns (bool) {
        return weightedStorage[smartAccount].totalWeight != 0;
    }

    // ==================== owner changes ====================

    /// @notice Adds `owner` to the caller's configuration with `weight`. The install hash, and so
    ///         every approval the other owners signed, stays as it is.
    function addOwner(address owner, uint24 weight) external {
        _requireInitialized();
        _link(owner, weight);
        _changed();
    }

    /// @notice Removes `owner` from the caller's configuration for good: its approvals stop counting
    ///         and it can't be added again. The owners left must still reach the threshold.
    function removeOwner(address owner) external {
        _requireInitialized();
        OwnerStorage memory removing = owners[owner][msg.sender];
        require(removing.weight != 0, NotOwner());
        WeightedValidatorStorage storage config = weightedStorage[msg.sender];
        require(config.totalWeight > removing.weight, EmptyOwners());
        require(config.threshold <= config.totalWeight - removing.weight, ThresholdExceedsTotalWeight());
        if (config.firstOwner == owner) {
            config.firstOwner = removing.nextOwner;
        } else {
            // The list ends at the account itself and holds at most the owners installed or added.
            address previous = config.firstOwner;
            while (owners[previous][msg.sender].nextOwner != owner) {
                previous = owners[previous][msg.sender].nextOwner;
            }
            owners[previous][msg.sender].nextOwner = removing.nextOwner;
        }
        config.totalWeight -= removing.weight;
        owners[owner][msg.sender] = OwnerStorage({weight: 0, nextOwner: address(0), removed: true});
        if (SliceAccount.isProxy(msg.sender)) emit OwnerRemoved(owner, msg.sender);
        _changed();
    }

    /// @notice Sets an owner's weight. The owners must still reach the threshold.
    function setWeight(address owner, uint24 weight) external {
        _requireInitialized();
        require(weight != 0, ZeroWeight());
        OwnerStorage storage owned = owners[owner][msg.sender];
        require(owned.weight != 0, NotOwner());
        WeightedValidatorStorage storage config = weightedStorage[msg.sender];
        uint24 totalWeight = config.totalWeight - owned.weight + weight;
        require(config.threshold <= totalWeight, ThresholdExceedsTotalWeight());
        config.totalWeight = totalWeight;
        owned.weight = weight;
        if (SliceAccount.isProxy(msg.sender)) emit OwnerAdded(owner, msg.sender, weight);
        _changed();
    }

    /// @notice Sets the weight the owners' approvals must reach, at most their total weight.
    function setThreshold(uint24 threshold) external {
        _requireInitialized();
        require(threshold > 0, ZeroThreshold());
        WeightedValidatorStorage storage config = weightedStorage[msg.sender];
        require(threshold <= config.totalWeight, ThresholdExceedsTotalWeight());
        config.threshold = threshold;
        _changed();
    }

    function _requireInitialized() private view {
        if (!_isInitialized(msg.sender)) revert NotInitialized(msg.sender);
    }

    /// @dev Puts `owner` first in the caller's list with `weight`.
    function _link(address owner, uint24 weight) private {
        require(owner != msg.sender, OwnerCannotBeSelf());
        require(owner != address(0), ZeroAddressOwner());
        require(weight != 0, ZeroWeight());
        OwnerStorage memory existing = owners[owner][msg.sender];
        require(existing.weight == 0, OwnerAlreadyEnabled());
        require(!existing.removed, OwnerWasRemoved());
        WeightedValidatorStorage storage config = weightedStorage[msg.sender];
        owners[owner][msg.sender] = OwnerStorage({weight: weight, nextOwner: config.firstOwner, removed: false});
        config.firstOwner = owner;
        config.totalWeight += weight;
        if (SliceAccount.isProxy(msg.sender)) emit OwnerAdded(owner, msg.sender, weight);
    }

    /// @dev A change's new state: the previous one hashed with the call that made it, the same on
    ///      every chain that applies the same changes in the same order.
    function _changed() private {
        configurationHash[msg.sender] = keccak256(abi.encode(configurationHash[msg.sender], keccak256(msg.data)));
        _logConfiguration();
    }

    function _logConfiguration() private {
        if (!SliceAccount.isProxy(msg.sender)) return;
        WeightedValidatorStorage memory config = weightedStorage[msg.sender];
        emit ConfigurationInstalled(msg.sender, configurationHash[msg.sender], config.threshold, config.totalWeight);
    }

    // ==================== validation ====================

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        payable
        override
        returns (uint256)
    {
        uint256 threshold = weightedStorage[msg.sender].threshold;
        bytes32 installed = installHash[msg.sender];
        bool replayable = userOp.nonce & REPLAYABLE_MODE_MASK != 0;
        bytes32 finalHash = _hashForMode(keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash, installed)), replayable);
        if (userOp.signature.length != 0 && userOp.signature[0] == OPERATIONS_PREFIX) {
            return _validateOperations(userOp.signature, finalHash, threshold)
                ? SIG_VALIDATION_SUCCESS_UINT
                : SIG_VALIDATION_FAILED_UINT;
        }
        // Split signature scheme: first N-1 sigs over the EIP712 proposalHash (id = 0), last sig
        // over the full userOp hash and install hash. See WeightedThresholdBase._verifyUserOp.
        bytes32 proposalStructHash = keccak256(
            abi.encode(
                PROPOSAL_TYPEHASH, userOp.sender, bytes32(0), keccak256(userOp.callData), userOp.nonce, installed
            )
        );
        bytes32 proposalHash = _hashForMode(proposalStructHash, replayable);
        return _verifyUserOp(bytes32(0), msg.sender, proposalHash, finalHash, userOp.signature, threshold)
            ? SIG_VALIDATION_SUCCESS_UINT
            : SIG_VALIDATION_FAILED_UINT;
    }

    /// @dev A prefixed signature: every approval signs the root it names, and its proof must lead
    ///      from this operation's final hash (`leaf`) to that root. A malformed prefix soft-fails
    ///      like a wrong signature.
    function _validateOperations(bytes calldata signature, bytes32 leaf, uint256 threshold)
        private
        view
        returns (bool)
    {
        if (signature.length < 34) return false;
        bytes32 root = bytes32(signature[1:33]);
        uint256 approvalsAt = 34 + uint256(uint8(signature[33])) * 32;
        if (signature.length < approvalsAt) return false;
        bytes32 node = leaf;
        for (uint256 offset = 34; offset < approvalsAt; offset += 32) {
            bytes32 sibling = bytes32(signature[offset:offset + 32]);
            node = node < sibling ? keccak256(abi.encode(node, sibling)) : keccak256(abi.encode(sibling, node));
        }
        if (node != root) return false;
        bytes32 approved = _hashTypedDataSansChainId(keccak256(abi.encode(USER_OPS_TYPEHASH, root)));
        return _verifySorted(bytes32(0), msg.sender, approved, signature[approvalsAt:], threshold);
    }

    function _hashForMode(bytes32 structHash, bool replayable) internal view returns (bytes32) {
        return replayable ? _hashTypedDataSansChainId(structHash) : _hashTypedData(structHash);
    }

    /// @notice ERC-1271 validation, also used for Kernel's install approvals. Owners sign Kernel's
    ///         hash wrapped with the install hash, so a new install voids message and install
    ///         approvals as it voids operation approvals, and owner changes keep them. The wrapper
    ///         leaves out the chain: Kernel's hash already binds the account and, unless replayable,
    ///         the chain. Strictly ascending signers, ordering checked before weight is counted.
    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata data) external view returns (bytes4) {
        uint256 threshold = weightedStorage[msg.sender].threshold;
        bytes32 bound =
            _hashTypedDataSansChainId(keccak256(abi.encode(MESSAGE_TYPEHASH, hash, installHash[msg.sender])));
        return _verifySorted(bytes32(0), msg.sender, bound, data, threshold) ? ERC1271_MAGICVALUE : ERC1271_INVALID;
    }
}
