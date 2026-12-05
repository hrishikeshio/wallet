// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61).
// Changes: mixed-key approvals via the shared WeightedThresholdBase; every approval (operation,
// message and install) bound to the install hash, a salted hash of the install data, in place of
// upstream's configuration epoch, from canonically encoded data only; owners added, removed and
// reweighted one at a time, adding, removing and lowering a weight keeping the install hash and
// setting the threshold or raising a weight rekeying it, a removed owner never returning; at most
// 256 owners; one approval for several operations through Merkle roots of their hashes, upstream's
// split kept (the last approval binds the full operations, the others their calls); Slice module
// name/domain; uninstalling an empty configuration is a no-op; ConfigurationInstalled and
// ConfigurationRemoved events, with a configuration hash that follows every change. Weights and
// the linked list of owners stay upstream's; the storage adds an owner count, a removed mark and
// the install and configuration hashes in place of upstream's epoch.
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
    /// @dev How many owners the list holds, at most `MAX_OWNERS`.
    uint16 ownerCount;
}

struct OwnerStorage {
    uint24 weight;
    address nextOwner;
    /// @dev Set by `removeOwner`, per owner id: a removed id is never added or installed back, so
    ///      approvals signed under it and the same install hash can never count again. A composite
    ///      key's approvals name no key, so the same members under another salt or order are
    ///      another id, which can be added, and their approvals under the same install hash count
    ///      for it.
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
///      `setThreshold`), calling this module itself. Adding and removing an owner and lowering a
///      weight keep the install hash, so the other owners' approvals stand; a removed owner's stop
///      counting with its weight. Setting the threshold or raising a weight rekeys it, so an
///      approval collected before can't count toward a threshold it didn't reach when signed.
///      `configurationHash` follows every change, as the root's state. A root holds at most
///      `MAX_OWNERS` owners, so its uninstall and every removal walk a bounded list.
///
///      An operation's signature is its owners' approvals or, prefixed with `OPERATIONS_PREFIX`,
///      approvals of two Merkle roots over several operations, each with this operation's proof:
///      `0xff, root(32), count(1), count × node(32), proposalRoot(32), count(1), count × node(32),
///      approvals`. Pairs hash in sorted order. As for one operation, the last approval signs the
///      root of the operations' final hashes, which bind their fees, and the others the root of
///      their proposal hashes, which bind their calls and nonces: the last approver chooses the
///      fees. One approval then covers the same change on several chains, each operation with its
///      fees. A signature with one approval may name its operation's proposal hash as the
///      proposal root, with no proof.
contract WeightedValidator is EIP712, WeightedThresholdBase, IValidator {
    /// @dev EIP712 typehash for the Proposal struct (id fixed to bytes32(0): one config per account).
    bytes32 private constant PROPOSAL_TYPEHASH =
        keccak256("Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 installHash)");
    bytes32 private constant USER_OP_TYPEHASH =
        keccak256("WeightedUserOperation(bytes32 userOpHash,bytes32 installHash)");
    bytes32 private constant USER_OPS_TYPEHASH = keccak256("WeightedUserOperations(bytes32 root)");
    bytes32 private constant PROPOSALS_TYPEHASH = keccak256("WeightedProposals(bytes32 root)");
    bytes32 private constant MESSAGE_TYPEHASH = keccak256("WeightedMessage(bytes32 hash,bytes32 installHash)");
    uint256 private constant REPLAYABLE_MODE_MASK = uint256(0x40) << 248;
    bytes1 private constant OPERATIONS_PREFIX = 0xff;
    uint256 public constant MAX_OWNERS = 256;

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
    error TooManyOwners();
    error ThresholdExceedsTotalWeight();
    error NonCanonicalConfiguration();

    mapping(address kernel => WeightedValidatorStorage) public weightedStorage;
    mapping(address owner => mapping(address kernel => OwnerStorage)) public owners;
    /// @notice The configuration's state: its install hash at install, then the hash of the
    ///         previous state and each owner change's call. Zero when none is installed.
    mapping(address kernel => bytes32) public configurationHash;
    /// @notice The installed configuration's install hash, which every approval signs: the keccak
    ///         of its install data, then that hashed with each call that set the threshold or
    ///         raised a weight. Zero when none is installed.
    mapping(address kernel => bytes32) public installHash;

    /// @notice An owner of `kernel`'s configuration installed, added or reweighted, with its weight.
    event OwnerAdded(address indexed owner, address indexed kernel, uint24 weight);
    /// @notice An owner of `kernel`'s configuration removed, alone or with it.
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
        bytes32 configuration = keccak256(_data);
        require(
            keccak256(abi.encode(_owners, _weights, _threshold, _salt)) == configuration, NonCanonicalConfiguration()
        );
        configurationHash[msg.sender] = configuration;
        installHash[msg.sender] = configuration;
        bool logged = SliceAccount.isProxy(msg.sender);
        require(_owners.length == _weights.length, LengthMismatch());
        require(_owners.length > 0, EmptyOwners());
        require(_threshold > 0, ZeroThreshold());
        require(_owners.length <= MAX_OWNERS, TooManyOwners());

        // Sentinel: firstOwner starts as the account itself and terminates the linked list.
        // No install-time sort is required; de-dup is enforced via OwnerAlreadyEnabled.
        weightedStorage[msg.sender].firstOwner = msg.sender;
        for (uint256 i = 0; i < _owners.length; i++) {
            require(_owners[i] != msg.sender, OwnerCannotBeSelf());
            require(_owners[i] != address(0), ZeroAddressOwner());
            require(_weights[i] != 0, ZeroWeight());
            OwnerStorage memory existing = owners[_owners[i]][msg.sender];
            require(existing.weight == 0, OwnerAlreadyEnabled());
            require(!existing.removed, OwnerWasRemoved());
            owners[_owners[i]][msg.sender] =
                OwnerStorage({weight: _weights[i], nextOwner: weightedStorage[msg.sender].firstOwner, removed: false});
            weightedStorage[msg.sender].firstOwner = _owners[i];
            weightedStorage[msg.sender].totalWeight += _weights[i];
            if (logged) emit OwnerAdded(_owners[i], msg.sender, _weights[i]);
        }
        require(_threshold <= weightedStorage[msg.sender].totalWeight, ThresholdExceedsTotalWeight());
        weightedStorage[msg.sender].threshold = _threshold;
        weightedStorage[msg.sender].ownerCount = uint16(_owners.length);
        if (logged) {
            emit ConfigurationInstalled(
                msg.sender, configurationHash[msg.sender], _threshold, weightedStorage[msg.sender].totalWeight
            );
        }
    }

    /// @dev An empty configuration uninstalls as a no-op, so recovery's fixed
    ///      `[onUninstall, onInstall]` batch also restores an account whose root was left empty.
    ///      An empty root refuses every approval (its threshold is zero). Owners `removeOwner`
    ///      took out stay marked, so they can't be installed again either.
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
        delete configurationHash[msg.sender];
        delete installHash[msg.sender];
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
    // Each change reads the caller's configuration once and writes it back once.

    /// @notice Adds `owner` to the caller's configuration with `weight`, first in its list. The
    ///         install hash, and so every approval the other owners signed, stays as it is.
    function addOwner(address owner, uint24 weight) external {
        WeightedValidatorStorage memory config = _installed();
        require(owner != msg.sender, OwnerCannotBeSelf());
        require(owner != address(0), ZeroAddressOwner());
        require(weight != 0, ZeroWeight());
        OwnerStorage memory existing = owners[owner][msg.sender];
        require(existing.weight == 0, OwnerAlreadyEnabled());
        require(!existing.removed, OwnerWasRemoved());
        require(config.ownerCount < MAX_OWNERS, TooManyOwners());
        owners[owner][msg.sender] = OwnerStorage({weight: weight, nextOwner: config.firstOwner, removed: false});
        config.firstOwner = owner;
        config.totalWeight += weight;
        config.ownerCount++;
        weightedStorage[msg.sender] = config;
        bool logged = SliceAccount.isProxy(msg.sender);
        if (logged) emit OwnerAdded(owner, msg.sender, weight);
        _changed(config, logged);
    }

    /// @notice Removes `owner` from the caller's configuration for good: its approvals stop counting
    ///         and it can't be added again. The owners left must still reach the threshold.
    function removeOwner(address owner) external {
        WeightedValidatorStorage memory config = _installed();
        OwnerStorage memory removing = owners[owner][msg.sender];
        require(removing.weight != 0, NotOwner());
        require(config.totalWeight > removing.weight, EmptyOwners());
        config.totalWeight -= removing.weight;
        config.ownerCount--;
        require(config.threshold <= config.totalWeight, ThresholdExceedsTotalWeight());
        if (config.firstOwner == owner) {
            config.firstOwner = removing.nextOwner;
        } else {
            // The list ends at the account itself and holds `owner`, whose weight isn't zero.
            address previous = config.firstOwner;
            address next = owners[previous][msg.sender].nextOwner;
            while (next != owner) {
                previous = next;
                next = owners[previous][msg.sender].nextOwner;
            }
            owners[previous][msg.sender].nextOwner = removing.nextOwner;
        }
        weightedStorage[msg.sender] = config;
        owners[owner][msg.sender] = OwnerStorage({weight: 0, nextOwner: address(0), removed: true});
        bool logged = SliceAccount.isProxy(msg.sender);
        if (logged) emit OwnerRemoved(owner, msg.sender);
        _changed(config, logged);
    }

    /// @notice Sets an owner's weight. The owners must still reach the threshold. A raised weight
    ///         rekeys the install hash, voiding every earlier approval.
    function setWeight(address owner, uint24 weight) external {
        WeightedValidatorStorage memory config = _installed();
        require(weight != 0, ZeroWeight());
        OwnerStorage memory owned = owners[owner][msg.sender];
        require(owned.weight != 0, NotOwner());
        config.totalWeight = config.totalWeight - owned.weight + weight;
        require(config.threshold <= config.totalWeight, ThresholdExceedsTotalWeight());
        weightedStorage[msg.sender] = config;
        if (weight > owned.weight) _rekey();
        owned.weight = weight;
        owners[owner][msg.sender] = owned;
        bool logged = SliceAccount.isProxy(msg.sender);
        if (logged) emit OwnerAdded(owner, msg.sender, weight);
        _changed(config, logged);
    }

    /// @notice Sets the weight the owners' approvals must reach, at most their total weight. It
    ///         rekeys the install hash, voiding every earlier approval.
    function setThreshold(uint24 threshold) external {
        WeightedValidatorStorage memory config = _installed();
        require(threshold > 0, ZeroThreshold());
        require(threshold <= config.totalWeight, ThresholdExceedsTotalWeight());
        config.threshold = threshold;
        weightedStorage[msg.sender] = config;
        _rekey();
        _changed(config, SliceAccount.isProxy(msg.sender));
    }

    /// @dev The caller's configuration, which must be installed.
    function _installed() private view returns (WeightedValidatorStorage memory config) {
        config = weightedStorage[msg.sender];
        if (config.totalWeight == 0) revert NotInitialized(msg.sender);
    }

    /// @dev A new install hash: the previous one hashed with the call that changed the account's
    ///      security, the same on every chain that applies the same changes in the same order.
    function _rekey() private {
        installHash[msg.sender] = keccak256(abi.encode(installHash[msg.sender], keccak256(msg.data)));
    }

    /// @dev A change's new state: the previous one hashed with the call that made it, the same on
    ///      every chain that applies the same changes in the same order.
    function _changed(WeightedValidatorStorage memory config, bool logged) private {
        bytes32 state = keccak256(abi.encode(configurationHash[msg.sender], keccak256(msg.data)));
        configurationHash[msg.sender] = state;
        if (logged) emit ConfigurationInstalled(msg.sender, state, config.threshold, config.totalWeight);
    }

    // ==================== validation ====================

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        payable
        override
        returns (uint256)
    {
        uint256 threshold = weightedStorage[msg.sender].threshold;
        // Split signature scheme: first N-1 sigs over the EIP712 proposalHash (id = 0), last sig
        // over the full userOp hash and install hash. See WeightedThresholdBase._verifyUserOp.
        bytes32 configuration = installHash[msg.sender];
        bool replayable = userOp.nonce & REPLAYABLE_MODE_MASK != 0;
        bytes32 finalHash = _hashForMode(keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash, configuration)), replayable);
        bytes32 proposalStructHash = keccak256(
            abi.encode(
                PROPOSAL_TYPEHASH, userOp.sender, bytes32(0), keccak256(userOp.callData), userOp.nonce, configuration
            )
        );
        bytes32 proposalHash = _hashForMode(proposalStructHash, replayable);
        if (userOp.signature.length != 0 && userOp.signature[0] == OPERATIONS_PREFIX) {
            return _verifyOperations(userOp.signature, proposalHash, finalHash, threshold)
                ? SIG_VALIDATION_SUCCESS_UINT
                : SIG_VALIDATION_FAILED_UINT;
        }
        return _verifyUserOp(bytes32(0), msg.sender, proposalHash, finalHash, userOp.signature, threshold)
            ? SIG_VALIDATION_SUCCESS_UINT
            : SIG_VALIDATION_FAILED_UINT;
    }

    /// @dev A prefixed signature: the root of final hashes and the root of proposal hashes it names,
    ///      each reached from this operation's own hash by its proof, then the approvals as for one
    ///      operation, over the roots: the last over `WeightedUserOperations(root)`, the others over
    ///      `WeightedProposals(proposalRoot)`. A malformed prefix soft-fails like a wrong signature.
    function _verifyOperations(bytes calldata signature, bytes32 proposalLeaf, bytes32 finalLeaf, uint256 threshold)
        private
        view
        returns (bool)
    {
        (bool reached, bytes32 root, uint256 next) = _merkleRoot(signature, 1, finalLeaf);
        if (!reached) return false;
        bytes32 proposalRoot;
        (reached, proposalRoot, next) = _merkleRoot(signature, next, proposalLeaf);
        if (!reached) return false;
        return _verifyUserOp(
            bytes32(0),
            msg.sender,
            _hashTypedDataSansChainId(keccak256(abi.encode(PROPOSALS_TYPEHASH, proposalRoot))),
            _hashTypedDataSansChainId(keccak256(abi.encode(USER_OPS_TYPEHASH, root))),
            signature[next:],
            threshold
        );
    }

    /// @dev The root at `offset` (`root(32), count(1), count × node(32)`), whether `leaf`'s proof
    ///      leads to it, and where what follows starts.
    function _merkleRoot(bytes calldata signature, uint256 offset, bytes32 leaf)
        private
        pure
        returns (bool reached, bytes32 root, uint256 next)
    {
        if (signature.length < offset + 33) return (false, bytes32(0), 0);
        root = bytes32(signature[offset:offset + 32]);
        next = offset + 33 + uint256(uint8(signature[offset + 32])) * 32;
        if (signature.length < next) return (false, bytes32(0), 0);
        bytes32 node = leaf;
        for (uint256 position = offset + 33; position < next; position += 32) {
            bytes32 sibling = bytes32(signature[position:position + 32]);
            node = node < sibling ? keccak256(abi.encode(node, sibling)) : keccak256(abi.encode(sibling, node));
        }
        reached = node == root;
    }

    function _hashForMode(bytes32 structHash, bool replayable) internal view returns (bytes32) {
        return replayable ? _hashTypedDataSansChainId(structHash) : _hashTypedData(structHash);
    }

    /// @notice ERC-1271 validation, also used for Kernel's install approvals. Owners sign Kernel's
    ///         hash wrapped with the install hash, so a new install, a threshold set or a weight
    ///         raised voids message and install approvals as it voids operation approvals, and
    ///         adding or removing an owner or lowering a weight keeps them. The wrapper
    ///         leaves out the chain: Kernel's hash already binds the account and, unless replayable,
    ///         the chain. Strictly ascending signers, ordering checked before weight is counted.
    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata data) external view returns (bytes4) {
        uint256 threshold = weightedStorage[msg.sender].threshold;
        bytes32 bound =
            _hashTypedDataSansChainId(keccak256(abi.encode(MESSAGE_TYPEHASH, hash, installHash[msg.sender])));
        return _verifySorted(bytes32(0), msg.sender, bound, data, threshold) ? ERC1271_MAGICVALUE : ERC1271_INVALID;
    }
}
