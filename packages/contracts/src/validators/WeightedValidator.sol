// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61).
// Changes: mixed-key approvals via the shared WeightedThresholdBase; every approval (operation,
// message and install) bound to the configuration hash, a salted hash of the install data, in
// place of upstream's configuration epoch, from canonically encoded data only; Slice module
// name/domain; uninstalling an empty configuration is a no-op; upstream's GuardianAdded and
// GuardianRemoved renamed OwnerAdded and OwnerRemoved, their guardian field `owner`;
// ConfigurationInstalled and ConfigurationRemoved events; a soleOwner view. Storage layout and
// weights stay upstream's.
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
    address firstGuardian;
}

struct GuardianStorage {
    uint24 weight;
    address nextGuardian;
}

/// @title WeightedValidator
/// @author jacopo.eth
/// @notice Weighted key owners for Kernel v4 / EntryPoint v0.9.
/// @dev Install data is `abi.encode(address[] owners, uint24[] weights, uint24 threshold, bytes32 salt)`.
///      Every approval signs the configuration hash, the keccak of that data. Installing other
///      data, even the same owners under a new salt, voids every earlier approval, and every chain
///      that installed the same data accepts the same approvals, however it got there. Reinstalling
///      byte-identical data keeps them, so whoever installs picks a new salt for each change.
contract WeightedValidator is EIP712, WeightedThresholdBase, IValidator {
    /// @dev EIP712 typehash for the Proposal struct (id fixed to bytes32(0): one config per account).
    bytes32 private constant PROPOSAL_TYPEHASH =
        keccak256("Proposal(address account,bytes32 id,bytes callData,uint256 nonce,bytes32 configurationHash)");
    bytes32 private constant USER_OP_TYPEHASH =
        keccak256("WeightedUserOperation(bytes32 userOpHash,bytes32 configurationHash)");
    bytes32 private constant MESSAGE_TYPEHASH = keccak256("WeightedMessage(bytes32 hash,bytes32 configurationHash)");
    uint256 private constant REPLAYABLE_MODE_MASK = uint256(0x40) << 248;

    error ZeroWeightSigner();
    error SignersNotSorted();
    error LengthMismatch();
    error EmptyGuardians();
    error ZeroThreshold();
    error GuardianCannotBeSelf();
    error ZeroAddressGuardian();
    error ZeroWeight();
    error GuardianAlreadyEnabled();
    error ThresholdExceedsTotalWeight();
    error NonCanonicalConfiguration();

    mapping(address kernel => WeightedValidatorStorage) public weightedStorage;
    mapping(address guardian => mapping(address kernel => GuardianStorage)) public guardian;
    /// @notice The installed configuration's hash: the keccak of its install data. Zero when none is.
    mapping(address kernel => bytes32) public configurationHash;

    /// @notice An owner of `kernel`'s configuration installed, with its weight.
    event OwnerAdded(address indexed owner, address indexed kernel, uint24 weight);
    /// @notice An owner of `kernel`'s configuration removed with it.
    event OwnerRemoved(address indexed owner, address indexed kernel);
    /// @notice A configuration installed: after its owners' `OwnerAdded`, its hash,
    ///         threshold and total weight.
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
    function _guardianWeight(bytes32, address account, address signer) internal view override returns (uint256) {
        return guardian[signer][account].weight;
    }

    // ==================== install / uninstall ====================

    function onInstall(bytes calldata _data) external payable override {
        if (_isInitialized(msg.sender)) revert AlreadyInitialized(msg.sender);

        (address[] memory _guardians, uint24[] memory _weights, uint24 _threshold, bytes32 _salt) =
            abi.decode(_data, (address[], uint24[], uint24, bytes32));
        // Only the canonical encoding installs, so a configuration has one hash and unsalted or
        // padded data is refused rather than installed under a hash nobody chose.
        bytes32 configuration = keccak256(_data);
        require(
            keccak256(abi.encode(_guardians, _weights, _threshold, _salt)) == configuration, NonCanonicalConfiguration()
        );
        configurationHash[msg.sender] = configuration;
        bool logged = SliceAccount.isProxy(msg.sender);
        require(_guardians.length == _weights.length, LengthMismatch());
        require(_guardians.length > 0, EmptyGuardians());
        require(_threshold > 0, ZeroThreshold());

        // Sentinel: firstGuardian starts as the account itself and terminates the linked list.
        // No install-time sort is required; de-dup is enforced via GuardianAlreadyEnabled.
        weightedStorage[msg.sender].firstGuardian = msg.sender;
        for (uint256 i = 0; i < _guardians.length; i++) {
            require(_guardians[i] != msg.sender, GuardianCannotBeSelf());
            require(_guardians[i] != address(0), ZeroAddressGuardian());
            require(_weights[i] != 0, ZeroWeight());
            require(guardian[_guardians[i]][msg.sender].weight == 0, GuardianAlreadyEnabled());
            guardian[_guardians[i]][msg.sender] =
                GuardianStorage({weight: _weights[i], nextGuardian: weightedStorage[msg.sender].firstGuardian});
            weightedStorage[msg.sender].firstGuardian = _guardians[i];
            weightedStorage[msg.sender].totalWeight += _weights[i];
            if (logged) emit OwnerAdded(_guardians[i], msg.sender, _weights[i]);
        }
        require(_threshold <= weightedStorage[msg.sender].totalWeight, ThresholdExceedsTotalWeight());
        weightedStorage[msg.sender].threshold = _threshold;
        if (logged) {
            emit ConfigurationInstalled(
                msg.sender, configurationHash[msg.sender], _threshold, weightedStorage[msg.sender].totalWeight
            );
        }
    }

    /// @dev An empty configuration uninstalls as a no-op, so recovery's fixed
    ///      `[onUninstall, onInstall]` batch also restores an account whose root was left empty.
    ///      An empty root refuses every approval (its threshold is zero).
    function onUninstall(bytes calldata) external payable override {
        if (!_isInitialized(msg.sender)) return;
        bool logged = SliceAccount.isProxy(msg.sender);
        address currentGuardian = weightedStorage[msg.sender].firstGuardian;
        while (currentGuardian != msg.sender) {
            address nextGuardian = guardian[currentGuardian][msg.sender].nextGuardian;
            if (logged) emit OwnerRemoved(currentGuardian, msg.sender);
            delete guardian[currentGuardian][msg.sender];
            currentGuardian = nextGuardian;
        }
        delete weightedStorage[msg.sender];
        if (logged) emit ConfigurationRemoved(msg.sender, configurationHash[msg.sender]);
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

    /// @notice The owner that holds `kernel`'s configuration alone, whatever its weight: the
    ///         first owner listed, when the list ends after it. Zero for several owners or none.
    /// @dev The list ends at the account itself (see `onInstall`), and an account with none
    ///      installed lists no owner. Two storage reads.
    function soleOwner(address kernel) external view returns (address owner) {
        address first = weightedStorage[kernel].firstGuardian;
        if (first != kernel && guardian[first][kernel].nextGuardian == kernel) owner = first;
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
        // over the full userOp hash and configuration hash. See WeightedThresholdBase._verifyUserOp.
        bytes32 configuration = configurationHash[msg.sender];
        bool replayable = userOp.nonce & REPLAYABLE_MODE_MASK != 0;
        bytes32 proposalStructHash = keccak256(
            abi.encode(
                PROPOSAL_TYPEHASH, userOp.sender, bytes32(0), keccak256(userOp.callData), userOp.nonce, configuration
            )
        );
        bytes32 proposalHash = _hashForMode(proposalStructHash, replayable);
        bytes32 finalHash = _hashForMode(keccak256(abi.encode(USER_OP_TYPEHASH, userOpHash, configuration)), replayable);
        return _verifyUserOp(bytes32(0), msg.sender, proposalHash, finalHash, userOp.signature, threshold)
            ? SIG_VALIDATION_SUCCESS_UINT
            : SIG_VALIDATION_FAILED_UINT;
    }

    function _hashForMode(bytes32 structHash, bool replayable) internal view returns (bytes32) {
        return replayable ? _hashTypedDataSansChainId(structHash) : _hashTypedData(structHash);
    }

    /// @notice ERC-1271 validation, also used for Kernel's install approvals. Owners sign Kernel's
    ///         hash wrapped with the configuration hash, so a configuration change voids message
    ///         and install approvals as it voids operation approvals. The wrapper leaves out the chain:
    ///         Kernel's hash already binds the account and, unless replayable, the chain.
    ///         Strictly ascending signers, ordering checked before weight is counted.
    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata data) external view returns (bytes4) {
        uint256 threshold = weightedStorage[msg.sender].threshold;
        bytes32 bound =
            _hashTypedDataSansChainId(keccak256(abi.encode(MESSAGE_TYPEHASH, hash, configurationHash[msg.sender])));
        return _verifySorted(bytes32(0), msg.sender, bound, data, threshold) ? ERC1271_MAGICVALUE : ERC1271_INVALID;
    }
}

