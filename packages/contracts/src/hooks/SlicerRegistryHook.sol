// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LibERC7579} from "solady/accounts/LibERC7579.sol";
import {IScopedExecutionHook} from "../interfaces/IERC7579Modules.sol";
import {IERC7579Account} from "../interfaces/IERC7579Account.sol";

interface ISliceCoreRegistry {
    function slicers(uint256 slicerId) external view returns (address);
}

interface ISlicerIdentity {
    function slicerId() external view returns (uint128);
}

/// @title SlicerRegistryHook
/// @author jacopo.eth
/// @notice Holds a store-management permission's executions to canonical Slicer contracts: `_addCurrencies` and
///         `release` run only on a contract SliceCore registers under the slicer id it reports, and no call goes to
///         the account itself, to a Slicer's `multicall` or to a role function.
/// @dev A Kernel v4 scoped execution hook, so Kernel runs it within `executeUserOp`, before the permission's calls,
///      and reads of the target and SliceCore happen during execution, never during validation. It checks targets
///      only: the permission's ScopedCallPolicy sets the selectors, values and parameters it may call. It checks no
///      ERC-1271 signature: the permission's signer, CosignedSessionSigner, refuses every one.
contract SlicerRegistryHook is IScopedExecutionHook {
    ISliceCoreRegistry private constant SLICE_CORE = ISliceCoreRegistry(0x5Cef0380cE0aD3DAEefef8bDb85dBDeD7965adf9);

    bytes4 private constant ADD_CURRENCIES_SELECTOR = bytes4(keccak256("_addCurrencies(address[])"));
    bytes4 private constant GRANT_ROLES_SELECTOR = bytes4(keccak256("grantRoles(bytes32,address)"));
    bytes4 private constant MULTICALL_SELECTOR = bytes4(keccak256("multicall(bytes[])"));
    bytes4 private constant RENOUNCE_ROLES_SELECTOR = bytes4(keccak256("renounceRoles(bytes32)"));
    bytes4 private constant REVOKE_ROLES_SELECTOR = bytes4(keccak256("revokeRoles(bytes32,address)"));
    bytes4 private constant SET_ROLES_SELECTOR = bytes4(keccak256("setRoles(bytes32,address)"));
    bytes4 private constant RELEASE_SELECTOR = bytes4(keccak256("release(address,address,bool)"));

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error InvalidConfiguration();
    error InvalidExecution();

    mapping(bytes32 id => mapping(address account => bool)) public initialized;
    mapping(address account => uint256) private installations;

    /// @param data The Kernel hook id alone.
    function onInstall(bytes calldata data) external payable override {
        bytes32 id = _id(data);
        if (initialized[id][msg.sender]) revert AlreadyInitialized(msg.sender);
        initialized[id][msg.sender] = true;
        installations[msg.sender]++;
    }

    /// @param data The Kernel hook id alone.
    function onUninstall(bytes calldata data) external payable override {
        bytes32 id = _id(data);
        if (!initialized[id][msg.sender]) revert NotInitialized(msg.sender);
        delete initialized[id][msg.sender];
        installations[msg.sender]--;
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == 11;
    }

    function isInitialized(address account) external view override returns (bool) {
        return installations[account] != 0;
    }

    /// @param data Kernel's `execute(bytes32 mode, bytes executionData)` calldata, as `executeUserOp` runs it.
    /// @return Empty: `postCheck` has nothing to check.
    function preCheck(bytes32 id, address, uint256, bytes calldata data)
        external
        payable
        override
        returns (bytes memory)
    {
        if (!initialized[id][msg.sender]) revert NotInitialized(msg.sender);
        if (!_allowsExecution(data)) revert InvalidExecution();
        return "";
    }

    function postCheck(bytes32, bytes calldata) external payable override {}

    function _id(bytes calldata data) private pure returns (bytes32) {
        if (data.length != 32) revert InvalidConfiguration();
        return bytes32(data);
    }

    function _allowsExecution(bytes calldata accountCallData) private view returns (bool) {
        if (accountCallData.length < 100 || bytes4(accountCallData[0:4]) != IERC7579Account.execute.selector) {
            return false;
        }

        bytes32 mode = bytes32(accountCallData[4:36]);
        bytes calldata executionData = _executionData(accountCallData);
        if (executionData.length == 0) return false;

        bytes1 callType = LibERC7579.getCallType(mode);
        if (callType == LibERC7579.CALLTYPE_SINGLE) {
            (address target,, bytes calldata data) = LibERC7579.decodeSingle(executionData);
            return _allowsCall(target, data);
        }
        if (callType == LibERC7579.CALLTYPE_BATCH) {
            bytes32[] calldata executions = LibERC7579.decodeBatch(executionData);
            for (uint256 i = 0; i < executions.length; i++) {
                (address target,, bytes calldata data) = LibERC7579.getExecution(executions, i);
                if (!_allowsCall(target, data)) return false;
            }
            return executions.length != 0;
        }
        return false;
    }

    /// @dev `execute`'s `bytes` argument, or empty when its offset or length points outside the calldata.
    function _executionData(bytes calldata accountCallData) private pure returns (bytes calldata executionData) {
        uint256 offset = uint256(bytes32(accountCallData[36:68]));
        if (offset > accountCallData.length - 36) return accountCallData[0:0];

        uint256 lengthPosition = 4 + offset;
        uint256 dataPosition = lengthPosition + 32;
        if (dataPosition > accountCallData.length) return accountCallData[0:0];

        uint256 dataLength = uint256(bytes32(accountCallData[lengthPosition:dataPosition]));
        if (dataLength > accountCallData.length - dataPosition) return accountCallData[0:0];
        return accountCallData[dataPosition:dataPosition + dataLength];
    }

    function _allowsCall(address target, bytes calldata data) private view returns (bool) {
        // A call to the account reaches its own `execute` and configuration, which this check doesn't see into.
        if (target == msg.sender) return false;
        if (data.length < 4) return true;

        bytes4 selector = bytes4(data[0:4]);
        // Slicer.multicall delegate-calls its inner payloads, so allowing the wrapper would bypass
        // the role-selector checks below.
        if (selector == MULTICALL_SELECTOR || _isRoleMutation(selector)) return false;
        if (selector != ADD_CURRENCIES_SELECTOR && selector != RELEASE_SELECTOR) {
            return true;
        }
        return _isCanonicalSlicer(target);
    }

    function _isRoleMutation(bytes4 selector) private pure returns (bool) {
        return selector == GRANT_ROLES_SELECTOR || selector == RENOUNCE_ROLES_SELECTOR
            || selector == REVOKE_ROLES_SELECTOR || selector == SET_ROLES_SELECTOR;
    }

    /// @dev Whether `target` reports a slicer id, as one ABI word, under which SliceCore registers `target` itself.
    function _isCanonicalSlicer(address target) private view returns (bool) {
        (bool identityRead, bytes32 slicerId) = _readWord(target, abi.encodeCall(ISlicerIdentity.slicerId, ()));
        if (!identityRead) return false;
        (bool registryRead, bytes32 registered) =
            _readWord(address(SLICE_CORE), abi.encodeCall(ISliceCoreRegistry.slicers, (uint256(slicerId))));
        return registryRead && address(uint160(uint256(registered))) == target;
    }

    /// @dev `target`'s answer to `data` when it is exactly one ABI word. Only that word is copied, whatever the
    ///      answer's length.
    function _readWord(address target, bytes memory data) private view returns (bool read, bytes32 word) {
        assembly ("memory-safe") {
            read := staticcall(gas(), target, add(data, 0x20), mload(data), 0x00, 0x20)
            read := and(read, eq(returndatasize(), 0x20))
            word := mload(0x00)
        }
    }
}
