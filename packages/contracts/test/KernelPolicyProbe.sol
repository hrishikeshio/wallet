// SPDX-License-Identifier: MIT
pragma solidity ^0.8.36;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

interface IKernelValidationState {
    struct ValidationInfo {
        uint32 nonce;
        bool installed;
        address scopedExecutionHook;
        address signer;
        address[] policies;
    }

    function isModuleInstalled(uint256 moduleTypeId, address module, bytes calldata additionalContext)
        external
        view
        returns (bool);

    function validationInfo(bytes21 vId) external view returns (ValidationInfo memory);
}

/// @dev Local-chain fixture for the Kernel v4 fork tests, installed as a
/// permission policy (and optionally as its signer). It records what the
/// account reports about the permission whenever Kernel runs its uninstall
/// callback, and returns the validity window it was installed with for
/// ERC-1271 checks. Slice prefixes every permission module's data with its
/// right-padded four-byte permission id.
contract KernelPolicyProbe {
    struct UninstallSnapshot {
        bool policyInstalled;
        bool signerInstalled;
        bool validationInstalled;
    }

    struct ValidityWindow {
        uint48 validAfter;
        uint48 validUntil;
    }

    mapping(address account => UninstallSnapshot[]) private _snapshots;
    mapping(address account => mapping(bytes4 permissionId => ValidityWindow)) private _windows;

    /// @param data `permissionId (32 bytes) ‖ [abi.encode(uint48 validAfter, uint48 validUntil)]`
    function onInstall(bytes calldata data) external payable {
        if (data.length == 96) {
            (uint48 validAfter, uint48 validUntil) = abi.decode(data[32:], (uint48, uint48));
            _windows[msg.sender][bytes4(data[0:4])] = ValidityWindow(validAfter, validUntil);
        }
    }

    function onUninstall(bytes calldata data) external payable {
        bytes4 permissionId = bytes4(data[0:4]);
        IKernelValidationState account = IKernelValidationState(msg.sender);
        bytes memory context = abi.encodePacked(permissionId);
        bytes21 validationId = bytes21(abi.encodePacked(bytes1(0x02), permissionId));
        _snapshots[msg.sender].push(
            UninstallSnapshot({
                policyInstalled: account.isModuleInstalled(5, address(this), context),
                signerInstalled: account.isModuleInstalled(6, address(this), context),
                validationInstalled: account.validationInfo(validationId).installed
            })
        );
    }

    function snapshots(address account) external view returns (UninstallSnapshot[] memory) {
        return _snapshots[account];
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 5 || moduleTypeId == 6;
    }

    function isInitialized(address) external pure returns (bool) {
        return true;
    }

    function checkUserOpPolicy(bytes32, PackedUserOperation calldata) external payable returns (uint256) {
        return 0;
    }

    function checkSignaturePolicy(bytes32 id, address, bytes32, bytes calldata) external view returns (uint256) {
        ValidityWindow memory window = _windows[msg.sender][bytes4(id)];
        return uint256(window.validAfter) << 208 | uint256(window.validUntil) << 160;
    }

    function checkUserOpSignature(bytes32, PackedUserOperation calldata, bytes32) external payable returns (uint256) {
        return 1;
    }

    function checkSignature(bytes32, address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}
