// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {SIG_VALIDATION_SUCCESS_UINT} from "../kernel-7579-plugins/src/types/Constants.sol";
import {SliceAccount} from "src/utils/SliceAccount.sol";

/// @title DevicePolicy
/// @author jacopo.eth
/// @notice A device passkey's policy. It passes every user operation and every ERC-1271 signature, as
///         kernel-7579-plugins PR #61's SudoPolicy does, so the device holds the account's full
///         authority, and it logs each install and removal for a wallet account. A device's
///         permission id derives from its passkey's credential, so the log tells an indexer which
///         passkeys each chain holds as devices.
/// @dev It keeps no state and takes no configuration. Kernel removes a permission whatever its
///      modules answer, and a removal here never reverts, so every removal is logged.
contract DevicePolicy is PolicyBase {
    /// @notice A device passkey's permission installed on a wallet account.
    event DeviceInstalled(bytes32 indexed id, address indexed account);
    /// @notice A device passkey's permission removed from a wallet account.
    event DeviceRemoved(bytes32 indexed id, address indexed account);

    function checkUserOpPolicy(bytes32, PackedUserOperation calldata) external payable override returns (uint256) {
        return SIG_VALIDATION_SUCCESS_UINT;
    }

    function checkSignaturePolicy(bytes32, address, bytes32, bytes calldata) external pure override returns (uint256) {
        return SIG_VALIDATION_SUCCESS_UINT;
    }

    function _policyOninstall(bytes32 id, bytes calldata) internal override {
        if (SliceAccount.isProxy(msg.sender)) emit DeviceInstalled(id, msg.sender);
    }

    function _policyOnUninstall(bytes32 id, bytes calldata) internal override {
        if (SliceAccount.isProxy(msg.sender)) emit DeviceRemoved(id, msg.sender);
    }
}
