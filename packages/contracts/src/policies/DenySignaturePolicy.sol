// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {SIG_VALIDATION_FAILED_UINT, SIG_VALIDATION_SUCCESS_UINT} from "../kernel-7579-plugins/src/types/Constants.sol";

/// @title DenySignaturePolicy
/// @author jacopo.eth
/// @notice Passes every user operation and refuses every ERC-1271 signature: a permission that
///         holds this policy runs its calls and signs no message for the account.
/// @dev kernel-7579-plugins PR #61's SudoPolicy with the signature answer inverted. It keeps no
///      state and takes no configuration, so its address among a permission's policies is the
///      whole of what it does.
contract DenySignaturePolicy is PolicyBase {
    function checkUserOpPolicy(bytes32, PackedUserOperation calldata) external payable override returns (uint256) {
        return SIG_VALIDATION_SUCCESS_UINT;
    }

    function checkSignaturePolicy(bytes32, address, bytes32, bytes calldata) external pure override returns (uint256) {
        return SIG_VALIDATION_FAILED_UINT;
    }

    function _policyOninstall(bytes32, bytes calldata) internal override {}

    function _policyOnUninstall(bytes32, bytes calldata) internal override {}
}
