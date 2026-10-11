// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

/// @notice Transaction authority does not grant ERC-1271 message authority.
/// @dev Stateless constraints remain effective after reinstall; no caller allowlist is needed.
contract DenySignaturePolicy is PolicyBase {
    error InvalidConfiguration();
    error NotInstalled();

    mapping(bytes32 id => mapping(address account => bool)) public installed;
    mapping(address account => uint256) private installedCount;

    function _policyOninstall(bytes32 id, bytes calldata data) internal override {
        if (data.length != 0) revert InvalidConfiguration();
        // Kernel ignores uninstall callback failures; the account can repair
        // retained state with an explicit install without double-counting it.
        if (installed[id][msg.sender]) return;
        installed[id][msg.sender] = true;
        installedCount[msg.sender]++;
    }

    function _policyOnUninstall(bytes32 id, bytes calldata data) internal override {
        if (data.length != 0) revert InvalidConfiguration();
        if (!installed[id][msg.sender]) revert NotInstalled();
        delete installed[id][msg.sender];
        installedCount[msg.sender]--;
    }

    function isInitialized(address account) external view returns (bool) {
        return installedCount[account] != 0;
    }

    function checkUserOpPolicy(bytes32 id, PackedUserOperation calldata) external payable override returns (uint256) {
        if (!installed[id][msg.sender]) revert NotInstalled();
        return 0;
    }

    function checkSignaturePolicy(bytes32, address, bytes32, bytes calldata) external pure override returns (uint256) {
        return 1;
    }
}
