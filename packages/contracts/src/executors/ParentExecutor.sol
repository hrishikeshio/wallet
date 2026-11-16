// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IExecutor} from "../interfaces/IERC7579Modules.sol";

interface IExecutorAccount {
    function executeFromExecutor(bytes32 mode, bytes calldata executionData) external payable returns (bytes[] memory);
}

/// @title ParentExecutor
/// @author jacopo.eth
/// @notice Lets a sub-account's configured parent execute through Kernel's executor interface.
/// @dev Install data is abi.encode(parent, removals): the account's removal count when the link
///      was approved, zero in a creation configuration. Each uninstall raises the count, so an
///      install approval signed before a removal can no longer restore the link.
contract ParentExecutor is IExecutor {
    struct Link {
        address parent;
        uint96 removals;
    }

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error InvalidParent();
    error StaleLink(address account, uint256 removals);
    error Unauthorized();

    mapping(address account => Link) private links;

    /// @notice The account's parent changed: set on install, zero on uninstall. `removals` is the
    ///         count the next install must name.
    event ParentSet(address indexed account, address indexed parent, uint256 removals);

    function onInstall(bytes calldata data) external payable override {
        Link memory link = links[msg.sender];
        if (link.parent != address(0)) revert AlreadyInitialized(msg.sender);
        (address newParent, uint256 removals_) = abi.decode(data, (address, uint256));
        if (newParent == address(0) || newParent == msg.sender) revert InvalidParent();
        if (removals_ != link.removals) revert StaleLink(msg.sender, link.removals);
        links[msg.sender].parent = newParent;
        emit ParentSet(msg.sender, newParent, link.removals);
    }

    function onUninstall(bytes calldata) external payable override {
        Link memory link = links[msg.sender];
        if (link.parent == address(0)) revert NotInitialized(msg.sender);
        links[msg.sender] = Link(address(0), link.removals + 1);
        emit ParentSet(msg.sender, address(0), link.removals + 1);
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == 2;
    }

    function isInitialized(address account) external view override returns (bool) {
        return links[account].parent != address(0);
    }

    function parent(address account) external view returns (address) {
        return links[account].parent;
    }

    /// @notice The removal count an install approval for `account` must name.
    function removals(address account) external view returns (uint256) {
        return links[account].removals;
    }

    function execute(address account, bytes32 mode, bytes calldata executionData)
        external
        payable
        returns (bytes[] memory)
    {
        if (msg.sender != links[account].parent) revert Unauthorized();
        return IExecutorAccount(account).executeFromExecutor{value: msg.value}(mode, executionData);
    }
}
