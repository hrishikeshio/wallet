// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IExecutor} from "../interfaces/IERC7579Modules.sol";

interface IExecutorAccount {
    function executeFromExecutor(bytes32 mode, bytes calldata executionData) external payable returns (bytes[] memory);
}

/// @notice Lets a sub-account's configured parent execute through Kernel's executor interface.
contract ParentExecutor is IExecutor {
    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error InvalidParent();
    error Unauthorized();

    mapping(address account => address) public parent;

    event ParentSet(address indexed account, address indexed parent);

    function onInstall(bytes calldata data) external payable override {
        if (parent[msg.sender] != address(0)) revert AlreadyInitialized(msg.sender);
        address owner = abi.decode(data, (address));
        if (owner == address(0) || owner == msg.sender) revert InvalidParent();
        parent[msg.sender] = owner;
        emit ParentSet(msg.sender, owner);
    }

    function onUninstall(bytes calldata) external payable override {
        if (parent[msg.sender] == address(0)) revert NotInitialized(msg.sender);
        delete parent[msg.sender];
        emit ParentSet(msg.sender, address(0));
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == 2;
    }

    function isInitialized(address account) external view override returns (bool) {
        return parent[account] != address(0);
    }

    function execute(address account, bytes32 mode, bytes calldata executionData)
        external
        payable
        returns (bytes[] memory)
    {
        if (msg.sender != parent[account]) revert Unauthorized();
        return IExecutorAccount(account).executeFromExecutor{value: msg.value}(mode, executionData);
    }
}
