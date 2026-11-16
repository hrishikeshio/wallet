// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IExecutor} from "../interfaces/IERC7579Modules.sol";
import {SliceAccount} from "src/utils/SliceAccount.sol";

interface IExecutorAccount {
    function executeFromExecutor(bytes32 mode, bytes calldata executionData) external payable returns (bytes[] memory);
}

/// @title ParentExecutor
/// @author jacopo.eth
/// @notice Lets a sub-account's configured parent execute through Kernel's executor interface.
/// @dev Install data is abi.encode(parent, generation): the account's link generation when the
///      link was approved, zero in a creation configuration. Each uninstall moves the generation to
///      a hash of the chain, the account and the previous generation, so no install approval signed
///      before a removal can restore the link: not on this chain, and not one that a chain-agnostic
///      approval signed for another chain's later generation would match.
contract ParentExecutor is IExecutor {
    struct Link {
        address parent;
        uint96 generation;
    }

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error InvalidParent();
    error StaleLink(address account, uint256 generation);
    error Unauthorized();

    mapping(address account => Link) private links;

    /// @notice The account's parent changed: set on install, zero on uninstall. On install,
    ///         `generation` is the one the install named; on uninstall, the new generation, which the
    ///         next install must name.
    event ParentSet(address indexed account, address indexed parent, uint256 generation);

    function onInstall(bytes calldata data) external payable override {
        Link memory link = links[msg.sender];
        if (link.parent != address(0)) revert AlreadyInitialized(msg.sender);
        (address newParent, uint256 generation_) = abi.decode(data, (address, uint256));
        if (newParent == address(0) || newParent == msg.sender) revert InvalidParent();
        if (generation_ != link.generation) revert StaleLink(msg.sender, link.generation);
        links[msg.sender].parent = newParent;
        if (SliceAccount.isProxy(msg.sender)) emit ParentSet(msg.sender, newParent, link.generation);
    }

    function onUninstall(bytes calldata) external payable override {
        Link memory link = links[msg.sender];
        if (link.parent == address(0)) revert NotInitialized(msg.sender);
        uint96 next = uint96(uint256(keccak256(abi.encode(block.chainid, msg.sender, link.generation))));
        links[msg.sender] = Link(address(0), next);
        if (SliceAccount.isProxy(msg.sender)) emit ParentSet(msg.sender, address(0), next);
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

    /// @notice The link generation an install approval for `account` on this chain must name.
    function generation(address account) external view returns (uint256) {
        return links[account].generation;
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
