// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61):
// https://github.com/zerodevapp/kernel-7579-plugins/blob/a868ce8b83ec7022bed7e959453a17a12b2d4c4d/src/policies/GasPolicy.sol
// Changes: imports from the vendored plugin tree, and the maximum fee per gas is read where
// it is used instead of into a local, so the contract compiles without via-IR. Install and
// removal are logged for wallet accounts (src/utils/SliceAccount.sol). Storage, accounting and
// every answer stay upstream's.
pragma solidity ^0.8.0;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {UserOperationLib} from "account-abstraction/core/UserOperationLib.sol";
import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {SIG_VALIDATION_SUCCESS_UINT, SIG_VALIDATION_FAILED_UINT} from "../kernel-7579-plugins/src/types/Constants.sol";
import {SliceAccount} from "src/utils/SliceAccount.sol";

enum Status {
    NA,
    Live,
    Deprecated
}

struct GasPolicyConfig {
    uint128 allowed;
    bool enforcePaymaster;
    address allowedPaymaster;
}

/**
 * @title GasPolicy
 * @author jacopo.eth
 * @notice Caps the cumulative gas cost a permission may spend, optionally restricted to a paymaster.
 * @dev Per-(id, wallet) budget decremented on each user operation.
 */
contract GasPolicy is PolicyBase {
    error PolicyNotLive();
    error PolicyAlreadyInstalled();

    /// @notice A gas budget installed for a wallet account's permission.
    event ConfigurationInstalled(
        bytes32 indexed id, address indexed account, uint128 allowed, bool enforcePaymaster, address allowedPaymaster
    );
    /// @notice A gas budget removed from a wallet account's permission.
    event ConfigurationRemoved(bytes32 indexed id, address indexed account);

    mapping(bytes32 id => mapping(address => Status)) public status;
    mapping(bytes32 id => mapping(address => GasPolicyConfig)) public gasPolicyConfig;

    function checkUserOpPolicy(bytes32 id, PackedUserOperation calldata userOp)
        external
        payable
        override
        returns (uint256)
    {
        require(status[id][msg.sender] == Status.Live, PolicyNotLive());
        uint256 paymasterVerificationGasLimit;
        uint256 paymasterPostOpGasLimit;
        address paymaster;

        bytes calldata paymasterAndData = userOp.paymasterAndData;
        if (paymasterAndData.length != 0) {
            if (paymasterAndData.length < UserOperationLib.PAYMASTER_DATA_OFFSET) {
                return SIG_VALIDATION_FAILED_UINT;
            }
            (paymaster, paymasterVerificationGasLimit, paymasterPostOpGasLimit) =
                UserOperationLib.unpackPaymasterStaticFields(paymasterAndData);
            if (paymaster == address(0)) return SIG_VALIDATION_FAILED_UINT;
        }

        GasPolicyConfig storage config = gasPolicyConfig[id][msg.sender];
        if (config.enforcePaymaster) {
            if (paymaster == address(0)) return SIG_VALIDATION_FAILED_UINT;
            if (config.allowedPaymaster != address(0) && paymaster != config.allowedPaymaster) {
                return SIG_VALIDATION_FAILED_UINT;
            }
        }

        (uint256 verificationGasLimit, uint256 callGasLimit) = UserOperationLib.unpackUints(userOp.accountGasLimits);
        uint256 maxAmount =
            (userOp.preVerificationGas
                    + verificationGasLimit
                    + callGasLimit
                    + paymasterVerificationGasLimit
                    + paymasterPostOpGasLimit) * UserOperationLib.unpackMaxFeePerGas(userOp);
        if (maxAmount > config.allowed) {
            return SIG_VALIDATION_FAILED_UINT;
        }
        config.allowed = uint128(config.allowed - maxAmount);
        return SIG_VALIDATION_SUCCESS_UINT;
    }

    function checkSignaturePolicy(bytes32 id, address, bytes32, bytes calldata)
        external
        view
        override
        returns (uint256)
    {
        require(status[id][msg.sender] == Status.Live, PolicyNotLive());
        return SIG_VALIDATION_FAILED_UINT;
    }

    function _policyOninstall(bytes32 id, bytes calldata _data) internal override {
        require(status[id][msg.sender] == Status.NA, PolicyAlreadyInstalled());
        (uint128 allowed, bool enforcePaymaster, address allowedPaymaster) = abi.decode(_data, (uint128, bool, address));
        gasPolicyConfig[id][msg.sender] = GasPolicyConfig(allowed, enforcePaymaster, allowedPaymaster);
        status[id][msg.sender] = Status.Live;
        if (SliceAccount.isProxy(msg.sender)) {
            emit ConfigurationInstalled(id, msg.sender, allowed, enforcePaymaster, allowedPaymaster);
        }
    }

    function _policyOnUninstall(bytes32 id, bytes calldata) internal override {
        require(status[id][msg.sender] == Status.Live, PolicyNotLive());
        status[id][msg.sender] = Status.Deprecated;
        if (SliceAccount.isProxy(msg.sender)) emit ConfigurationRemoved(id, msg.sender);
    }
}
