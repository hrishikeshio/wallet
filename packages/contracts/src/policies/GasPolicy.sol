// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// a868ce8b83ec7022bed7e959453a17a12b2d4c4d (PR #61):
// https://github.com/zerodevapp/kernel-7579-plugins/blob/a868ce8b83ec7022bed7e959453a17a12b2d4c4d/src/policies/GasPolicy.sol
// Changes: imports from the vendored plugin tree, and the maximum fee per gas is read where
// it is used instead of into a local, so the contract compiles without via-IR. Install and
// removal are logged for wallet accounts (src/utils/SliceAccount.sol). Without an enforced
// paymaster, an operation a paymaster pays costs the budget nothing: the budget bounds what the
// account pays. An optional period makes the budget refill each period: the operation's nonce key,
// which the permission's signer signs, names its period, and the policy returns that period's time
// window, since validation can't read the clock. Period zero keeps upstream's budget for the
// permission's whole life.
pragma solidity ^0.8.0;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {UserOperationLib} from "account-abstraction/core/UserOperationLib.sol";
import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {SIG_VALIDATION_SUCCESS_UINT, SIG_VALIDATION_FAILED_UINT} from "../kernel-7579-plugins/src/types/Constants.sol";
import {packValidationData, ValidAfter, ValidUntil} from "../kernel-7579-plugins/src/types/Types.sol";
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
    /// @dev Zero: `allowed` is what is left for the permission's life. Otherwise `allowed` is each
    ///      period's budget, and `spent` what period `window` has spent of it.
    uint48 period;
    uint48 window;
    uint128 spent;
}

/**
 * @title GasPolicy
 * @author jacopo.eth
 * @notice Caps the gas cost a permission may make its account pay, for its whole life or each
 *         period, or restricts it to a paymaster.
 * @dev Per-(id, wallet) budget charged each operation's maximum cost. A periodic budget's operation
 *      names its period, `block.timestamp / period`, in nonce bytes 6 to 11, after Kernel's mode,
 *      type and permission id: Kernel reads a permission nonce's id alone, so those bytes only key
 *      the operation's EntryPoint sequence, and the signer signs them with the rest of the nonce.
 */
contract GasPolicy is PolicyBase {
    error PolicyNotLive();
    error PolicyAlreadyInstalled();

    /// @notice A gas budget installed for a wallet account's permission.
    event ConfigurationInstalled(
        bytes32 indexed id,
        address indexed account,
        uint128 allowed,
        bool enforcePaymaster,
        address allowedPaymaster,
        uint48 period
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
        } else if (paymaster != address(0)) {
            // The paymaster pays, from its own deposit: the account pays nothing.
            return SIG_VALIDATION_SUCCESS_UINT;
        }

        (uint256 verificationGasLimit, uint256 callGasLimit) = UserOperationLib.unpackUints(userOp.accountGasLimits);
        uint256 maxAmount =
            (userOp.preVerificationGas
                    + verificationGasLimit
                    + callGasLimit
                    + paymasterVerificationGasLimit
                    + paymasterPostOpGasLimit) * UserOperationLib.unpackMaxFeePerGas(userOp);
        uint48 period = config.period;
        if (period == 0) {
            if (maxAmount > config.allowed) {
                return SIG_VALIDATION_FAILED_UINT;
            }
            config.allowed = uint128(config.allowed - maxAmount);
            return SIG_VALIDATION_SUCCESS_UINT;
        }
        uint48 window = uint48(userOp.nonce >> 160);
        uint256 start = uint256(window) * period;
        uint256 end = start + period - 1;
        // EntryPoint reads a bound from 2^47 up as a block number, not a time, and an end of zero
        // (a one-second period's first) as no end at all.
        if (window < config.window || end == 0 || end >= 1 << 47) {
            return SIG_VALIDATION_FAILED_UINT;
        }
        uint256 spent = window == config.window ? config.spent : 0;
        if (maxAmount > config.allowed - spent) {
            return SIG_VALIDATION_FAILED_UINT;
        }
        config.window = window;
        config.spent = uint128(spent + maxAmount);
        // EntryPoint takes the operation only within the period it was charged to, its first second
        // included: it takes an operation strictly after `validAfter`.
        return packValidationData(ValidAfter.wrap(uint48(start == 0 ? 0 : start - 1)), ValidUntil.wrap(uint48(end)));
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
        (uint128 allowed, bool enforcePaymaster, address allowedPaymaster, uint48 period) =
            abi.decode(_data, (uint128, bool, address, uint48));
        gasPolicyConfig[id][msg.sender] = GasPolicyConfig(allowed, enforcePaymaster, allowedPaymaster, period, 0, 0);
        status[id][msg.sender] = Status.Live;
        if (SliceAccount.isProxy(msg.sender)) {
            emit ConfigurationInstalled(id, msg.sender, allowed, enforcePaymaster, allowedPaymaster, period);
        }
    }

    function _policyOnUninstall(bytes32 id, bytes calldata) internal override {
        require(status[id][msg.sender] == Status.Live, PolicyNotLive());
        status[id][msg.sender] = Status.Deprecated;
        if (SliceAccount.isProxy(msg.sender)) emit ConfigurationRemoved(id, msg.sender);
    }
}
