// SPDX-License-Identifier: MIT
// Timestamp behavior and ABI adapted from ZeroDev at
// 00746ff559ada1c730d0a860287c3f3b0dec31e4:
// https://github.com/zerodevapp/kernel-7579-plugins/blob/00746ff559ada1c730d0a860287c3f3b0dec31e4/policies/timestamp/src/TimestampPolicy.sol
// Uses the current PolicyBase interface and permits an explicit owner reinstall,
// including when Kernel ignored a failed uninstall callback.
pragma solidity ^0.8.30;

import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ValidAfter, ValidUntil, packValidationData} from "../kernel-7579-plugins/src/types/Types.sol";

enum TimestampStatus {
    NA,
    Live,
    Deprecated
}

struct TimestampPolicyConfig {
    ValidAfter validAfter;
    ValidUntil validUntil;
}

contract SliceTimestampPolicy is PolicyBase {
    mapping(address => uint256) public usedIds;
    mapping(bytes32 id => mapping(address => TimestampStatus)) public status;
    mapping(bytes32 id => mapping(address => TimestampPolicyConfig)) public timestampPolicyConfig;

    function isInitialized(address wallet) external view returns (bool) {
        return usedIds[wallet] > 0;
    }

    function checkUserOpPolicy(bytes32 id, PackedUserOperation calldata) external payable override returns (uint256) {
        require(status[id][msg.sender] == TimestampStatus.Live);
        TimestampPolicyConfig memory config = timestampPolicyConfig[id][msg.sender];
        return packValidationData(config.validAfter, config.validUntil);
    }

    function checkSignaturePolicy(bytes32 id, address, bytes32, bytes calldata)
        external
        view
        override
        returns (uint256)
    {
        require(status[id][msg.sender] == TimestampStatus.Live);
        return 0;
    }

    function _policyOninstall(bytes32 id, bytes calldata data) internal override {
        (ValidAfter validAfter, ValidUntil validUntil) = abi.decode(data, (ValidAfter, ValidUntil));
        timestampPolicyConfig[id][msg.sender] = TimestampPolicyConfig(validAfter, validUntil);
        if (status[id][msg.sender] != TimestampStatus.Live) usedIds[msg.sender]++;
        status[id][msg.sender] = TimestampStatus.Live;
    }

    function _policyOnUninstall(bytes32 id, bytes calldata) internal override {
        require(status[id][msg.sender] == TimestampStatus.Live);
        delete timestampPolicyConfig[id][msg.sender];
        status[id][msg.sender] = TimestampStatus.NA;
        usedIds[msg.sender]--;
    }
}
