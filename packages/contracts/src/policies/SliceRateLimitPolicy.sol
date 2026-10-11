// SPDX-License-Identifier: MIT
// Finite, spaced-operation behavior and 18-byte ABI adapted from ZeroDev at
// 00746ff559ada1c730d0a860287c3f3b0dec31e4:
// https://github.com/zerodevapp/kernel-7579-plugins/blob/00746ff559ada1c730d0a860287c3f3b0dec31e4/policies/ratelimit/src/RateLimitPolicy.sol
// Uses the current PolicyBase interface. Validation consumes the existing
// budget; only an explicit account installation resets it, including when
// Kernel ignored a failed uninstall callback.
pragma solidity ^0.8.30;

import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ValidAfter, ValidUntil, packValidationData} from "../kernel-7579-plugins/src/types/Types.sol";

enum RateLimitStatus {
    NA,
    Live,
    Deprecated
}

struct RateLimitConfig {
    uint48 interval;
    uint48 count;
    ValidAfter startAt;
}

contract SliceRateLimitPolicy is PolicyBase {
    mapping(address => uint256) public usedIds;
    mapping(bytes32 id => mapping(address => RateLimitStatus)) public status;
    mapping(bytes32 id => mapping(address => RateLimitConfig)) public rateLimitConfigs;

    function isInitialized(address wallet) external view returns (bool) {
        return usedIds[wallet] > 0;
    }

    function checkUserOpPolicy(bytes32 id, PackedUserOperation calldata) external payable override returns (uint256) {
        require(status[id][msg.sender] == RateLimitStatus.Live);
        RateLimitConfig memory config = rateLimitConfigs[id][msg.sender];
        if (config.count == 0) return 1;
        rateLimitConfigs[id][msg.sender].count = config.count - 1;
        rateLimitConfigs[id][msg.sender].startAt = ValidAfter.wrap(ValidAfter.unwrap(config.startAt) + config.interval);
        return packValidationData(config.startAt, ValidUntil.wrap(0));
    }

    function checkSignaturePolicy(bytes32 id, address, bytes32, bytes calldata)
        external
        view
        override
        returns (uint256)
    {
        require(status[id][msg.sender] == RateLimitStatus.Live);
        return 0;
    }

    function _policyOninstall(bytes32 id, bytes calldata data) internal override {
        uint48 interval = uint48(bytes6(data[0:6]));
        uint48 count = uint48(bytes6(data[6:12]));
        uint48 startAt = uint48(bytes6(data[12:18]));
        rateLimitConfigs[id][msg.sender] = RateLimitConfig(interval, count, ValidAfter.wrap(startAt));
        if (status[id][msg.sender] != RateLimitStatus.Live) usedIds[msg.sender]++;
        status[id][msg.sender] = RateLimitStatus.Live;
    }

    function _policyOnUninstall(bytes32 id, bytes calldata) internal override {
        require(status[id][msg.sender] == RateLimitStatus.Live);
        delete rateLimitConfigs[id][msg.sender];
        status[id][msg.sender] = RateLimitStatus.NA;
        usedIds[msg.sender]--;
    }
}
