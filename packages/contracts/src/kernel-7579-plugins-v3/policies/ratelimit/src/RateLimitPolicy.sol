// Vendored from zerodevapp/kernel-7579-plugins at commit
// 00746ff559ada1c730d0a860287c3f3b0dec31e4:
// https://github.com/zerodevapp/kernel-7579-plugins/blob/00746ff559ada1c730d0a860287c3f3b0dec31e4/policies/ratelimit/src/RateLimitPolicy.sol
// No source modifications below this header.

pragma solidity ^0.8.0;

import "kernel/sdk/moduleBase/PolicyBase.sol";
import {packValidationData, ValidAfter, ValidUntil} from "kernel/types/Types.sol";

enum Status {
    NA,
    Live,
    Deprecated
}

struct RateLimitConfig {
    uint48 interval;
    uint48 count;
    ValidAfter startAt;
}

contract RateLimitPolicy is PolicyBase {
    mapping(address => uint256) public usedIds;
    mapping(bytes32 id => mapping(address => Status)) public status;
    mapping(bytes32 id => mapping(address kernel => RateLimitConfig)) public rateLimitConfigs;

    function isInitialized(address wallet) external view override returns (bool) {
        return usedIds[wallet] > 0;
    }

    function checkUserOpPolicy(bytes32 id, PackedUserOperation calldata userOp)
        external
        payable
        override
        returns (uint256)
    {
        require(status[id][msg.sender] == Status.Live);
        RateLimitConfig memory config = rateLimitConfigs[id][msg.sender];
        if (config.count == 0) {
            return 1;
        }
        rateLimitConfigs[id][msg.sender].count = config.count - 1;
        rateLimitConfigs[id][msg.sender].startAt = ValidAfter.wrap(ValidAfter.unwrap(config.startAt) + config.interval);
        return packValidationData(config.startAt, ValidUntil.wrap(0));
    }

    function checkSignaturePolicy(bytes32 id, address sender, bytes32 hash, bytes calldata sig)
        external
        view
        override
        returns (uint256)
    {
        require(status[id][msg.sender] == Status.Live);
        return 0;
    }

    function _policyOninstall(bytes32 id, bytes calldata _data) internal override {
        require(status[id][msg.sender] == Status.NA);
        uint48 delay = uint48(bytes6(_data[0:6]));
        uint48 count = uint48(bytes6(_data[6:12]));
        uint48 startAt = uint48(bytes6(_data[12:18]));
        rateLimitConfigs[id][msg.sender] = RateLimitConfig(delay, count, ValidAfter.wrap(startAt));
        status[id][msg.sender] = Status.Live;
        usedIds[msg.sender]++;
    }

    function _policyOnUninstall(bytes32 id, bytes calldata _data) internal override {
        require(status[id][msg.sender] == Status.Live);
        status[id][msg.sender] = Status.Deprecated;
        usedIds[msg.sender]--;
    }
}
