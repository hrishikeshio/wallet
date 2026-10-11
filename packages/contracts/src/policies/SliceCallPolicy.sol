// SPDX-License-Identifier: MIT
//
// Call-rule encoding and checking adapted from ZeroDev CallPolicy at
// 00746ff559ada1c730d0a860287c3f3b0dec31e4 (v0.0.4).
// https://github.com/zerodevapp/kernel-7579-plugins/blob/00746ff559ada1c730d0a860287c3f3b0dec31e4/policies/call-policy/src/CallPolicy.sol
// Uses the current pinned PolicyBase interface. Uninstall clears a bounded
// inventory of rule data so the same permission can be safely reinstalled.
// Keeps upstream's account-associated contiguous storage for ERC-7562;
// each encoded rule is limited to its 128 permitted payload slots.
// An explicit account installation also clears any retained configuration:
// Kernel ignores uninstall callback failure, but propagates install failure.
// The permission ABI, condition numbers, wildcard lookup and execution rules
// are unchanged. Signature authority is separately restricted by DenySignaturePolicy.

pragma solidity ^0.8.30;

import {PolicyBase} from "../kernel-7579-plugins/src/base/PolicyBase.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ExecLib} from "../kernel-v3/src/utils/ExecLib.sol";
import {ExecMode, CallType, ExecType} from "../kernel-v3/src/types/Types.sol";
import {Execution} from "../kernel-v3/src/types/Structs.sol";
import {CALLTYPE_SINGLE, CALLTYPE_BATCH, CALLTYPE_DELEGATECALL} from "../kernel-v3/src/types/Constants.sol";
import {IERC7579Account} from "../interfaces/IERC7579Account.sol";

struct Permission {
    CallType callType; // calltype can be CALLTYPE_SINGLE/CALLTYPE_DELEGATECALL
    address target;
    bytes4 selector;
    uint256 valueLimit;
    ParamRule[] rules;
}

struct ParamRule {
    ParamCondition condition;
    uint64 offset;
    bytes32[] params;
}

enum ParamCondition {
    EQUAL,
    GREATER_THAN,
    LESS_THAN,
    GREATER_THAN_OR_EQUAL,
    LESS_THAN_OR_EQUAL,
    NOT_EQUAL,
    ONE_OF
}

enum Status {
    NA,
    Live,
    Deprecated
}

contract SliceCallPolicy is PolicyBase {
    error ConfigurationTooLarge();
    uint256 public constant MAX_CALL_RULES = 64;
    uint256 public constant MAX_CONFIG_BYTES = 32_768;
    uint256 public constant MAX_CALL_RULE_BYTES = 4_096;
    error InvalidCallType();
    error InvalidCallData();
    error CallViolatesParamRule();
    error CallViolatesValueRule();

    mapping(address => uint256) public usedIds;
    mapping(bytes32 id => mapping(address => Status)) public status;
    mapping(bytes32 id => mapping(address => bytes32[])) private permissionHashes;

    function isInitialized(address wallet) external view returns (bool) {
        return usedIds[wallet] > 0;
    }

    function encodedPermissions(bytes32 id, bytes32 permissionHash, address owner) public view returns (bytes memory) {
        bytes32 slot = _permissionSlot(id, permissionHash, owner);
        bytes memory encoded;
        assembly {
            let length := sload(slot)
            encoded := mload(0x40)
            mstore(encoded, length)
            for { let cursor := 0x20 } lt(cursor, add(length, 0x20)) { cursor := add(cursor, 0x20) } {
                mstore(add(encoded, cursor), sload(add(slot, div(cursor, 0x20))))
            }
            mstore(0x40, add(encoded, add(length, 0x20)))
        }
        return encoded;
    }

    function _permissionSlot(bytes32 id, bytes32 permissionHash, address owner) private pure returns (bytes32) {
        // ERC-7562 defines associated storage as keccak(account || bytes32) + [0..128].
        return keccak256(bytes.concat(bytes32(uint256(uint160(owner))), keccak256(bytes.concat(id, permissionHash))));
    }

    function _setPermission(bytes32 id, bytes32 permissionHash, address owner, bytes memory encoded) private {
        bytes32 slot = _permissionSlot(id, permissionHash, owner);
        assembly {
            let length := mload(encoded)
            sstore(slot, length)
            for { let cursor := 0x20 } lt(cursor, add(length, 0x20)) { cursor := add(cursor, 0x20) } {
                sstore(add(slot, div(cursor, 0x20)), mload(add(encoded, cursor)))
            }
        }
    }

    function _clearPermission(bytes32 id, bytes32 permissionHash, address owner) private {
        bytes32 slot = _permissionSlot(id, permissionHash, owner);
        assembly {
            let length := sload(slot)
            for { let cursor := 0 } lt(cursor, add(length, 0x20)) { cursor := add(cursor, 0x20) } {
                sstore(add(slot, div(cursor, 0x20)), 0)
            }
        }
    }

    function checkUserOpPolicy(bytes32 id, PackedUserOperation calldata userOp)
        external
        payable
        override
        returns (uint256)
    {
        require(status[id][msg.sender] == Status.Live);
        require(bytes4(userOp.callData[0:4]) == IERC7579Account.execute.selector);
        ExecMode mode = ExecMode.wrap(bytes32(userOp.callData[4:36]));
        (CallType callType, ExecType execType,,) = ExecLib.decode(mode);
        bytes calldata executionCallData = userOp.callData; // Cache calldata here
        assembly {
            executionCallData.offset := add(
                add(executionCallData.offset, 0x24),
                calldataload(add(executionCallData.offset, 0x24))
            )
            executionCallData.length := calldataload(sub(executionCallData.offset, 0x20))
        }
        if (callType == CALLTYPE_SINGLE) {
            (address target, uint256 value, bytes calldata callData) = ExecLib.decodeSingle(executionCallData);
            bool permissionPass = _checkPermission(msg.sender, id, CALLTYPE_SINGLE, target, callData, value);
            if (!permissionPass) {
                revert CallViolatesParamRule();
            }
        } else if (callType == CALLTYPE_BATCH) {
            Execution[] calldata exec = ExecLib.decodeBatch(executionCallData);
            for (uint256 i = 0; i < exec.length; i++) {
                bool permissionPass =
                    _checkPermission(msg.sender, id, CALLTYPE_SINGLE, exec[i].target, exec[i].callData, exec[i].value);
                if (!permissionPass) {
                    revert CallViolatesParamRule();
                }
            }
        } else if (callType == CALLTYPE_DELEGATECALL) {
            address target = address(bytes20(executionCallData[0:20]));
            bytes calldata callData = executionCallData[20:];
            bool permissionPass = _checkPermission(msg.sender, id, CALLTYPE_DELEGATECALL, target, callData, 0);
            if (!permissionPass) {
                revert CallViolatesParamRule();
            }
        } else {
            revert InvalidCallType();
        }
    }

    function _checkPermission(
        address wallet,
        bytes32 id,
        CallType callType,
        address target,
        bytes calldata data,
        uint256 value
    ) internal returns (bool) {
        bytes4 _data = data.length == 0 ? bytes4(0x0) : bytes4(data[0:4]);
        bytes32 permissionHash = keccak256(abi.encodePacked(callType, target, _data));
        bytes memory encodedPermission = encodedPermissions(id, permissionHash, wallet);

        // try to find the permission with zero address which means ANY target address
        // e.g. allow to call `approve` function of `ANY` ERC20 token contracts
        if (encodedPermission.length == 0) {
            bytes32 permissionHashWithZeroAddress = keccak256(abi.encodePacked(callType, address(0), _data));
            encodedPermission = encodedPermissions(id, permissionHashWithZeroAddress, wallet);
        }

        // if still no permission found, then the call is not allowed
        if (encodedPermission.length == 0) {
            revert InvalidCallData();
        }

        (uint256 allowedValue, ParamRule[] memory rules) = abi.decode(encodedPermission, (uint256, ParamRule[]));

        if (value > allowedValue) {
            revert CallViolatesValueRule();
        }
        for (uint256 i = 0; i < rules.length; i++) {
            ParamRule memory rule = rules[i];
            bytes32 param = bytes32(data[4 + rule.offset:4 + rule.offset + 32]);
            // only ONE_OF condition can have multiple params
            if (rule.condition == ParamCondition.EQUAL && param != rule.params[0]) {
                return false;
            } else if (rule.condition == ParamCondition.GREATER_THAN && param <= rule.params[0]) {
                return false;
            } else if (rule.condition == ParamCondition.LESS_THAN && param >= rule.params[0]) {
                return false;
            } else if (rule.condition == ParamCondition.GREATER_THAN_OR_EQUAL && param < rule.params[0]) {
                return false;
            } else if (rule.condition == ParamCondition.LESS_THAN_OR_EQUAL && param > rule.params[0]) {
                return false;
            } else if (rule.condition == ParamCondition.NOT_EQUAL && param == rule.params[0]) {
                return false;
            } else if (rule.condition == ParamCondition.ONE_OF) {
                bool oneOfStatus = false;
                for (uint256 j = 0; j < rule.params.length; j++) {
                    if (param == rule.params[j]) {
                        oneOfStatus = true;
                        break;
                    }
                }
                if (!oneOfStatus) {
                    return false;
                }
            }
        }
        return true;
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

    function _parsePermission(bytes calldata _sig) internal pure returns (Permission[] calldata permissions) {
        assembly {
            permissions.offset := add(add(_sig.offset, 32), calldataload(_sig.offset))
            permissions.length := calldataload(sub(permissions.offset, 32))
        }
    }

    function _policyOninstall(bytes32 id, bytes calldata _data) internal override {
        if (_data.length > MAX_CONFIG_BYTES) revert ConfigurationTooLarge();
        Permission[] calldata permissions = _parsePermission(_data);
        if (permissions.length > MAX_CALL_RULES) revert ConfigurationTooLarge();
        if (status[id][msg.sender] == Status.Live) {
            _clearRules(id, msg.sender);
            usedIds[msg.sender]--;
        }
        uint256 storedBytes;
        for (uint256 i = 0; i < permissions.length; i++) {
            // check if the permissionHash is unique
            bytes32 permissionHash =
                keccak256(abi.encodePacked(permissions[i].callType, permissions[i].target, permissions[i].selector));
            require(encodedPermissions(id, permissionHash, msg.sender).length == 0, "duplicate permissionHash");

            // check if the params length is correct
            for (uint256 j = 0; j < permissions[i].rules.length; j++) {
                if (permissions[i].rules[j].condition != ParamCondition.ONE_OF) {
                    require(permissions[i].rules[j].params.length == 1, "only OneOf condition can have multiple params");
                }
            }

            bytes memory encoded = abi.encode(permissions[i].valueLimit, permissions[i].rules);
            if (encoded.length > MAX_CALL_RULE_BYTES) revert ConfigurationTooLarge();
            storedBytes += encoded.length;
            if (storedBytes > MAX_CONFIG_BYTES) revert ConfigurationTooLarge();
            permissionHashes[id][msg.sender].push(permissionHash);
            _setPermission(id, permissionHash, msg.sender, encoded);
        }
        status[id][msg.sender] = Status.Live;
        usedIds[msg.sender]++;
    }

    function _policyOnUninstall(bytes32 id, bytes calldata _data) internal override {
        require(status[id][msg.sender] == Status.Live);
        _clearRules(id, msg.sender);
        status[id][msg.sender] = Status.NA;
        usedIds[msg.sender]--;
    }

    function _clearRules(bytes32 id, address owner) private {
        bytes32[] storage hashes = permissionHashes[id][owner];
        for (uint256 i = 0; i < hashes.length; i++) {
            _clearPermission(id, hashes[i], owner);
        }
        delete permissionHashes[id][owner];
    }
}
