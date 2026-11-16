// SPDX-License-Identifier: MIT
// Adapted from zerodevapp/kernel-7579-plugins at
// 00746ff559ada1c730d0a860287c3f3b0dec31e4:
// https://github.com/zerodevapp/kernel-7579-plugins/blob/00746ff559ada1c730d0a860287c3f3b0dec31e4/policies/call-policy/src/CallPolicy.sol
// Changes: unwrap Kernel v4's executeUserOp selector before checking execute;
// bound ABI decoding, reject inactive IDs/unsupported modes, and reserve selector zero
// for empty calldata; refuse rules too large for the account's associated storage, rules
// naming the account, wildcard delegatecall rules and calls to the account; emit install
// and removal events. Storage and nonzero-selector call rules stay upstream's.
// The upstream entrypoint is not virtual, so this adaptation cannot inherit it.
pragma solidity ^0.8.0;

import "../kernel-v3/src/sdk/moduleBase/PolicyBase.sol";
import {LibBytes} from "solady/utils/LibBytes.sol";
import {LibERC7579} from "solady/accounts/LibERC7579.sol";
import "../kernel-v3/src/utils/ExecLib.sol";
import {IERC7579Account} from "../kernel-v3/src/interfaces/IERC7579Account.sol";
import {IAccountExecute} from "../interfaces/IAccountExecute.sol";

struct Permission {
    CallType callType; // CALLTYPE_SINGLE or CALLTYPE_DELEGATECALL
    address target;
    bytes4 selector; // Zero authorizes only empty calldata, never a selector-zero function.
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

/// @title ScopedCallPolicy
/// @author jacopo.eth
/// @notice Restricts a permission's calls by call type, target, selector, value and parameters.
contract ScopedCallPolicy is PolicyBase {
    /// @dev A rule's words sit at its base slot + 1..n, after the length at + 0. Keeping n within
    ///      127 keeps every word in the account's associated storage, so bundlers admit validation.
    uint256 private constant MAX_PERMISSION_BYTES = 127 * 32;

    error InvalidCallType();
    error InvalidCallData();
    error CallViolatesParamRule();
    error CallViolatesValueRule();
    error PermissionTooLarge();
    error AccountTargetNotAllowed();
    error WildcardDelegateCallNotAllowed();

    mapping(address => uint256) public usedIds;
    mapping(bytes32 id => mapping(address => Status)) public status;

    event ConfigurationInstalled(bytes32 indexed id, address indexed account, Permission[] permissions);
    event ConfigurationRemoved(bytes32 indexed id, address indexed account);

    function isInitialized(address wallet) external view override returns (bool) {
        return usedIds[wallet] > 0;
    }

    function setPermission(bytes32 _id, bytes32 _permissionHash, address _owner, bytes memory _permission) internal {
        bytes32 slot = keccak256(bytes.concat(bytes32(uint256(uint160(_owner))), keccak256(bytes.concat(_id,_permissionHash))));

        uint256 length = _permission.length;
        assembly {
            // The length goes in the base slot, each word in the slots after it.
            sstore(slot, length)
            for { let cursor := 0x20 } lt(cursor, add(length, 0x20)) { cursor := add(cursor, 0x20) } {
                sstore(add(slot, div(cursor, 0x20)), mload(add(_permission, cursor))) // slot + cursor/32
            }
        }
    }

    function encodedPermissions(bytes32 _id, bytes32 _permissionHash, address _owner) public view returns(bytes memory encoded) {
        bytes32 slot = keccak256(bytes.concat(bytes32(uint256(uint160(_owner))), keccak256(bytes.concat(_id,_permissionHash))));
        uint256 length;
        assembly {
            encoded := mload(0x40)
            length := sload(slot)
            mstore(encoded, length)
            for { let cursor := 0x20 } lt(cursor, add(length, 0x20)) { cursor := add(cursor, 0x20) } {
                mstore(add(encoded, cursor), sload(add(slot, div(cursor, 0x20))))
            }
            mstore(0x40, add(encoded, add(length, 0x20)))
        }
    }

    function checkUserOpPolicy(bytes32 id, PackedUserOperation calldata userOp)
        external
        payable
        override
        returns (uint256)
    {
        require(status[id][msg.sender] == Status.Live);
        bytes calldata opCallData = userOp.callData;
        if (bytes4(opCallData[0:4]) == IAccountExecute.executeUserOp.selector) opCallData = opCallData[4:];
        require(bytes4(opCallData[0:4]) == IERC7579Account.execute.selector);
        CallType callType;
        {
            bytes32 mode = bytes32(opCallData[4:36]);
            ExecType execType;
            (callType, execType,,) = ExecLib.decode(ExecMode.wrap(mode));
            if (mode != bytes32(bytes2(mode)) || (!(execType == EXECTYPE_DEFAULT) && !(execType == EXECTYPE_TRY))) {
                revert InvalidCallType();
            }
        }
        bytes calldata executionCallData = LibBytes.bytesInCalldata(opCallData[4:], 32);
        _checkCalls(id, callType, executionCallData);
    }

    function _checkCalls(bytes32 id, CallType callType, bytes calldata executionCallData) private {
        if (callType == CALLTYPE_SINGLE) {
            (address target, uint256 value, bytes calldata callData) = ExecLib.decodeSingle(executionCallData);
            bool permissionPass = _checkPermission(msg.sender, id, CALLTYPE_SINGLE, target, callData, value);
            if (!permissionPass) {
                revert CallViolatesParamRule();
            }
        } else if (callType == CALLTYPE_BATCH) {
            bytes32[] calldata exec = LibERC7579.decodeBatch(executionCallData);
            for (uint256 i = 0; i < exec.length; i++) {
                (address target, uint256 value, bytes calldata callData) = LibERC7579.getExecution(exec, i);
                bool permissionPass = _checkPermission(msg.sender, id, CALLTYPE_SINGLE, target, callData, value);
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
        // Install refuses rules naming the account; this also keeps wildcard rules off it.
        if (target == wallet) revert AccountTargetNotAllowed();
        if (data.length != 0 && (data.length < 4 || bytes4(data[0:4]) == bytes4(0))) {
            revert InvalidCallData();
        }
        bytes4 _data = data.length == 0 ? bytes4(0x0) : bytes4(data[0:4]);
        bytes32 permissionHash = keccak256(abi.encodePacked(callType, target, _data));
        bytes memory encodedPermission = encodedPermissions(id, permissionHash, wallet);

        // Fall back to a rule for the zero address, which matches any target
        // (for example `approve` on any ERC-20 token).
        if (encodedPermission.length == 0) {
            bytes32 permissionHashWithZeroAddress = keccak256(abi.encodePacked(callType, address(0), _data));
            encodedPermission = encodedPermissions(id,permissionHashWithZeroAddress,wallet);
        }

        // No rule matches, so the call is not allowed.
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
            // Only ONE_OF has more than one param.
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

    function _policyOninstall(bytes32 id, bytes calldata _data) internal override {
        require(status[id][msg.sender] == Status.NA);
        Permission[] memory permissions = abi.decode(_data, (Permission[]));
        for (uint256 i = 0; i < permissions.length; i++) {
            if (!(permissions[i].callType == CALLTYPE_SINGLE) && !(permissions[i].callType == CALLTYPE_DELEGATECALL)) {
                revert InvalidCallType();
            }
            if (permissions[i].selector == bytes4(0) && permissions[i].rules.length != 0) revert InvalidCallData();
            // A call to the account reaches its own configuration (installModule, setRoot), and a
            // delegatecall to any target runs any code as the account: either is root authority.
            if (permissions[i].target == msg.sender) revert AccountTargetNotAllowed();
            if (permissions[i].callType == CALLTYPE_DELEGATECALL && permissions[i].target == address(0)) {
                revert WildcardDelegateCallNotAllowed();
            }
            // Each (call type, target, selector) has one rule.
            bytes32 permissionHash =
                keccak256(abi.encodePacked(permissions[i].callType, permissions[i].target, permissions[i].selector));
            require(encodedPermissions(id, permissionHash, msg.sender).length == 0, "duplicate permissionHash");

            // Every condition except ONE_OF takes exactly one param.
            for (uint256 j = 0; j < permissions[i].rules.length; j++) {
                if (permissions[i].rules[j].condition != ParamCondition.ONE_OF) {
                    require(permissions[i].rules[j].params.length == 1, "only OneOf condition can have multiple params");
                }
            }

            bytes memory encoded = abi.encode(permissions[i].valueLimit, permissions[i].rules);
            if (encoded.length > MAX_PERMISSION_BYTES) revert PermissionTooLarge();
            setPermission(id, permissionHash, msg.sender, encoded);
        }
        status[id][msg.sender] = Status.Live;
        usedIds[msg.sender]++;
        emit ConfigurationInstalled(id, msg.sender, permissions);
    }

    function _policyOnUninstall(bytes32 id, bytes calldata _data) internal override {
        require(status[id][msg.sender] == Status.Live);
        status[id][msg.sender] = Status.Deprecated;
        usedIds[msg.sender]--;
        emit ConfigurationRemoved(id, msg.sender);
    }
}
