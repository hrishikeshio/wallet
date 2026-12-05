// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";

/// @dev ERC-7562's validation rules, checked on the opcodes a call executed
///      (`vm.startDebugTraceRecording`) the way a bundler's tracer checks them: the frames of one
///      module, against the account whose operation is being validated.
///
///      Storage (STO-021): a module that is no entity of the operation may touch only slots
///      associated with the account, which are the slot equal to its address and
///      `keccak(account || x) + n`. The preimages are the `KECCAK256` inputs of the whole trace
///      that start with the padded account, as ERC-4337 bundlers collect them. ERC-7562 lets `n`
///      range over 0..128; its reference bundler takes 0..127, so that is the range held to here.
///
///      Opcodes: none that reads the environment (OP-011) or a balance (OP-080), and `GAS` only
///      right before a call (OP-012). Accounts: no call or `EXTCODE*` to an address without code
///      (OP-041), precompiles aside.
library Erc7562Trace {
    uint256 internal constant ASSOCIATED_SLOTS = 128;

    uint8 private constant KECCAK256 = 0x20;
    uint8 private constant BALANCE = 0x31;
    uint8 private constant EXTCODESIZE = 0x3b;
    uint8 private constant EXTCODECOPY = 0x3c;
    uint8 private constant EXTCODEHASH = 0x3f;
    uint8 private constant ORIGIN = 0x32;
    uint8 private constant GASPRICE = 0x3a;
    uint8 private constant BLOCKHASH = 0x40;
    uint8 private constant BLOBBASEFEE = 0x4a;
    uint8 private constant SLOAD = 0x54;
    uint8 private constant SSTORE = 0x55;
    uint8 private constant GAS = 0x5a;
    uint8 private constant TLOAD = 0x5c;
    uint8 private constant TSTORE = 0x5d;
    uint8 private constant CREATE = 0xf0;
    uint8 private constant CALL = 0xf1;
    uint8 private constant CALLCODE = 0xf2;
    uint8 private constant DELEGATECALL = 0xf4;
    uint8 private constant CREATE2 = 0xf5;
    uint8 private constant STATICCALL = 0xfa;
    uint8 private constant INVALID = 0xfe;
    uint8 private constant SELFDESTRUCT = 0xff;

    /// @dev What one module did, and the first rule it broke, if any.
    struct Report {
        uint256 reads;
        uint256 writes;
        bool touchedUnassociatedStorage;
        bytes32 unassociatedSlot;
        bool usedBlockedOpcode;
        uint8 blockedOpcode;
        bool touchedEmptyAccount;
        address emptyAccount;
    }

    function inspect(Vm.DebugStep[] memory steps, address account, address module)
        internal
        view
        returns (Report memory report)
    {
        bytes32[] memory bases = _associatedBases(steps, account);
        for (uint256 i = 0; i < steps.length; i++) {
            if (steps[i].contractAddr != module) continue;
            uint8 opcode = steps[i].opcode;
            if (opcode == SLOAD || opcode == SSTORE || opcode == TLOAD || opcode == TSTORE) {
                if (opcode == SSTORE || opcode == TSTORE) report.writes++;
                else report.reads++;
                bytes32 slot = bytes32(steps[i].stack[0]);
                if (!report.touchedUnassociatedStorage && !_isAssociated(slot, account, bases)) {
                    report.touchedUnassociatedStorage = true;
                    report.unassociatedSlot = slot;
                }
            } else if (!report.usedBlockedOpcode && _isBlocked(steps, i)) {
                report.usedBlockedOpcode = true;
                report.blockedOpcode = opcode;
            }
            address target = _accountTouched(steps[i]);
            if (
                !report.touchedEmptyAccount && target != address(0) && target.code.length == 0 && !_isPrecompile(target)
            ) {
                report.touchedEmptyAccount = true;
                report.emptyAccount = target;
            }
        }
    }

    /// @dev `keccak(account || x)` for every hashed input of the trace that starts with the account.
    function _associatedBases(Vm.DebugStep[] memory steps, address account)
        private
        pure
        returns (bytes32[] memory bases)
    {
        bytes32 padded = bytes32(uint256(uint160(account)));
        uint256 count;
        for (uint256 pass = 0; pass < 2; pass++) {
            if (pass == 1) bases = new bytes32[](count);
            count = 0;
            for (uint256 i = 0; i < steps.length; i++) {
                bytes memory input = steps[i].memoryInput;
                if (steps[i].opcode != KECCAK256 || input.length < 32 || input.length >= 512) continue;
                bytes32 head;
                assembly ("memory-safe") {
                    head := mload(add(input, 0x20))
                }
                if (head != padded) continue;
                if (pass == 1) bases[count] = keccak256(input);
                count++;
            }
        }
    }

    function _isAssociated(bytes32 slot, address account, bytes32[] memory bases) private pure returns (bool) {
        if (slot == bytes32(uint256(uint160(account)))) return true;
        for (uint256 i = 0; i < bases.length; i++) {
            if (uint256(slot) >= uint256(bases[i]) && uint256(slot) - uint256(bases[i]) < ASSOCIATED_SLOTS) {
                return true;
            }
        }
        return false;
    }

    /// @dev The address a call or `EXTCODE*` reaches, or address(0) for any other opcode.
    function _accountTouched(Vm.DebugStep memory step) private pure returns (address) {
        uint8 opcode = step.opcode;
        if (opcode == EXTCODESIZE || opcode == EXTCODECOPY || opcode == EXTCODEHASH) {
            return address(uint160(step.stack[0]));
        }
        if (opcode == CALL || opcode == CALLCODE || opcode == DELEGATECALL || opcode == STATICCALL) {
            return address(uint160(step.stack[1]));
        }
        return address(0);
    }

    /// @dev Ethereum's precompiles through Prague, and P-256's at 0x100 (RIP-7212).
    function _isPrecompile(address target) private pure returns (bool) {
        uint160 value = uint160(target);
        return (value >= 0x01 && value <= 0x11) || value == 0x100;
    }

    function _isBlocked(Vm.DebugStep[] memory steps, uint256 index) private pure returns (bool) {
        uint8 opcode = steps[index].opcode;
        if (opcode == GAS) {
            if (index + 1 == steps.length) return true;
            uint8 next = steps[index + 1].opcode;
            return next != CALL && next != CALLCODE && next != DELEGATECALL && next != STATICCALL;
        }
        // The balance opcodes of an unstaked entity, ORIGIN, GASPRICE, the block's 0x40..0x4a
        // (CHAINID, 0x46, aside), contract creation, INVALID and SELFDESTRUCT.
        return opcode == BALANCE || opcode == ORIGIN || opcode == GASPRICE
            || (opcode >= BLOCKHASH && opcode <= BLOBBASEFEE && opcode != 0x46) || opcode == CREATE || opcode == CREATE2
            || opcode == INVALID || opcode == SELFDESTRUCT;
    }
}
