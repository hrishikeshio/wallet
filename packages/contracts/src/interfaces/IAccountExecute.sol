// SPDX-License-Identifier: MIT
//
// Vendored from the eth-infinitism/account-abstraction dependency pinned by
// zerodevapp/kernel commit 437075d6fa371e123825a321f78f97c1161f84ac:
// https://github.com/eth-infinitism/account-abstraction/blob/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410/contracts/interfaces/IAccountExecute.sol
// Source modification below this header:
// - Remapped the PackedUserOperation import to this package's local vendored path.
// - Applied this package's Foundry formatting to the function declaration.
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

interface IAccountExecute {
    /**
     * Account may implement this execute method.
     * passing this methodSig at the beginning of callData will cause the entryPoint to pass the full UserOp (and hash)
     * to the account.
     * The account should skip the methodSig, and use the callData (and optionally, other UserOp fields)
     *
     * @param userOp              - The operation that was just validated.
     * @param userOpHash          - Hash of the user's request data.
     */
    function executeUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash) external;
}
