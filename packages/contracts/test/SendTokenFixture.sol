// SPDX-License-Identifier: MIT
pragma solidity ^0.8.36;

/// @dev Controlled local-chain fixture for the real Slice ID Send browser flow.
contract SendTokenFixture {
    string public constant name = "Send Test Token";
    string public constant symbol = "SEND";
    uint8 public immutable decimals;
    mapping(address => uint256) public balanceOf;
    bool public failTransfers;
    event Transfer(address indexed from, address indexed to, uint256 value);

    constructor(uint8 precision, address account) {
        decimals = precision;
        balanceOf[account] = 1_000_000 * 10 ** precision;
    }

    function setFailTransfers(bool fail) external { failTransfers = fail; }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(!failTransfers, "Fixture transfer rejected");
        require(balanceOf[msg.sender] >= amount, "Insufficient tokens");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}
