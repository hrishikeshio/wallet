import { type Hex, type TransactionReceipt, zeroAddress, zeroHash } from "viem"

/** A successful transaction's receipt with no logs, for tests. */
export const createTestTransactionReceipt = (
  transactionHash: Hex
): TransactionReceipt => ({
  blockHash: zeroHash,
  blockNumber: 1n,
  contractAddress: null,
  cumulativeGasUsed: 21_000n,
  effectiveGasPrice: 1n,
  from: zeroAddress,
  gasUsed: 21_000n,
  logs: [],
  logsBloom: `0x${"0".repeat(512)}`,
  status: "success",
  to: zeroAddress,
  transactionHash,
  transactionIndex: 0,
  type: "eip1559"
})
