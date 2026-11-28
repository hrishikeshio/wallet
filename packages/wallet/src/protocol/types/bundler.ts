import type { Address, Hex } from "viem"
import type {
  JsonObject,
  JsonValue,
  SliceJsonRpcId,
  SliceUserOperation
} from "./userOperation"

export type SliceBundlerSendMethod =
  | "eth_sendUserOperation"
  | "eth_estimateUserOperationGas"
export type SliceBundlerHashMethod =
  | "eth_getUserOperationReceipt"
  | "eth_getUserOperationByHash"
/** A read with no parameters: the entry points it serves, or the fees it suggests. */
export type SliceBundlerReadMethod =
  | "eth_supportedEntryPoints"
  | "rundler_getUserOperationGasPrice"
  | "pimlico_getUserOperationGasPrice"
export type SliceBundlerMethod =
  | SliceBundlerSendMethod
  | SliceBundlerHashMethod
  | SliceBundlerReadMethod

export type SliceBundlerUserOperationRequest = {
  jsonrpc: "2.0"
  id?: SliceJsonRpcId
  method: SliceBundlerSendMethod
  params: [SliceUserOperation, Address]
  raw: JsonObject
}
export type SliceBundlerHashRequest = {
  jsonrpc: "2.0"
  id?: SliceJsonRpcId
  method: SliceBundlerHashMethod
  params: [Hex]
  raw: JsonObject
}
export type SliceBundlerReadRequest = {
  jsonrpc: "2.0"
  id?: SliceJsonRpcId
  method: SliceBundlerReadMethod
  params: []
  raw: JsonObject
}
export type SliceBundlerRequest =
  | SliceBundlerHashRequest
  | SliceBundlerReadRequest
  | SliceBundlerUserOperationRequest

export type SliceBundlerUserOperationAuthorizationInput = {
  chainId: number
  entryPoint: Address
  userOperation: SliceUserOperation
}
export type SliceBundlerUserOperationAuthorizer = (
  input: SliceBundlerUserOperationAuthorizationInput
) => boolean | Promise<boolean>
export type SliceBundlerRetryReason = "fee_floor" | "replacement_underpriced"
export type SliceBundlerUpstreamErrorClassifier = (error: {
  code: number
  data?: JsonValue
  message: string
}) => SliceBundlerRetryReason | null
