import { expect, test } from "bun:test"
import { SliceWalletOperationValidationError as frameError } from "./frame"
import { SliceWalletOperationValidationError as rootError } from "./index"
import { SliceWalletOperationValidationError as protocolError } from "./protocol"
import { SliceWalletOperationValidationError as serverError } from "./server"

test("all wallet entrypoints expose the same operation validation error", () => {
  for (const ErrorClass of [rootError, frameError, protocolError]) {
    expect(ErrorClass).toBe(serverError)
    expect(new ErrorClass("invalid operation")).toBeInstanceOf(serverError)
  }
})
