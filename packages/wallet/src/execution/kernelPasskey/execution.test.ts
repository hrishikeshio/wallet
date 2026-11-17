import { describe, expect, it } from "bun:test"
import {
  getKernelNonceValidation,
  isKernelRootValidationNonce
} from "../../protocol/index"

const buildKernelNonce = ({
  mode,
  validatorAddress,
  validatorType
}: {
  mode: bigint
  validatorAddress: bigint
  validatorType: bigint
}) => (mode << 248n) | (validatorType << 240n) | (validatorAddress << 80n) | 7n

describe("kernel nonce validation parsing", () => {
  it("identifies root (passkey) validation nonces", () => {
    expect(
      isKernelRootValidationNonce(
        buildKernelNonce({ mode: 0n, validatorAddress: 0n, validatorType: 0n })
      )
    ).toBe(true)
  })

  it("identifies enable-mode and permission-validator nonces as non-root", () => {
    const validatorAddress = 0x7ab16ff354acb328452f1d445b3ddee9a91e9e69n

    const enableNonce = buildKernelNonce({
      mode: 1n,
      validatorAddress,
      validatorType: 2n
    })
    expect(isKernelRootValidationNonce(enableNonce)).toBe(false)

    const permissionNonce = buildKernelNonce({
      mode: 0n,
      validatorAddress,
      validatorType: 2n
    })
    expect(isKernelRootValidationNonce(permissionNonce)).toBe(false)

    const parsed = getKernelNonceValidation(permissionNonce)
    expect(parsed.validationMode).toBe(0)
    expect(parsed.validationType).toBe(2)
    expect(parsed.permissionId).toBe("0x7ab16ff3")
  })
})
