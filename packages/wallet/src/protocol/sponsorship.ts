/**
 * Whether a paymaster pays for a UserOperation. One that names no paymaster,
 * or the zero address, is charged to the account itself.
 */
export const isSliceWalletUserOperationSponsored = ({
  paymaster
}: {
  paymaster?: string | null
}) =>
  paymaster !== undefined && paymaster !== null && !/^0x0*$/i.test(paymaster)
