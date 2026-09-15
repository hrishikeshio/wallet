const unsafeTokenNameCharacters = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u

export const parseSliceWalletTokenName = (value: string) => {
  const name = value.trim()
  return name.length > 0 &&
    [...name].length <= 128 &&
    !unsafeTokenNameCharacters.test(name)
    ? name
    : null
}

export const parseSliceWalletTokenSymbol = (value: string) => {
  const symbol = value.trim()
  return symbol.length > 0 &&
    symbol.length <= 32 &&
    [...symbol].every((character) => {
      // Symbols are security-sensitive labels, so reject whitespace,
      // control characters, and non-ASCII homoglyphs.
      const code = character.charCodeAt(0)
      return code >= 33 && code <= 126
    })
    ? symbol
    : null
}
