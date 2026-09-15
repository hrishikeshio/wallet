const bidiControls = /[\u202a-\u202e\u2066-\u2069]/u

const isControlCharacter = (character: string) => {
  const code = character.charCodeAt(0)
  return code <= 31 || (code >= 127 && code <= 159)
}

export const parseSliceWalletTokenName = (value: string) => {
  const name = value.trim()
  return name.length > 0 &&
    [...name].length <= 128 &&
    ![...name].some(isControlCharacter) &&
    !bidiControls.test(name)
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
