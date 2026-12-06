import LeanSphincsVerifier.Evm

/-!
# The scheme's bytes

The statement defines a public key's bytes (`Sphincs.PublicKey.toBytes`) and lays out every hash
input; the bytes of a signature are EthLib's (`EthLib/Cryptography/Sphincs`, the layout the
contract reads): the randomizer, each FORS tree's opening (its secret, then its path from the leaf
up), then each layer from the bottom (its counter, its 64 chain values, its path from the leaf up),
7740 bytes. A digest's 16 bytes are `littleEndianBytes 16` of it, as everywhere in the statement; a
counter's 4 bytes `bigEndianBytes 4`, as the encoding hashes it. `Proofs/Bytes.lean` proves each
reading the inverse of that layout.
-/

namespace LeanSphincsVerifier

open HashSig Sphincs

/-- The number whose bytes, least significant first, are `bytes`. -/
def littleEndianNat (bytes : List UInt8) : Nat :=
  bytes.foldr (fun byte value => byte.toNat + 256 * value) 0

/-- The digest of the 16 bytes from `offset`. -/
def digestAt (bytes : List UInt8) (offset : Nat) : Digest :=
  BitVec.ofNat 128 (littleEndianNat ((bytes.drop offset).take 16))

/-- The counter of the 4 bytes from `offset`, most significant first. -/
def counterAt (bytes : List UInt8) (offset : Nat) : EncodingCounter :=
  BitVec.ofNat 32 (bigEndianNat ((bytes.drop offset).take 4))

/-- A public key of its 32 bytes: `PK.seed`, then `PK.root`. -/
def publicKeyOfBytes (key : List UInt8) : Sphincs.PublicKey := ⟨digestAt key 0, digestAt key 16⟩

/-- The message of the 32 bytes of the word the contract is given. -/
def messageOfWord (hash : Word) : Message := BitVec.ofNat 256 (littleEndianNat hash.bytes)

/-- Where layer `l`'s signature starts: after the randomizer and the FORS openings, then
`4 + 64 · 16 + 8 · 16` bytes for each layer below (the top layer, of height 10, is last). -/
def layerOffset (layer : Layer) : Nat := 4240 + 1156 * layer.val

/-- A signature of its 7740 bytes. -/
def signatureOfBytes (signature : List UInt8) : Sphincs.Signature where
  randomizer := digestAt signature 0
  forsOpening forsTree :=
    { secret := digestAt signature (16 + 176 * forsTree.val)
      path := fun level => digestAt signature (32 + 176 * forsTree.val + 16 * level.val) }
  layers layer :=
    { counter := counterAt signature (layerOffset layer)
      chainValues := fun chain => digestAt signature (layerOffset layer + 4 + 16 * chain.val)
      authenticationPath := fun level =>
        digestAt signature (layerOffset layer + 4 + 1024 + 16 * level.val) }

end LeanSphincsVerifier
