import Statement.LeanSphincs

/-!
# Words, calldata, memory and `KECCAK256`

What the verifier's code reads and writes, as the EVM defines it. A word is 256 bits, its 32 bytes
most significant first (`Word.bytes`, the statement's `Sphincs.bigEndianBytes 32`). `CALLDATALOAD`
reads 32 bytes, zero past the calldata's end; `MSTORE` writes a word's 32 bytes; `KECCAK256` hashes
a range of memory with Keccak-256, the statement's `keccak256With` over a permutation `π`
(`keccakF1600` on chain), its 32 bytes read back as a word.
-/

namespace LeanSphincsVerifier

open LeanVM.Semantics (KeccakState)
open LeanVM.Protocol.KeccakHash (keccak256With digestBytes)

/-- An EVM word. -/
abbrev Word := BitVec 256

/-- A word's 32 bytes, most significant first. -/
def Word.bytes (word : Word) : List UInt8 := Sphincs.bigEndianBytes 32 word

/-- The number whose bytes, most significant first, are `bytes`. -/
def bigEndianNat (bytes : List UInt8) : Nat :=
  bytes.foldl (fun value byte => 256 * value + byte.toNat) 0

/-- The word whose 32 bytes, most significant first, are `bytes`. -/
def Word.ofBytes (bytes : List UInt8) : Word := BitVec.ofNat 256 (bigEndianNat bytes)

/-- Memory: a byte at every address. -/
abbrev Memory := Nat → UInt8

/-- `MSTORE`: the word's 32 bytes from `address`. -/
def Memory.store (memory : Memory) (address : Nat) (word : Word) : Memory := fun a =>
  if address ≤ a ∧ a < address + 32 then word.bytes.getD (a - address) 0 else memory a

/-- The `count` bytes from `address`. -/
def Memory.read (memory : Memory) (address count : Nat) : List UInt8 :=
  List.ofFn fun i : Fin count => memory (address + i.val)

/-- `MLOAD`. -/
def Memory.load (memory : Memory) (address : Nat) : Word := Word.ofBytes (memory.read address 32)

/-- `CALLDATALOAD`: the 32 bytes from `address`, zero past the calldata's end. -/
def calldataload (calldata : List UInt8) (address : Nat) : Word :=
  Word.ofBytes (List.ofFn fun i : Fin 32 => calldata.getD (address + i.val) 0)

/-- `KECCAK256` of `input`: Keccak-256 over the permutation `π`, its 32 bytes as a word. -/
def keccak (π : KeccakState → KeccakState) (input : List UInt8) : Word :=
  Word.ofBytes (digestBytes (keccak256With (m := Id) π input))

end LeanSphincsVerifier
