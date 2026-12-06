import LeanSphincsVerifier.Contract
import LeanSphincsVerifier.Bytes

/-!
# Words, bytes and digests

A word's 32 bytes and back (`Word.bytes_ofBytes`); the digest the contract keeps in a word's first
16 bytes (`Word.digest`), read as the statement reads a digest's bytes (`littleEndianBytes_digest`);
`KECCAK256`'s word and the statement's hash `H` truncated (`keccak_digest`); `MSTORE`, `MLOAD` and
reads of memory; `CALLDATALOAD`.
-/

namespace LeanSphincsVerifier

open HashSig HashSig.OverPermutation Sphincs
open LeanVM.Semantics (KeccakState)

/-- A word's first 16 bytes, where the contract keeps a digest. -/
def Word.head (word : Word) : List UInt8 := word.bytes.take 16

/-- The digest whose bytes are a word's first 16. -/
def Word.digest (word : Word) : Digest := BitVec.ofNat 128 (littleEndianNat word.head)

/-! ## Numbers of bytes

A list's bytes are the base-256 digits of `littleEndianNat` (least significant first) and of
`bigEndianNat` (most significant first); the statement's `littleEndianBytes` and `bigEndianBytes`
read those digits back. -/

theorem littleEndianNat_cons (byte : UInt8) (bytes : List UInt8) :
    littleEndianNat (byte :: bytes) = byte.toNat + 256 * littleEndianNat bytes := rfl

theorem bigEndianNat_eq (bytes : List UInt8) :
    bigEndianNat bytes = littleEndianNat bytes.reverse := by
  simp only [bigEndianNat, littleEndianNat, List.foldl_eq_foldr_reverse]
  congr 1
  funext byte value
  omega

theorem littleEndianNat_lt (bytes : List UInt8) : littleEndianNat bytes < 256 ^ bytes.length := by
  induction bytes with
  | nil => simp [littleEndianNat]
  | cons byte bytes ih =>
    have := byte.toNat_lt_size
    rw [littleEndianNat_cons, List.length_cons, Nat.pow_succ]
    simp only [UInt8.size] at this
    omega

/-- Digit `i` of `littleEndianNat` is byte `i`. -/
theorem littleEndianNat_digit (bytes : List UInt8) (i : Nat) (hi : i < bytes.length) :
    littleEndianNat bytes / 256 ^ i % 256 = bytes[i].toNat := by
  induction bytes generalizing i with
  | nil => simp at hi
  | cons byte bytes ih =>
    have hb := byte.toNat_lt_size
    simp only [UInt8.size] at hb
    rw [littleEndianNat_cons]
    cases i with
    | zero => simp
    | succ i =>
      simp only [List.length_cons] at hi
      rw [Nat.pow_succ', ← Nat.div_div_eq_div_mul, Nat.add_mul_div_left _ _ (by omega),
        Nat.div_eq_of_lt hb, Nat.zero_add, ih i (by omega)]
      simp

/-- The first `k` bytes' number is `littleEndianNat` modulo `256 ^ k`. -/
theorem littleEndianNat_mod (bytes : List UInt8) (k : Nat) :
    littleEndianNat bytes % 256 ^ k = littleEndianNat (bytes.take k) := by
  induction bytes generalizing k with
  | nil => simp [littleEndianNat]
  | cons byte bytes ih =>
    have hb := byte.toNat_lt_size
    simp only [UInt8.size] at hb
    cases k with
    | zero => simp [littleEndianNat, Nat.mod_one]
    | succ k =>
      rw [List.take_succ_cons, littleEndianNat_cons, littleEndianNat_cons, Nat.pow_succ',
        Nat.mod_mul, ← ih k, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hb,
        Nat.add_mul_div_left _ _ (by omega), Nat.div_eq_of_lt hb, Nat.zero_add]

/-- The byte `UInt8.ofBitVec` reads `8` bits from `8 * i` of a number below `2 ^ width`: its
digit `i` in base 256. -/
theorem ofBitVec_extractLsb'_ofNat {width value : Nat} (i : Nat) (h : value < 2 ^ width)
    (byte : UInt8) (hbyte : value / 256 ^ i % 256 = byte.toNat) :
    UInt8.ofBitVec ((BitVec.ofNat width value).extractLsb' (8 * i) 8) = byte := by
  apply UInt8.toNat_inj.mp
  rw [UInt8.toNat_ofBitVec, BitVec.extractLsb'_toNat, BitVec.toNat_ofNat, Nat.mod_eq_of_lt h,
    Nat.shiftRight_eq_div_pow, Nat.pow_mul]
  exact hbyte

theorem littleEndianBytes_littleEndianNat {n : Nat} {bytes : List UInt8} (h : bytes.length = n) :
    littleEndianBytes n (BitVec.ofNat (8 * n) (littleEndianNat bytes)) = bytes := by
  have hlt : littleEndianNat bytes < 2 ^ (8 * n) := by
    rw [Nat.pow_mul, ← h]; exact littleEndianNat_lt bytes
  apply List.ext_getElem (by simp [littleEndianBytes, h])
  intro i h₁ h₂
  simp only [littleEndianBytes, List.getElem_ofFn]
  exact ofBitVec_extractLsb'_ofNat i hlt _ (littleEndianNat_digit bytes i h₂)

theorem bigEndianBytes_bigEndianNat {n : Nat} {bytes : List UInt8} (h : bytes.length = n) :
    bigEndianBytes n (BitVec.ofNat (8 * n) (bigEndianNat bytes)) = bytes := by
  have hlt : bigEndianNat bytes < 2 ^ (8 * n) := by
    rw [Nat.pow_mul, bigEndianNat_eq, ← h, ← List.length_reverse]
    exact littleEndianNat_lt _
  apply List.ext_getElem (by simp [bigEndianBytes, h])
  intro i h₁ h₂
  simp only [bigEndianBytes, List.getElem_ofFn]
  apply ofBitVec_extractLsb'_ofNat _ hlt
  rw [bigEndianNat_eq, littleEndianNat_digit _ _ (by simp; omega), List.getElem_reverse]
  congr 2
  omega

/-! ## Bytes and numbers -/

theorem Word.bytes_length (word : Word) : word.bytes.length = 32 := by
  simp [Word.bytes, bigEndianBytes]

theorem Word.head_length (word : Word) : word.head.length = 16 := by
  simp [Word.head, Word.bytes_length]

/-- Byte `i` of a word: its bits from `8 * (31 - i)`. -/
theorem Word.getElem_bytes (word : Word) (i : Nat) (h : i < word.bytes.length) :
    word.bytes[i] = UInt8.ofBitVec (word.extractLsb' (8 * (31 - i)) 8) := by
  simp only [Word.bytes, bigEndianBytes, List.getElem_ofFn]

/-- Two words' bytes agree when their bits do. -/
theorem Word.getElem_bytes_eq {v w : Word} {i j : Nat} {hi : i < v.bytes.length}
    {hj : j < w.bytes.length}
    (h : ∀ k < 8, v.getLsbD (8 * (31 - i) + k) = w.getLsbD (8 * (31 - j) + k)) :
    v.bytes[i] = w.bytes[j] := by
  rw [Word.getElem_bytes, Word.getElem_bytes]
  congr 1
  apply BitVec.eq_of_getLsbD_eq
  intro k hk
  simp only [BitVec.getLsbD_extractLsb', hk, decide_true, Bool.true_and]
  exact h k hk

theorem Word.bytes_ofBytes {bytes : List UInt8} (h : bytes.length = 32) :
    (Word.ofBytes bytes).bytes = bytes :=
  bigEndianBytes_bigEndianNat h

theorem littleEndianBytes_ofNat {bytes : List UInt8} (h : bytes.length = 16) :
    littleEndianBytes 16 (BitVec.ofNat 128 (littleEndianNat bytes)) = bytes :=
  littleEndianBytes_littleEndianNat h

theorem littleEndianBytes_digest (word : Word) : littleEndianBytes 16 word.digest = word.head :=
  littleEndianBytes_ofNat word.head_length

theorem Word.digest_eq_digest_iff (v w : Word) : v.digest = w.digest ↔ v.head = w.head := by
  constructor
  · intro h
    have := congrArg (littleEndianBytes 16) h
    rwa [littleEndianBytes_digest, littleEndianBytes_digest] at this
  · intro h
    unfold Word.digest
    rw [h]

theorem digestAt_bytes {bytes : List UInt8} {offset : Nat} (h : offset + 16 ≤ bytes.length) :
    littleEndianBytes 16 (digestAt bytes offset) = (bytes.drop offset).take 16 :=
  littleEndianBytes_ofNat (by simp; omega)

theorem counterAt_bytes {bytes : List UInt8} {offset : Nat} (h : offset + 4 ≤ bytes.length) :
    bigEndianBytes 4 (counterAt bytes offset) = (bytes.drop offset).take 4 :=
  bigEndianBytes_bigEndianNat (by simp; omega)

/-! ## `KECCAK256` -/

open LeanVM.Protocol.KeccakHash (digestBytes wordBytes) in
theorem digestBytes_length (digest : Vector UInt64 4) : (digestBytes digest).length = 32 := by
  simp [digestBytes, wordBytes, List.length_flatMap]

open LeanVM.Protocol.KeccakHash (digestBytes keccak256With) in
/-- The word `KECCAK256` gives holds the statement's `H`, truncated, in its first 16 bytes. -/
theorem keccak_digest (π : KeccakState → KeccakState) (input : List UInt8) :
    (keccak π input).digest = truncateHash (Id.run (keccakHash π input)) := by
  show BitVec.ofNat 128 (littleEndianNat
      ((Word.ofBytes (digestBytes (keccak256With (m := Id) π input))).bytes.take 16)) =
    BitVec.extractLsb' 0 128
      (BitVec.ofNat 256 (littleEndianNat (digestBytes (keccak256With (m := Id) π input))))
  rw [Word.bytes_ofBytes (digestBytes_length _)]
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_ofNat, BitVec.extractLsb'_toNat, BitVec.toNat_ofNat, Nat.shiftRight_zero,
    Nat.mod_mod_of_dvd _ (Nat.pow_dvd_pow 2 (by omega)),
    show (2 : Nat) ^ 128 = 256 ^ 16 by norm_num, littleEndianNat_mod, littleEndianNat_mod,
    List.take_take, Nat.min_self]

open LeanVM.Protocol.KeccakHash (digestBytes keccak256With) in
/-- The word `KECCAK256` gives, as the statement's `H` gives it (little-endian). -/
theorem keccak_bytes (π : KeccakState → KeccakState) (input : List UInt8) :
    (keccak π input).bytes = littleEndianBytes 32 (Id.run (keccakHash π input)) := by
  show (Word.ofBytes (digestBytes (keccak256With (m := Id) π input))).bytes =
    littleEndianBytes 32
      (BitVec.ofNat (8 * 32) (littleEndianNat (digestBytes (keccak256With (m := Id) π input))))
  rw [Word.bytes_ofBytes (digestBytes_length _),
    littleEndianBytes_littleEndianNat (digestBytes_length _)]

/-! ## Memory -/

theorem Memory.read_length (memory : Memory) (address count : Nat) :
    (memory.read address count).length = count :=
  List.length_ofFn

theorem Memory.read_add (memory : Memory) (address n k : Nat) :
    memory.read address (n + k) = memory.read address n ++ memory.read (address + n) k := by
  simp [Memory.read, List.ofFn_add, Nat.add_assoc]

theorem Memory.read_store (memory : Memory) (address : Nat) (word : Word) {j k : Nat}
    (h : j + k ≤ 32) :
    (memory.store address word).read (address + j) k = (word.bytes.drop j).take k := by
  apply List.ext_getElem (by simp [Memory.read_length, Word.bytes_length]; omega)
  intro i h₁ h₂
  simp only [Memory.read_length] at h₁
  simp only [Memory.read, Memory.store, List.getElem_ofFn, List.getElem_take, List.getElem_drop]
  rw [ite_eq_left (by omega), List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by
    rw [Word.bytes_length]; omega)]
  simp only [Option.getD_some]
  congr 1
  omega

/-- The first `k` bytes an `MSTORE` wrote. -/
theorem Memory.read_store_self (memory : Memory) (address : Nat) (word : Word) {k : Nat}
    (h : k ≤ 32) : (memory.store address word).read address k = word.bytes.take k := by
  simpa using memory.read_store address word (j := 0) (k := k) (by omega)

/-- The 32 bytes an `MSTORE` wrote. -/
theorem Memory.read_store_word (memory : Memory) (address : Nat) (word : Word) :
    (memory.store address word).read address 32 = word.bytes := by
  rw [Memory.read_store_self _ _ _ (Nat.le_refl 32),
    List.take_of_length_le (Nat.le_of_eq word.bytes_length)]

theorem Memory.take_read (memory : Memory) (address : Nat) {n k : Nat} (h : k ≤ n) :
    (memory.read address n).take k = memory.read address k := by
  apply List.ext_getElem (by simp [Memory.read_length]; omega)
  intro i h₁ h₂
  simp [Memory.read]

theorem Memory.read_store_of_le (memory : Memory) {address b k : Nat} (word : Word)
    (h : b + k ≤ address) : (memory.store address word).read b k = memory.read b k := by
  simp only [Memory.read, Memory.store]
  congr 1
  funext i
  rw [ite_eq_right (by omega)]

theorem Memory.read_store_of_ge (memory : Memory) {address b k : Nat} (word : Word)
    (h : address + 32 ≤ b) : (memory.store address word).read b k = memory.read b k := by
  simp only [Memory.read, Memory.store]
  congr 1
  funext i
  rw [ite_eq_right (by omega)]

theorem Memory.load_eq (memory : Memory) (address : Nat) :
    (memory.load address).bytes = memory.read address 32 :=
  Word.bytes_ofBytes (memory.read_length address 32)

/-! ## `CALLDATALOAD` -/

theorem calldataload_bytes (calldata : List UInt8) (address : Nat) :
    (calldataload calldata address).bytes =
      List.ofFn fun i : Fin 32 => calldata.getD (address + i.val) 0 :=
  Word.bytes_ofBytes List.length_ofFn

/-- The first `k` bytes `CALLDATALOAD` reads, within the calldata. -/
theorem calldataload_take {calldata : List UInt8} {address k : Nat} (hk : k ≤ 32)
    (h : address + k ≤ calldata.length) :
    (calldataload calldata address).bytes.take k = (calldata.drop address).take k := by
  rw [calldataload_bytes]
  apply List.ext_getElem (by simp; omega)
  intro i h₁ h₂
  simp only [List.length_take, List.length_ofFn] at h₁
  simp only [List.getElem_take, List.getElem_ofFn, List.getElem_drop]
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some]

end LeanSphincsVerifier
