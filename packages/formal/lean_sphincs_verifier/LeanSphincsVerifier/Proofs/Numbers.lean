import LeanSphincsVerifier.Proofs.Words

/-!
# Bytes as the digits of a number

The statement lays numbers out as bytes two ways, most significant first (`bigEndianBytes`, a
word's bytes) and least significant first (`littleEndianBytes`, a digest's). Both are the base-256
digits of the number (`beBytes`, `leBytes`), which arithmetic can split, compare and read. Then the
words the contract builds with shifts, masks and `OR`s, as numbers (`toNat_or_of_lt`,
`toNat_or_between`): an address word is the number of its fields, whose bytes are the statement's
address (`makeAddress_toBytes`).
-/

namespace LeanSphincsVerifier

open HashSig Sphincs

/-! ## Digits -/

/-- The `n` bytes of `x`, most significant first. -/
def beBytes (n x : Nat) : List UInt8 :=
  List.ofFn fun i : Fin n => UInt8.ofNat (x / 2 ^ (8 * (n - 1 - i.val)))

/-- The `n` bytes of `x`, least significant first. -/
def leBytes (n x : Nat) : List UInt8 :=
  List.ofFn fun i : Fin n => UInt8.ofNat (x / 2 ^ (8 * i.val))

theorem uint8_ofNat_eq_iff {a b : Nat} : UInt8.ofNat a = UInt8.ofNat b ↔ a % 256 = b % 256 := by
  constructor
  · intro h
    have := congrArg UInt8.toNat h
    simpa [UInt8.toNat_ofNat'] using this
  · intro h
    show UInt8.ofBitVec _ = UInt8.ofBitVec _
    congr 1
    apply BitVec.eq_of_toNat_eq
    simpa using h

theorem uint8_ofBitVec_extractLsb' {w : Nat} (v : BitVec w) (s : Nat) :
    UInt8.ofBitVec (v.extractLsb' s 8) = UInt8.ofNat (v.toNat / 2 ^ s) := by
  show UInt8.ofBitVec _ = UInt8.ofBitVec (BitVec.ofNat 8 _)
  congr 1
  apply BitVec.eq_of_toNat_eq
  simp [Nat.shiftRight_eq_div_pow]

theorem bigEndianBytes_eq (n : Nat) (v : BitVec (8 * n)) :
    bigEndianBytes n v = beBytes n v.toNat := by
  simp only [bigEndianBytes, beBytes, uint8_ofBitVec_extractLsb']

theorem littleEndianBytes_eq (n : Nat) (v : BitVec (8 * n)) :
    littleEndianBytes n v = leBytes n v.toNat := by
  simp only [littleEndianBytes, leBytes, uint8_ofBitVec_extractLsb']

theorem Word.bytes_eq (w : Word) : w.bytes = beBytes 32 w.toNat := bigEndianBytes_eq 32 w

theorem beBytes_length (n x : Nat) : (beBytes n x).length = n := by simp [beBytes]

theorem leBytes_length (n x : Nat) : (leBytes n x).length = n := by simp [leBytes]

theorem beBytes_add (a b x : Nat) :
    beBytes (a + b) x = beBytes a (x / 2 ^ (8 * b)) ++ beBytes b x := by
  unfold beBytes
  rw [List.ofFn_add]
  congr 1
  · congr 1; funext i
    rw [Nat.div_div_eq_div_mul, ← Nat.pow_add]
    simp only [Fin.val_castLE]
    congr 3
    omega
  · congr 1; funext i
    simp only [Fin.val_natAdd]
    congr 3
    omega

/-- Bits `s` to `s + t` of `x` are those of `x mod 2^u`, when `s + t ≤ u`. -/
theorem mod_div_mod (x s t u : Nat) (h : s + t ≤ u) :
    x % 2 ^ u / 2 ^ s % 2 ^ t = x / 2 ^ s % 2 ^ t := by
  apply Nat.eq_of_testBit_eq
  intro j
  simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  by_cases hj : j < t
  · simp [hj, show j + s < u by omega]
  · simp [hj]

/-- Bits `b` to `b + t` of the `u` bits of `x` from `a` are bits `a + b` to `a + b + t` of `x`. -/
theorem div_mod_div_mod (x a b t u : Nat) (h : b + t ≤ u) :
    x / 2 ^ a % 2 ^ u / 2 ^ b % 2 ^ t = x / 2 ^ (a + b) % 2 ^ t := by
  rw [mod_div_mod _ _ _ _ h, Nat.div_div_eq_div_mul, ← Nat.pow_add]

theorem beBytes_congr {n x y : Nat} (h : x % 2 ^ (8 * n) = y % 2 ^ (8 * n)) :
    beBytes n x = beBytes n y := by
  unfold beBytes
  congr 1; funext i
  rw [uint8_ofNat_eq_iff]
  have hi := i.isLt
  rw [show (256 : Nat) = 2 ^ 8 from rfl, ← mod_div_mod x _ 8 (8 * n) (by omega),
    ← mod_div_mod y _ 8 (8 * n) (by omega), h]

theorem beBytes_one (x : Nat) : beBytes 1 x = [UInt8.ofNat x] := by
  simp [beBytes]

theorem beBytes_inj : ∀ {n x y : Nat}, beBytes n x = beBytes n y →
    x % 2 ^ (8 * n) = y % 2 ^ (8 * n)
  | 0, x, y, _ => by simp [Nat.mod_one]
  | n + 1, x, y, h => by
    rw [beBytes_add n 1, beBytes_add n 1] at h
    obtain ⟨h1, h2⟩ := List.append_inj h (by simp [beBytes_length])
    have ih := beBytes_inj h1
    rw [beBytes_one, beBytes_one, List.cons.injEq] at h2
    have h3 := uint8_ofNat_eq_iff.mp h2.1
    rw [show 8 * (n + 1) = 8 + 8 * n by omega, Nat.pow_add, Nat.mod_mul, Nat.mod_mul]
    simp only [Nat.mul_one, show (2 : Nat) ^ 8 = 256 from rfl] at ih
    rw [show (2 : Nat) ^ 8 = 256 from rfl, h3, ih]

/-- A byte of two equal byte lists, one big-endian and one little-endian. -/
theorem byte_of_beBytes_eq_leBytes {n x y : Nat} (h : beBytes n x = leBytes n y) {p : Nat}
    (hp : p < n) : x / 2 ^ (8 * (n - 1 - p)) % 256 = y / 2 ^ (8 * p) % 256 := by
  have := congrArg (fun l : List UInt8 => l[p]?) h
  simp only [beBytes, leBytes, List.getElem?_ofFn] at this
  simp [hp] at this
  exact uint8_ofNat_eq_iff.mp this

/-! ## A word's halves -/

/-- A word's first 16 bytes are those of its high half. -/
theorem Word.head_eq (w : Word) : w.head = beBytes 16 (w.toNat / 2 ^ 128) := by
  rw [Word.head, Word.bytes_eq, beBytes_add 16 16]
  exact List.take_left' (beBytes_length _ _)

/-- A word's last 16 bytes are those of its low half. -/
theorem Word.bytes_drop (w : Word) : w.bytes.drop 16 = beBytes 16 w.toNat := by
  rw [Word.bytes_eq, beBytes_add 16 16]
  exact List.drop_left' (beBytes_length _ _)

/-- Two words' first 16 bytes agree exactly when their high halves do. -/
theorem Word.head_eq_iff (v w : Word) :
    v.head = w.head ↔ v.toNat / 2 ^ 128 = w.toNat / 2 ^ 128 := by
  rw [Word.head_eq, Word.head_eq]
  have hv : v.toNat / 2 ^ 128 < 2 ^ 128 := by have := v.isLt; omega
  have hw : w.toNat / 2 ^ 128 < 2 ^ 128 := by have := w.isLt; omega
  constructor
  · intro h
    have := beBytes_inj h
    rwa [Nat.mod_eq_of_lt hv, Nat.mod_eq_of_lt hw] at this
  · intro h
    rw [h]

/-! ## Words as numbers -/

theorem nat_add_eq_or {a b : Nat} (n : Nat) (ha : a % 2 ^ n = 0) (hb : b < 2 ^ n) :
    a + b = a ||| b := by
  have h := Nat.div_add_mod a (2 ^ n)
  rw [ha, Nat.add_zero] at h
  rw [← h]
  exact Nat.two_pow_add_eq_or_of_lt hb _

/-- An `OR` of a word whose low `n` bits are zero with a word below `2^n` is their sum. -/
theorem toNat_or_of_lt {x y : Word} (n : Nat) (hx : x.toNat % 2 ^ n = 0) (hy : y.toNat < 2 ^ n) :
    (x ||| y).toNat = x.toNat + y.toNat := by
  rw [BitVec.toNat_or, nat_add_eq_or n hx hy]

/-- An `OR` that sets a field between two others: `x` is `a + e`, `a`'s low `m` bits zero and `e`
below `2^n`, and `y` a multiple of `2^n` below `2^m`. -/
theorem toNat_or_between {x y : Word} {a e : Nat} (m n : Nat) (hx : x.toNat = a + e)
    (ha : a % 2 ^ m = 0) (hn : a % 2 ^ n = 0) (he : e < 2 ^ n) (hy : y.toNat < 2 ^ m)
    (hay : (a + y.toNat) % 2 ^ n = 0) :
    (x ||| y).toNat = a + y.toNat + e := by
  rw [BitVec.toNat_or, hx, nat_add_eq_or n hn he, nat_add_eq_or n hay he,
    nat_add_eq_or m ha hy, Nat.or_assoc, Nat.or_comm e, ← Nat.or_assoc]

theorem toNat_shiftLeft_of_lt {x : Word} (n : Nat) (h : x.toNat * 2 ^ n < 2 ^ 256) :
    (x <<< n).toNat = x.toNat * 2 ^ n := by
  rw [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq, Nat.mod_eq_of_lt h]

theorem toNat_ushiftRight' (x : Word) (n : Nat) : (x >>> n).toNat = x.toNat / 2 ^ n := by
  rw [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]

theorem toNat_and_mask (x : Word) (n : Nat) (m : Word) (hm : m.toNat = 2 ^ n - 1) :
    (x &&& m).toNat = x.toNat % 2 ^ n := by
  rw [BitVec.toNat_and, hm, Nat.and_two_pow_sub_one_eq_mod]

theorem toNat_ofNat_of_lt {a : Nat} (h : a < 2 ^ 256) : (BitVec.ofNat 256 a).toNat = a := by
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt h]

/-! ## Addresses -/

theorem addressType_word_lt (t : AddressType) : t.word < 8 := by cases t <;> decide

/-- **An address's bytes**: the 32 bytes of the number whose 32-bit words are the address's
fields (the tree taking two, the second word zero), most significant first. -/
theorem makeAddress_toBytes (layer tree : Nat) (t : AddressType) (keyPair c h : Nat)
    (hl : layer < 2 ^ 32) (ht : tree < 2 ^ 64) (hk : keyPair < 2 ^ 32) (hc : c < 2 ^ 32)
    (hh : h < 2 ^ 32) :
    (makeAddress layer tree t keyPair c h).toBytes =
      beBytes 32 (layer * 2 ^ 224 + tree * 2 ^ 128 + t.word * 2 ^ 96 + keyPair * 2 ^ 64 +
        c * 2 ^ 32 + h) := by
  have hw := addressType_word_lt t
  have h0 : (0 : BitVec (8 * 4)).toNat = 0 := rfl
  simp only [Address.toBytes, makeAddress, bigEndianBytes_eq, BitVec.toNat_ofNat, h0]
  simp only [beBytes, List.ofFn_succ, List.ofFn_zero, List.cons_append, List.nil_append,
    Fin.val_succ, Fin.val_zero, List.cons.injEq]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_,
    ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, trivial⟩ <;>
  · rw [uint8_ofNat_eq_iff]
    simp only [Nat.reduceAdd, Nat.reduceSub, Nat.reduceMul, Nat.reducePow, Nat.zero_div]
    omega

/-- **An address word's bytes**: a word whose value is an address's fields is that address. -/
theorem Word.bytes_eq_address {w : Word} {layer tree keyPair c h : Nat} (t : AddressType)
    (hw : w.toNat = layer * 2 ^ 224 + tree * 2 ^ 128 + t.word * 2 ^ 96 + keyPair * 2 ^ 64 +
      c * 2 ^ 32 + h)
    (hl : layer < 2 ^ 32) (ht : tree < 2 ^ 64) (hk : keyPair < 2 ^ 32) (hc : c < 2 ^ 32)
    (hh : h < 2 ^ 32) :
    w.bytes = (makeAddress layer tree t keyPair c h).toBytes := by
  rw [Word.bytes_eq, hw, makeAddress_toBytes layer tree t keyPair c h hl ht hk hc hh]

end LeanSphincsVerifier
