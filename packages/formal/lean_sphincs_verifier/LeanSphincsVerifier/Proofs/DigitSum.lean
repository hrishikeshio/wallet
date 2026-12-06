import LeanSphincsVerifier.Proofs.Numbers

/-!
# The digits' sum

`_layer` sums a one-time key's 64 two-bit digits without a loop. It adds each two digits into their
nibble (`EVEN_DIGITS`), each two nibbles into their byte (`EVEN_NIBBLES`), and takes the remainder
of the 16 bytes by 255: as `256 = 255 + 1`, that is their sum, at most 192. Byte by byte
(`pairSums_succ`, `byteSums_succ`), a nibble holds at most 6 and a byte 12, so no sum carries into
the next. `digitSums_eq` is the contract's sum as the sum of the digits.
-/

namespace LeanSphincsVerifier

/-- `n` copies of the byte `c`, the least significant first. -/
def repeatByte (c : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => c + 256 * repeatByte c n

/-- Each two digits of `x`'s `n` low bytes, added into their nibble. -/
def pairSums (n x : Nat) : Nat := (x &&& repeatByte 0x33 n) + (x / 4 &&& repeatByte 0x33 n)

/-- Each two nibbles of `pairSums`, added into their byte. -/
def byteSums (n x : Nat) : Nat := (pairSums n x + pairSums n x / 16) &&& repeatByte 0x0f n

/-- `pairSums` of a byte. -/
def pairByte (r : Nat) : Nat := (r &&& 0x33) + (r / 4 &&& 0x33)

/-- The sum of a byte's four two-bit digits. -/
def byteDigitSum (r : Nat) : Nat := r % 4 + r / 4 % 4 + r / 16 % 4 + r / 64 % 4

/-- The sum of the digits of `x`'s `n` low bytes, byte by byte. -/
def bytesDigitSum : Nat → Nat → Nat
  | 0, _ => 0
  | n + 1, x => byteDigitSum (x % 256) + bytesDigitSum n (x / 256)

/-- An `AND` of two numbers split at bit `m` is the `AND` of each part. -/
theorem and_split (m : Nat) {B : Nat} (hB : B = 2 ^ m) {a c : Nat} (b d : Nat) (ha : a < B)
    (hc : c < B) : (B * b + a) &&& (B * d + c) = B * (b &&& d) + (a &&& c) := by
  subst hB
  apply Nat.eq_of_testBit_eq
  intro j
  rw [Nat.testBit_and, Nat.testBit_two_pow_mul_add b ha, Nat.testBit_two_pow_mul_add d hc,
    Nat.testBit_two_pow_mul_add _ (Nat.and_lt_two_pow a hc), Nat.testBit_and, Nat.testBit_and]
  by_cases h : j < m <;> simp [h]

/-- `EVEN_DIGITS`'s byte keeps the first digit of each nibble. -/
theorem and_evenDigits (y : Nat) : y &&& 0x33 = y % 4 + 16 * (y / 16 % 4) := by
  have hy : y = 16 * (y / 16) + y % 16 := (Nat.div_add_mod y 16).symm
  have h3 : ∀ z, z &&& 3 = z % 4 := fun z => Nat.and_two_pow_sub_one_eq_mod z 2
  conv_lhs => rw [hy, show (0x33 : Nat) = 16 * 3 + 3 from rfl]
  rw [and_split 4 (B := 16) rfl _ _ (Nat.mod_lt _ (by norm_num)) (by norm_num), h3, h3]
  omega

/-- Every byte: its two-digit sums are at most 6 in each nibble, and those of its two nibbles add
up to its digit sum. -/
theorem pairByte_facts (r : Nat) :
    pairByte r ≤ 102 ∧ pairByte r % 16 ≤ 6 ∧ (pairByte r + pairByte r / 16) % 16 = byteDigitSum r := by
  -- The byte's low nibble sums its first two digits, its high nibble the other two.
  have hlo : r % 4 + r / 4 % 4 < 16 := by omega
  have hp : pairByte r = (r % 4 + r / 4 % 4) + 16 * (r / 16 % 4 + r / 64 % 4) := by
    unfold pairByte
    rw [and_evenDigits, and_evenDigits, show r / 4 / 16 = r / 64 by omega]
    omega
  refine ⟨by rw [hp]; omega, ?_, ?_⟩
  · rw [hp, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hlo]
    omega
  · rw [hp, Nat.add_mul_div_left _ _ (by norm_num : 0 < 16), Nat.div_eq_of_lt hlo, Nat.zero_add,
      show r % 4 + r / 4 % 4 + 16 * (r / 16 % 4 + r / 64 % 4) + (r / 16 % 4 + r / 64 % 4) =
        (r % 4 + r / 4 % 4 + (r / 16 % 4 + r / 64 % 4)) + 16 * (r / 16 % 4 + r / 64 % 4) by ring,
      Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
    unfold byteDigitSum
    omega

theorem pairSums_succ (n x : Nat) :
    pairSums (n + 1) x = pairByte (x % 256) + 256 * pairSums n (x / 256) := by
  have hrep : repeatByte 0x33 (n + 1) = 256 * repeatByte 0x33 n + 0x33 := by
    simp only [repeatByte]
    omega
  have hx : x = 256 * (x / 256) + x % 256 := (Nat.div_add_mod x 256).symm
  have hx4 : x / 4 = 256 * (x / 256 / 4) + (64 * (x / 256 % 4) + x % 256 / 4) := by omega
  -- The two bits above a byte's last digit pair, which the mask leaves out.
  have hlow : (64 * (x / 256 % 4) + x % 256 / 4) &&& 0x33 = x % 256 / 4 &&& 0x33 := by
    have h := and_split 6 (B := 64) rfl (a := x % 256 / 4) (c := 0x33) (x / 256 % 4) 0
      (by omega) (by norm_num)
    simpa using h
  have h1 : x &&& repeatByte 0x33 (n + 1) =
      256 * (x / 256 &&& repeatByte 0x33 n) + (x % 256 &&& 0x33) := by
    conv_lhs => rw [hx, hrep]
    exact and_split 8 (B := 256) rfl _ _ (Nat.mod_lt _ (by norm_num)) (by norm_num)
  have h2 : x / 4 &&& repeatByte 0x33 (n + 1) =
      256 * (x / 256 / 4 &&& repeatByte 0x33 n) + (x % 256 / 4 &&& 0x33) := by
    rw [hx4, hrep, and_split 8 (B := 256) rfl _ _ (by omega) (by norm_num), hlow]
  unfold pairSums pairByte
  rw [h1, h2]
  ring

/-- A nibble of `pairSums` holds at most 6. -/
theorem pairSums_mod_sixteen : ∀ n x, pairSums n x % 16 ≤ 6
  | 0, x => by simp [pairSums, repeatByte]
  | n + 1, x => by
    rw [pairSums_succ]
    have := (pairByte_facts (x % 256)).2.1
    omega

theorem byteSums_succ (n x : Nat) :
    byteSums (n + 1) x = byteDigitSum (x % 256) + 256 * byteSums n (x / 256) := by
  have hr := pairByte_facts (x % 256)
  have hq := pairSums_mod_sixteen n (x / 256)
  have hrep : repeatByte 0x0f (n + 1) = 256 * repeatByte 0x0f n + 0x0f := by
    simp only [repeatByte]
    omega
  have h15 : ∀ y, y &&& 0x0f = y % 16 := fun y => Nat.and_two_pow_sub_one_eq_mod y 4
  unfold byteSums
  rw [pairSums_succ, hrep]
  generalize pairSums n (x / 256) = q at hq ⊢
  generalize pairByte (x % 256) = p at hr ⊢
  -- A byte's nibbles carry nothing into the next byte.
  have hsplit : p + 256 * q + (p + 256 * q) / 16 =
      256 * (q + q / 16) + (p + p / 16 + 16 * (q % 16)) := by omega
  rw [hsplit, and_split 8 (B := 256) rfl _ _ (by omega) (by norm_num), h15]
  omega

theorem byteSums_mod : ∀ n x, byteSums n x % 255 = bytesDigitSum n x % 255
  | 0, x => by simp [byteSums, pairSums, repeatByte, bytesDigitSum]
  | n + 1, x => by
    rw [byteSums_succ, bytesDigitSum]
    have := byteSums_mod n (x / 256)
    omega

theorem bytesDigitSum_le : ∀ n x, bytesDigitSum n x ≤ 12 * n
  | 0, _ => le_refl _
  | n + 1, x => by
    rw [bytesDigitSum]
    have := bytesDigitSum_le n (x / 256)
    unfold byteDigitSum
    omega

/-- The digits of `x`'s `n` low bytes, byte by byte, are its `4 * n` low two-bit digits. -/
theorem bytesDigitSum_eq : ∀ n x, bytesDigitSum n x = ∑ k ∈ Finset.range (4 * n), x / 4 ^ k % 4
  | 0, _ => rfl
  | n + 1, x => by
    rw [bytesDigitSum, bytesDigitSum_eq n (x / 256), show 4 * (n + 1) = 4 + 4 * n by ring,
      Finset.sum_range_add]
    congr 1
    · simp only [Finset.sum_range_succ, Finset.sum_range_zero, byteDigitSum]
      omega
    · refine Finset.sum_congr rfl fun k _ => ?_
      rw [pow_add, ← Nat.div_div_eq_div_mul]
      rfl

/-- A sum of words is the word of the sum of their numbers. -/
theorem foldl_add_word (f : Nat → Word) : ∀ n,
    (List.range n).foldl (fun s k => s + f k) 0 =
      BitVec.ofNat 256 (∑ k ∈ Finset.range n, (f k).toNat)
  | 0 => rfl
  | n + 1 => by
    rw [List.range_succ, List.foldl_append, foldl_add_word f n, Finset.sum_range_succ]
    simp only [List.foldl_cons, List.foldl_nil]
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_add, BitVec.toNat_ofNat]
    omega

theorem evenDigits_toNat : Contract.EVEN_DIGITS.toNat = repeatByte 0x33 16 := by decide

theorem evenNibbles_toNat : Contract.EVEN_NIBBLES.toNat = repeatByte 0x0f 16 := by decide

/-- A two-bit digit of a word, as a number. -/
theorem digit_word_toNat (x : Word) (k : Nat) :
    ((x >>> (2 * k)) &&& 3 : Word).toNat = x.toNat / 4 ^ k % 4 := by
  rw [BitVec.toNat_and, toNat_ushiftRight', show (3 : Word).toNat = 2 ^ 2 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod, pow_mul]
  rfl

/-- **The digits' sum**: the contract's sums of a word's 64 low two-bit digits, in nibbles, then
bytes, then the remainder by 255, are the sum of the digits. -/
theorem digitSums_eq (x : Word) :
    ((((x &&& Contract.EVEN_DIGITS) + ((x >>> 2) &&& Contract.EVEN_DIGITS)) +
        (((x &&& Contract.EVEN_DIGITS) + ((x >>> 2) &&& Contract.EVEN_DIGITS)) >>> 4)) &&&
          Contract.EVEN_NIBBLES) % (255 : Word) =
      (List.range 64).foldl (fun sum k => sum + ((x >>> (2 * k)) &&& 3)) 0 := by
  have h255 : ∀ y : Word, (y % (255 : Word)).toNat = y.toNat % 255 := fun y => by
    rw [BitVec.toNat_umod]
    rfl
  rw [foldl_add_word]
  simp only [digit_word_toNat]
  rw [← show bytesDigitSum 16 x.toNat = ∑ k ∈ Finset.range 64, x.toNat / 4 ^ k % 4 from
    bytesDigitSum_eq 16 x.toNat]
  have hsum := bytesDigitSum_le 16 x.toNat
  apply BitVec.eq_of_toNat_eq
  rw [toNat_ofNat_of_lt (by omega)]
  -- Each two-digit sum, nibble and byte stays below the word's size: no sum wraps.
  have hmask : repeatByte 0x33 16 < 2 ^ 128 := by decide
  have ha := Nat.and_le_right (n := x.toNat) (m := repeatByte 0x33 16)
  have hb := Nat.and_le_right (n := x.toNat / 2 ^ 2) (m := repeatByte 0x33 16)
  have hp : (x.toNat &&& repeatByte 0x33 16) + (x.toNat / 2 ^ 2 &&& repeatByte 0x33 16) <
      2 ^ 256 := by omega
  have hp16 : (x.toNat &&& repeatByte 0x33 16) + (x.toNat / 2 ^ 2 &&& repeatByte 0x33 16) +
      ((x.toNat &&& repeatByte 0x33 16) + (x.toNat / 2 ^ 2 &&& repeatByte 0x33 16)) / 2 ^ 4 <
      2 ^ 256 := by omega
  rw [h255]
  simp only [BitVec.toNat_and, BitVec.toNat_add, toNat_ushiftRight', evenDigits_toNat,
    evenNibbles_toNat, Nat.mod_eq_of_lt hp]
  rw [Nat.mod_eq_of_lt hp16]
  have h := byteSums_mod 16 x.toNat
  unfold byteSums pairSums at h
  rw [show (2 : Nat) ^ 2 = 4 from rfl, show (2 : Nat) ^ 4 = 16 from rfl, h]
  omega

end LeanSphincsVerifier
