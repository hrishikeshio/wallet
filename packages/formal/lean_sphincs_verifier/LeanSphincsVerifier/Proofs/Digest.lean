import LeanSphincsVerifier.Proofs.Paths

/-!
# The key, the message digest and the final comparison

What `_verify` computes before and after the hypertree, against the statement:

* the key's words: the seed, `PK.seed`'s 16 bytes then zeros (`seed_head`, `seed_and_low`), and the
  final check of the top root against `PK.root` (`root_check`);
* the message digest's two calls hash the statement's input (`digestInput_eq`), and the words they
  give, `low` and `high`, hold `H_msg`'s 34 bytes: the tree and the leaf the contract cuts from
  them are the digest's index (`digestIndex_val`), and the ten bits it shifts out of `low` for each
  FORS tree are the digest's leaves (`digestForsLeaves_val`).
-/

namespace LeanSphincsVerifier

open HashSig HashSig.OverPermutation Sphincs Sphincs.Verification

/-! ## Little-endian numbers -/

/-- `littleEndianNat_lt`, as a power of two. -/
theorem littleEndianNat_lt_two_pow : ∀ bytes : List UInt8, littleEndianNat bytes < 2 ^ (8 * bytes.length)
  | [] => by simp [littleEndianNat]
  | b :: bs => by
    have ih := littleEndianNat_lt_two_pow bs
    have hb := b.toNat_lt
    rw [littleEndianNat_cons, List.length_cons,
      show 8 * (bs.length + 1) = 8 + 8 * bs.length by omega, Nat.pow_add]
    have : 256 * littleEndianNat bs + 256 ≤ 256 * 2 ^ (8 * bs.length) := by
      rw [← Nat.mul_succ]; exact Nat.mul_le_mul_left _ ih
    simp only [show (2 : Nat) ^ 8 = 256 from rfl] at hb ⊢
    omega

theorem leBytes_littleEndianNat : ∀ bytes : List UInt8,
    leBytes bytes.length (littleEndianNat bytes) = bytes
  | [] => rfl
  | b :: bs => by
    rw [List.length_cons, leBytes, List.ofFn_succ]
    congr 1
    · simp only [Fin.val_zero, Nat.mul_zero, Nat.pow_zero, Nat.div_one, littleEndianNat_cons]
      apply UInt8.toNat_inj.mp
      simp only [UInt8.toNat_ofNat']
      have := b.toNat_lt
      omega
    · conv => rhs; rw [← leBytes_littleEndianNat bs]
      unfold leBytes
      congr 1; funext i
      have hb := b.toNat_lt
      have hdiv : (b.toNat + 256 * littleEndianNat bs) / 2 ^ 8 = littleEndianNat bs := by
        simp only [show (2 : Nat) ^ 8 = 256 from rfl]
        omega
      rw [littleEndianNat_cons, Fin.val_succ, show 8 * (i.val + 1) = 8 + 8 * i.val by omega,
        Nat.pow_add, ← Nat.div_div_eq_div_mul, hdiv]

/-- The bytes of the number whose bytes, least significant first, are `bytes`, at any length
(`littleEndianBytes_ofNat` at 16). -/
theorem littleEndianBytes_ofNat_littleEndianNat {n : Nat} {bytes : List UInt8}
    (h : bytes.length = n) :
    littleEndianBytes n (BitVec.ofNat (8 * n) (littleEndianNat bytes)) = bytes := by
  subst h
  rw [littleEndianBytes_eq, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (littleEndianNat_lt_two_pow bytes),
    leBytes_littleEndianNat]

/-! ## The key and the message -/

theorem littleEndianBytes_length' (d : Digest) : (littleEndianBytes 16 d).length = 16 := by
  rw [littleEndianBytes_eq 16 d, leBytes_length]

/-- The message's 32 bytes are the word's. -/
theorem littleEndianBytes_messageOfWord (hash : Word) :
    littleEndianBytes 32 (messageOfWord hash) = hash.bytes :=
  littleEndianBytes_ofNat_littleEndianNat (Word.bytes_length hash)

/-- The key's word's 32 bytes: `PK.seed`'s, then `PK.root`'s. -/
theorem key_bytes {key : List UInt8} (hkey : key.length = 32) :
    (Word.ofBytes key).bytes = littleEndianBytes 16 (publicKeyOfBytes key).publicSeed ++
      littleEndianBytes 16 (publicKeyOfBytes key).root := by
  show _ = littleEndianBytes 16 (digestAt key 0) ++ littleEndianBytes 16 (digestAt key 16)
  rw [Word.bytes_ofBytes hkey, digestAt_bytes (by omega), digestAt_bytes (by omega),
    List.drop_zero, List.take_of_length_le (l := key.drop 16) (by simp; omega),
    List.take_append_drop]

/-- The seed: the key's first 16 bytes, then zeros. -/
theorem seed_and_low (publicKey : Word) :
    (publicKey &&& (BitVec.allOnes 256 <<< 128)) &&& (BitVec.allOnes 256 >>> 128) = 0 := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_ushiftRight,
    BitVec.getLsbD_allOnes]
  by_cases h : i < 128
  · simp [h]
  · simp [h]; omega

theorem seed_head (publicKey : Word) :
    (publicKey &&& (BitVec.allOnes 256 <<< 128)).head = publicKey.head := by
  rw [Word.head_eq_iff]
  apply Nat.eq_of_testBit_eq
  intro j
  simp only [Nat.testBit_div_two_pow, BitVec.testBit_toNat, BitVec.getLsbD_and,
    BitVec.getLsbD_shiftLeft, BitVec.getLsbD_allOnes]
  by_cases h : j + 128 < 256
  · simp [h]; omega
  · simp [BitVec.getLsbD_of_ge publicKey (j + 128) (by omega)]

/-- The seed's 16 bytes are `PK.seed`'s. -/
theorem seed_head_eq {key : List UInt8} (hkey : key.length = 32) :
    (Word.ofBytes key &&& (BitVec.allOnes 256 <<< 128)).head =
      littleEndianBytes 16 (publicKeyOfBytes key).publicSeed := by
  rw [seed_head, Word.head, key_bytes hkey,
    List.take_left' (littleEndianBytes_length' (publicKeyOfBytes key).publicSeed)]

/-- **The final check**: the top root's 16 bytes against the key's last 16 is the statement's
comparison with `PK.root`. -/
theorem root_check (signed : Word) {key : List UInt8} (hkey : key.length = 32) :
    (signed >>> 128 == (Word.ofBytes key &&& (BitVec.allOnes 256 >>> 128))) =
      decide (signed.digest = (publicKeyOfBytes key).root) := by
  have hroot : littleEndianBytes 16 (publicKeyOfBytes key).root =
      (Word.ofBytes key).bytes.drop 16 := by
    rw [key_bytes hkey,
      List.drop_left' (littleEndianBytes_length' (publicKeyOfBytes key).publicSeed)]
  have hiff : signed.digest = (publicKeyOfBytes key).root ↔
      signed.head = (Word.ofBytes key).bytes.drop 16 := by
    rw [← hroot]
    constructor
    · intro h; rw [← h, littleEndianBytes_digest]
    · intro h
      show BitVec.ofNat 128 (littleEndianNat signed.head) = digestAt key 16
      rw [h]
      show BitVec.ofNat 128 (littleEndianNat (littleEndianBytes 16 (digestAt key 16))) = _
      rw [digestAt_bytes (by omega)]
      rfl
  have hs := signed.isLt
  have hk := (Word.ofBytes key).isLt
  rw [Bool.eq_iff_iff, beq_iff_eq, decide_eq_true_iff, hiff, Word.head_eq, Word.bytes_drop,
    ← BitVec.toNat_inj, toNat_ushiftRight', BitVec.toNat_and,
    show (BitVec.allOnes 256 >>> 128).toNat = 2 ^ 128 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod]
  constructor
  · intro h; rw [h]; exact beBytes_congr (by rw [Nat.mod_mod])
  · intro h
    have := beBytes_inj h
    rw [Nat.mod_eq_of_lt (by omega : signed.toNat / 2 ^ 128 < 2 ^ (8 * 16))] at this
    exact this

/-! ## The message digest's input -/

/-- The randomizer the contract copies, the signature's first 16 bytes. -/
theorem randomizer_eq {calldata : List UInt8} {off : Nat} (h : off + 7740 ≤ calldata.length) :
    (List.ofFn fun i : Fin 16 => calldata.getD (off + i.val) 0) =
      littleEndianBytes 16 (signatureOfBytes ((calldata.drop off).take 7740)).randomizer := by
  show _ = littleEndianBytes 16 (digestAt _ 0)
  rw [digestAt_bytes (by rw [signature_length h]; omega), List.drop_zero, List.take_take]
  apply List.ext_getElem
  · simp; omega
  · intro i h1 h2
    simp only [List.getElem_ofFn, List.getElem_take, List.getElem_drop]
    simp only [List.length_ofFn] at h1
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some]

/-- **The digest's input**: the contract's bytes for call `i` are the statement's. -/
theorem digestInput_eq {calldata key : List UInt8} {off : Nat} (hkey : key.length = 32)
    (h : off + 7740 ≤ calldata.length) (hash : Word) (call : BitVec 32) :
    (List.ofFn fun i : Fin 16 => calldata.getD (off + i.val) 0) ++ (Word.ofBytes key).bytes ++
        hash.bytes ++ bigEndianBytes 4 call =
      littleEndianBytes 16 (signatureOfBytes ((calldata.drop off).take 7740)).randomizer ++
        littleEndianBytes 16 (publicKeyOfBytes key).publicSeed ++
        littleEndianBytes 16 (publicKeyOfBytes key).root ++
        littleEndianBytes 32 (messageOfWord hash) ++ bigEndianBytes 4 call := by
  rw [randomizer_eq h, key_bytes hkey, littleEndianBytes_messageOfWord, List.append_assoc _ _ (
    littleEndianBytes 16 (publicKeyOfBytes key).root)]

/-! ## `H_msg`'s bytes -/

theorem digestValue_eq (outputs : DigestCall → HashOutput) :
    digestValue outputs = (outputs 0).toNat + (outputs 1).toNat * 2 ^ 256 := by
  unfold digestValue
  have h := Fin.sum_univ_two (fun call : Fin 2 => (outputs call).toNat * 2 ^ (256 * call.val))
  refine h.trans ?_
  simp only [Fin.val_zero, Fin.val_one, Nat.mul_zero, Nat.pow_zero, Nat.mul_one]
  rfl

theorem two_words_byte_low (a b p : Nat) (ha : a < 2 ^ 256) (hp : p < 32) :
    (a + b * 2 ^ 256) % 2 ^ (8 * digestByteCount) / 2 ^ (8 * p) % 2 ^ 8 =
      a / 2 ^ (8 * p) % 2 ^ 8 := by
  apply Nat.eq_of_testBit_eq
  intro j
  rw [Nat.add_comm, Nat.mul_comm]
  simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, Nat.testBit_two_pow_mul_add _ ha]
  by_cases hj : j < 8
  · have h1 : j + 8 * p < 8 * digestByteCount := by unfold digestByteCount; omega
    have h2 : j + 8 * p < 256 := by omega
    simp only [hj, h1, h2, decide_true, Bool.true_and, ite_true]
  · simp only [hj, decide_false, Bool.false_and]

theorem two_words_byte_high (a b q : Nat) (ha : a < 2 ^ 256) (hq : q < 2) :
    (a + b * 2 ^ 256) % 2 ^ (8 * digestByteCount) / 2 ^ (8 * (32 + q)) % 2 ^ 8 =
      b / 2 ^ (8 * q) % 2 ^ 8 := by
  apply Nat.eq_of_testBit_eq
  intro j
  rw [Nat.add_comm, Nat.mul_comm]
  simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, Nat.testBit_two_pow_mul_add _ ha]
  by_cases hj : j < 8
  · have h1 : j + 8 * (32 + q) < 8 * digestByteCount := by unfold digestByteCount; omega
    have h2 : ¬ j + 8 * (32 + q) < 256 := by omega
    have h3 : j + 8 * (32 + q) - 256 = j + 8 * q := by omega
    simp only [hj, h1, h2, h3, decide_true, Bool.true_and, ite_false]
  · simp only [hj, decide_false, Bool.false_and]

/-- A word whose bytes are a hash output's, little-endian: its byte `p` from the top is the
output's byte `p`. -/
theorem word_byte {w : Word} {output : HashOutput} (h : w.bytes = littleEndianBytes 32 output)
    {p : Nat} (hp : p < 32) :
    w.toNat / 2 ^ (8 * (31 - p)) % 256 = output.toNat / 2 ^ (8 * p) % 256 := by
  rw [Word.bytes_eq, littleEndianBytes_eq] at h
  exact byte_of_beBytes_eq_leBytes h hp

section Digest

variable {outputs : DigestCall → HashOutput} {low high : Word}

/-- `H_msg`'s byte `p < 32`: byte `p` from the top of `low`. -/
theorem messageDigestByte_low (hlow : low.bytes = littleEndianBytes 32 (outputs 0)) {p : Nat}
    (hp : p < 32) :
    messageDigestByte (truncateMessageDigest outputs) p = low.toNat / 2 ^ (8 * (31 - p)) % 256 := by
  rw [word_byte hlow hp]
  unfold messageDigestByte truncateMessageDigest
  rw [BitVec.extractLsb'_toNat, BitVec.toNat_ofNat, digestValue_eq, Nat.shiftRight_eq_div_pow]
  exact two_words_byte_low _ _ p (outputs 0).isLt hp

/-- `H_msg`'s byte `32 + q`, `q < 2`: byte `q` from the top of `high`. -/
theorem messageDigestByte_high (hhigh : high.bytes = littleEndianBytes 32 (outputs 1)) {q : Nat}
    (hq : q < 2) :
    messageDigestByte (truncateMessageDigest outputs) (32 + q) =
      high.toNat / 2 ^ (8 * (31 - q)) % 256 := by
  rw [word_byte hhigh (by omega)]
  unfold messageDigestByte truncateMessageDigest
  rw [BitVec.extractLsb'_toNat, BitVec.toNat_ofNat, digestValue_eq, Nat.shiftRight_eq_div_pow]
  exact two_words_byte_high _ _ q (outputs 0).isLt hq

/-! ## The index -/

/-- The contract's tree: bytes 30 to 32 of the digest, cut to 18 bits. -/
theorem tree_toNat (low high : Word) :
    ((((low &&& 0xffff) <<< 8) ||| (high >>> 248)) &&& 0x3ffff : Word).toNat =
      (low.toNat % 2 ^ 16 * 2 ^ 8 + high.toNat / 2 ^ 248) % 2 ^ 18 := by
  have hh := high.isLt
  have h1 : ((low &&& 0xffff) <<< 8 : Word).toNat = low.toNat % 2 ^ 16 * 2 ^ 8 := by
    rw [toNat_shiftLeft_of_lt 8 (by rw [toNat_and_mask low 16 _ rfl]; omega),
      toNat_and_mask low 16 _ rfl]
  have h2 : (high >>> 248 : Word).toNat = high.toNat / 2 ^ 248 := toNat_ushiftRight' high 248
  rw [toNat_and_mask _ 18 _ rfl, toNat_or_of_lt 8 (by rw [h1]; omega) (by rw [h2]; omega), h1, h2]

/-- The contract's leaf: byte 33 of the digest. -/
theorem leaf_toNat (high : Word) :
    (BitVec.ofNat 256 (high.bytes.getD 1 0).toNat).toNat = high.toNat / 2 ^ 240 % 256 := by
  rw [toNat_ofNat_of_lt (by have := (high.bytes.getD 1 0).toNat_lt; omega), Word.bytes_eq]
  simp [beBytes, List.getD_eq_getElem?_getD, UInt8.toNat_ofNat']

theorem messageDigestBigEndian_three (d : MessageDigest) (s : Nat) :
    messageDigestBigEndian d s 3 = 256 * (256 * (256 * 0 + messageDigestByte d (s + 0)) +
      messageDigestByte d (s + 1)) + messageDigestByte d (s + 2) := rfl

theorem messageDigestBigEndian_one (d : MessageDigest) (s : Nat) :
    messageDigestBigEndian d s 1 = 256 * 0 + messageDigestByte d (s + 0) := rfl

/-- **The index**: the contract's tree and leaf, `tree · 2^8 + leaf`. -/
theorem digestIndex_val (hlow : low.bytes = littleEndianBytes 32 (outputs 0))
    (hhigh : high.bytes = littleEndianBytes 32 (outputs 1)) :
    (digestIndex (truncateMessageDigest outputs)).val =
      ((((low &&& 0xffff) <<< 8) ||| (high >>> 248)) &&& 0x3ffff : Word).toNat * 2 ^ 8 +
        (BitVec.ofNat 256 (high.bytes.getD 1 0).toNat : Word).toNat := by
  have h30 := messageDigestByte_low hlow (p := 30) (by omega)
  have h31 := messageDigestByte_low hlow (p := 31) (by omega)
  have h32 : messageDigestByte (truncateMessageDigest outputs) 32 = _ :=
    messageDigestByte_high hhigh (q := 0) (by omega)
  have h33 : messageDigestByte (truncateMessageDigest outputs) 33 = _ :=
    messageDigestByte_high hhigh (q := 1) (by omega)
  have hh := high.isLt
  rw [tree_toNat, leaf_toNat]
  show messageDigestBigEndian _ 30 3 % 2 ^ 18 * 2 ^ 8 + messageDigestBigEndian _ 33 1 % 2 ^ 8 = _
  rw [messageDigestBigEndian_three, messageDigestBigEndian_one, show (30 + 0 : Nat) = 30 from rfl,
    show (30 + 1 : Nat) = 31 from rfl,
    show (30 + 2 : Nat) = 32 from rfl, show (33 + 0 : Nat) = 33 from rfl, h30, h31, h32, h33]
  generalize low.toNat = a at *
  generalize high.toNat = b at *
  simp only [Nat.reduceSub, Nat.reduceMul, Nat.div_one, Nat.pow_zero]
  omega

/-! ## The FORS leaves -/

/-- Bit `p < 256` of the digest, most significant first in each byte: bit `255 - p` of `low`. -/
theorem messageDigestBit_low (hlow : low.bytes = littleEndianBytes 32 (outputs 0)) {p : Nat}
    (hp : p < 256) :
    messageDigestBit (truncateMessageDigest outputs) p = low.toNat / 2 ^ (255 - p) % 2 := by
  unfold messageDigestBit
  rw [messageDigestByte_low hlow (by omega)]
  have h := div_mod_div_mod low.toNat (8 * (31 - p / 8)) (7 - p % 8) 1 8 (by omega)
  rw [show 8 * (31 - p / 8) + (7 - p % 8) = 255 - p by omega] at h
  exact h

/-- `n` bits of `x` from bit `top - s` down, most significant first, folded into a number. -/
theorem foldl_bits (x top s : Nat) (g : Nat → Nat) : ∀ n, s + n ≤ top + 1 →
    (∀ j < n, g j = x / 2 ^ (top - (s + j)) % 2) →
    (List.range n).foldl (fun v j => 2 * v + g j) 0 = x / 2 ^ (top + 1 - (s + n)) % 2 ^ n
  | 0, _, _ => by simp [Nat.mod_one]
  | n + 1, hn, hg => by
    rw [List.range_succ, List.foldl_append,
      foldl_bits x top s g n (by omega) (fun j hj => hg j (by omega))]
    simp only [List.foldl_cons, List.foldl_nil]
    rw [hg n (by omega)]
    have hy : x / 2 ^ (top + 1 - (s + n)) = x / 2 ^ (top - (s + n)) / 2 := by
      rw [show top + 1 - (s + n) = top - (s + n) + 1 by omega, Nat.pow_succ,
        Nat.div_div_eq_div_mul]
    rw [hy, show top + 1 - (s + (n + 1)) = top - (s + n) by omega, Nat.pow_succ,
      Nat.mul_comm (2 ^ n) 2, Nat.mod_mul]
    omega

/-- **The FORS leaves**: leaf `κ` is the ten bits the contract shifts out of `low`. -/
theorem digestForsLeaves_val (hlow : low.bytes = littleEndianBytes 32 (outputs 0))
    (forsTree : ForsTreeIndex) :
    (digestForsLeaves (truncateMessageDigest outputs) forsTree).val =
      low.toNat / 2 ^ (246 - 10 * forsTree.val) % 2 ^ 10 := by
  have hκ : forsTree.val < 24 := forsTree.isLt
  show (List.range 10).foldl (fun value j ↦ 2 * value + messageDigestBit
    (truncateMessageDigest outputs) (10 * forsTree.val + j)) 0 % 2 ^ 10 = _
  rw [foldl_bits low.toNat 255 (10 * forsTree.val) _ 10 (by omega)
    (fun j hj => messageDigestBit_low hlow (by omega)), Nat.mod_mod,
    show 255 + 1 - (10 * forsTree.val + 10) = 246 - 10 * forsTree.val by omega]

end Digest

end LeanSphincsVerifier
