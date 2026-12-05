import LeanSphincsVerifier.Proofs.Words

/-!
# The readings invert the scheme's bytes

A signature's bytes as EthLib lays them out (`signatureToBytes`), and each reading of `Bytes.lean`
its inverse: `signatureOfBytes` reads back every signature's bytes
(`signatureOfBytes_signatureToBytes`), and every 7740-byte string is the bytes of the signature it
reads (`signatureToBytes_signatureOfBytes`), so the two are a bijection between signatures and
7740-byte strings. The same for a public key's 32 bytes (`publicKeyOfBytes_toBytes`,
`toBytes_publicKeyOfBytes`); the message of a word is the number its bytes lay out little-endian
(`littleEndianBytes_messageOfWord`), a different one for each word (`messageOfWord_injective`).
-/

namespace LeanSphincsVerifier

open HashSig Sphincs

/-! ## A signature's bytes -/

/-- A FORS tree's opening: its secret, then its path from the leaf up, 16 bytes each. -/
def forsOpeningToBytes (opening : ForsTreeOpening) : List UInt8 :=
  littleEndianBytes 16 opening.secret ++ digestsPayload opening.path

/-- A layer's signature: its counter, its 64 chain values, then its path from the leaf up. -/
def layerSignatureToBytes {layer : Layer} (signature : LayerSignature layer) : List UInt8 :=
  bigEndianBytes 4 signature.counter ++ digestsPayload signature.chainValues ++
    digestsPayload signature.authenticationPath

/-- A signature's 7740 bytes, as EthLib lays them out: the randomizer, each FORS tree's opening,
then each layer's signature from the bottom. -/
def signatureToBytes (signature : Signature) : List UInt8 :=
  littleEndianBytes 16 signature.randomizer ++
    (List.ofFn signature.forsOpening).flatMap forsOpeningToBytes ++
    (List.finRange layerCount).flatMap fun layer => layerSignatureToBytes (signature.layers layer)

/-! ## Numbers and their bytes -/

private theorem bigEndianNat_append_singleton (bytes : List UInt8) (byte : UInt8) :
    bigEndianNat (bytes ++ [byte]) = 256 * bigEndianNat bytes + byte.toNat := by
  simp [bigEndianNat, List.foldl_append]

/-- The byte `extractLsb' (8 i) 8` of a number is its base-256 digit `i`. -/
private theorem toNat_byte {w : Nat} (value : BitVec w) (i : Nat) :
    (UInt8.ofBitVec (value.extractLsb' (8 * i) 8)).toNat = value.toNat / 256 ^ i % 256 := by
  simp [BitVec.extractLsb'_toNat, Nat.shiftRight_eq_div_pow, Nat.pow_mul]

/-- `n` base-256 digits of `m`, least significant first, are `m` modulo `256 ^ n`. -/
private theorem littleEndianNat_digits {n : Nat} (m : Nat) (bytes : Fin n → UInt8)
    (hbytes : ∀ i, (bytes i).toNat = m / 256 ^ i.val % 256) :
    littleEndianNat (List.ofFn bytes) = m % 256 ^ n := by
  induction n generalizing m with
  | zero => simp [littleEndianNat, Nat.mod_one]
  | succ n ih =>
    have tail := ih (m / 256) (fun i => bytes i.succ) fun i => by
      rw [hbytes i.succ, Fin.val_succ, Nat.pow_succ', Nat.div_div_eq_div_mul]
    rw [List.ofFn_succ, littleEndianNat_cons, tail, hbytes 0, Nat.pow_succ', Nat.mod_mul]
    simp

/-- `n` base-256 digits of `m`, most significant first, are `m` modulo `256 ^ n`. -/
private theorem bigEndianNat_digits {n : Nat} (m : Nat) (bytes : Fin n → UInt8)
    (hbytes : ∀ i : Fin n, (bytes i).toNat = m / 256 ^ (n - 1 - i.val) % 256) :
    bigEndianNat (List.ofFn bytes) = m % 256 ^ n := by
  induction n generalizing m with
  | zero => simp [bigEndianNat, Nat.mod_one]
  | succ n ih =>
    have head := ih (m / 256) (fun i => bytes i.castSucc) fun i => by
      rw [hbytes i.castSucc, Fin.val_castSucc, Nat.div_div_eq_div_mul, ← Nat.pow_succ']
      congr 3
      omega
    rw [List.ofFn_succ_last, bigEndianNat_append_singleton, head, hbytes (Fin.last n),
      Nat.pow_succ', Nat.mod_mul]
    simp [Nat.add_comm]

private theorem littleEndianNat_littleEndianBytes {n : Nat} (value : BitVec (8 * n)) :
    littleEndianNat (littleEndianBytes n value) = value.toNat := by
  rw [littleEndianBytes, littleEndianNat_digits value.toNat _ fun i => toNat_byte value i,
    Nat.mod_eq_of_lt]
  simpa [Nat.pow_mul] using value.isLt

private theorem bigEndianNat_bigEndianBytes {n : Nat} (value : BitVec (8 * n)) :
    bigEndianNat (bigEndianBytes n value) = value.toNat := by
  rw [bigEndianBytes, bigEndianNat_digits value.toNat _ fun i => toNat_byte value _,
    Nat.mod_eq_of_lt]
  simpa [Nat.pow_mul] using value.isLt

/-- Byte strings of one length are equal when they lay out the same number. -/
private theorem eq_of_littleEndianNat_eq {xs ys : List UInt8} (hlength : xs.length = ys.length)
    (h : littleEndianNat xs = littleEndianNat ys) : xs = ys := by
  induction xs generalizing ys with
  | nil => exact (List.length_eq_zero_iff.mp hlength.symm).symm
  | cons x xs ih =>
    obtain _ | ⟨y, ys⟩ := ys
    · simp at hlength
    · rw [littleEndianNat_cons, littleEndianNat_cons] at h
      have hx := x.toNat_lt
      have hy := y.toNat_lt
      have hbyte : x.toNat = y.toNat := by omega
      rw [UInt8.toNat_inj.mp hbyte, ih (by simpa using hlength) (by omega)]

@[simp] private theorem length_littleEndianBytes_digest (digest : Digest) :
    (littleEndianBytes 16 digest).length = 16 := List.length_ofFn

@[simp] private theorem length_bigEndianBytes_counter (counter : EncodingCounter) :
    (bigEndianBytes 4 counter).length = 4 := List.length_ofFn

/-! ## Slices of a list -/

section Slices

variable {α : Type}

private theorem flatMap_ofFn {β : Type} {n : Nat} (f : Fin n → β) (g : β → List α) :
    (List.ofFn f).flatMap g = (List.ofFn fun i => g (f i)).flatten := by
  rw [List.flatMap_def, List.map_ofFn]
  rfl

private theorem length_flatten_ofFn {n width : Nat} (pieces : Fin n → List α)
    (h : ∀ i, (pieces i).length = width) : (List.ofFn pieces).flatten.length = width * n := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [List.ofFn_succ, List.flatten_cons, List.length_append, h 0,
      ih (fun i => pieces i.succ) fun i => h i.succ, Nat.mul_succ, Nat.add_comm]

/-- A slice within the left part of an append. -/
private theorem take_drop_append_left {xs ys : List α} {offset count : Nat}
    (h : offset + count ≤ xs.length) :
    ((xs ++ ys).drop offset).take count = (xs.drop offset).take count := by
  rw [List.drop_append_of_le_length (by omega), List.take_append_of_le_length (by simp; omega)]

/-- A slice within the right part of an append. -/
private theorem take_drop_append_right {xs ys : List α} {offset count : Nat} (inner : Nat)
    (h : offset = xs.length + inner) :
    ((xs ++ ys).drop offset).take count = (ys.drop inner).take count := by
  subst h
  rw [List.drop_append, List.drop_eq_nil_of_le (by omega), List.nil_append,
    Nat.add_sub_cancel_left]

/-- A slice within one piece of a flattening, the pieces before it of one width. -/
private theorem take_drop_flatten_ofFn {n width : Nat} {pieces : Fin n → List α} (i : Fin n)
    (hwidth : ∀ j : Fin n, j < i → (pieces j).length = width) {offset inner count : Nat}
    (hoffset : offset = width * i.val + inner) (hcount : inner + count ≤ (pieces i).length) :
    ((List.ofFn pieces).flatten.drop offset).take count = ((pieces i).drop inner).take count := by
  subst hoffset
  induction n with
  | zero => exact i.elim0
  | succ n ih =>
    rw [List.ofFn_succ, List.flatten_cons]
    induction i using Fin.cases with
    | zero => simpa using take_drop_append_left hcount
    | succ i =>
      rw [take_drop_append_right (width * i.val + inner)
        (by rw [hwidth 0 (Fin.succ_pos i), Fin.val_succ, Nat.mul_succ]; omega)]
      exact ih (pieces := fun j => pieces j.succ) i
        (fun j hj => hwidth j.succ (Fin.succ_lt_succ_iff.mpr hj)) hcount

/-- A slice is its first `m` elements, then the next `n`. -/
private theorem take_drop_add (xs : List α) (offset m n : Nat) {next : Nat}
    (h : next = offset + m) :
    (xs.drop offset).take (m + n) = (xs.drop offset).take m ++ (xs.drop next).take n := by
  rw [List.take_add, List.drop_drop, h]

/-- A slice is its `n` pieces of `width` elements. -/
private theorem take_drop_mul (xs : List α) (offset width n : Nat) :
    (xs.drop offset).take (width * n) =
      (List.ofFn fun i : Fin n => (xs.drop (offset + width * i.val)).take width).flatten := by
  induction n generalizing offset with
  | zero => simp
  | succ n ih =>
    rw [Nat.mul_succ, Nat.add_comm, take_drop_add xs offset width (width * n) rfl, ih,
      List.ofFn_succ, List.flatten_cons]
    simp only [Fin.val_zero, Nat.mul_zero, Nat.add_zero, Fin.val_succ, Nat.mul_succ]
    congr 3
    funext i
    congr 2
    omega

end Slices

/-! ## Digests and counters in place -/

private theorem littleEndianNat_digest (digest : Digest) :
    littleEndianNat (littleEndianBytes 16 digest) = digest.toNat :=
  littleEndianNat_littleEndianBytes (n := 16) digest

private theorem bigEndianNat_counter (counter : EncodingCounter) :
    bigEndianNat (bigEndianBytes 4 counter) = counter.toNat :=
  bigEndianNat_bigEndianBytes (n := 4) counter

private theorem digestAt_eq {bytes : List UInt8} {offset : Nat} {digest : Digest}
    (h : (bytes.drop offset).take 16 = littleEndianBytes 16 digest) :
    digestAt bytes offset = digest := by
  apply BitVec.eq_of_toNat_eq
  rw [digestAt, h, littleEndianNat_digest]
  exact (BitVec.toNat_ofNat _ _).trans (Nat.mod_eq_of_lt digest.isLt)

private theorem counterAt_eq {bytes : List UInt8} {offset : Nat} {counter : EncodingCounter}
    (h : (bytes.drop offset).take 4 = bigEndianBytes 4 counter) :
    counterAt bytes offset = counter := by
  apply BitVec.eq_of_toNat_eq
  rw [counterAt, h, bigEndianNat_counter]
  exact (BitVec.toNat_ofNat _ _).trans (Nat.mod_eq_of_lt counter.isLt)

private theorem digestsPayload_eq {n : Nat} (digests : Fin n → Digest) :
    digestsPayload digests = (List.ofFn fun i => littleEndianBytes 16 (digests i)).flatten :=
  flatMap_ofFn digests (littleEndianBytes 16)

@[simp] private theorem digestsPayload_length {n : Nat} (digests : Fin n → Digest) :
    (digestsPayload digests).length = 16 * n := by
  rw [digestsPayload_eq, length_flatten_ofFn _ fun i => length_littleEndianBytes_digest (digests i)]

/-- The digest `i` of a payload, 16 bytes from `16 i`. -/
private theorem digestsPayload_slice {n : Nat} (digests : Fin n → Digest) (i : Fin n)
    {offset : Nat} (h : offset = 16 * i.val) :
    ((digestsPayload digests).drop offset).take 16 = littleEndianBytes 16 (digests i) := by
  rw [digestsPayload_eq,
    take_drop_flatten_ofFn i (fun j _ => length_littleEndianBytes_digest (digests j))
      (by rw [h, Nat.add_zero]) (by simp)]
  simp

/-- The payload of the digests read 16 bytes apart. -/
private theorem digestsPayload_digestAt {bytes : List UInt8} {n offset : Nat}
    (h : offset + 16 * n ≤ bytes.length) :
    digestsPayload (fun i : Fin n => digestAt bytes (offset + 16 * i.val)) =
      (bytes.drop offset).take (16 * n) := by
  rw [digestsPayload_eq, take_drop_mul]
  congr 2
  funext i
  have := i.isLt
  exact digestAt_bytes (by omega)

/-! ## The signature's parts in place -/

@[simp] private theorem forsOpeningToBytes_length (opening : ForsTreeOpening) :
    (forsOpeningToBytes opening).length = 176 := by
  rw [forsOpeningToBytes, List.length_append, length_littleEndianBytes_digest,
    digestsPayload_length]
  rfl

@[simp] private theorem layerSignatureToBytes_length {layer : Layer}
    (signature : LayerSignature layer) :
    (layerSignatureToBytes signature).length = 1028 + 16 * layerHeight layer := by
  rw [layerSignatureToBytes, List.length_append, List.length_append,
    length_bigEndianBytes_counter, digestsPayload_length, digestsPayload_length]
  rfl

/-- Every layer below `layer` takes `1156` bytes. -/
private theorem layerSignatureToBytes_length_of_lt {layer below : Layer} (h : below < layer)
    (signature : LayerSignature below) : (layerSignatureToBytes signature).length = 1156 := by
  have : below.val < layer.val := h
  have := layer.isLt
  simp only [layerSignatureToBytes_length, layerHeight, layerCount] at *
  split <;> omega

private theorem forsOpenings_length (openings : ForsTreeIndex → ForsTreeOpening) :
    ((List.ofFn openings).flatMap forsOpeningToBytes).length = 4224 := by
  rw [flatMap_ofFn, length_flatten_ofFn _ fun _ => forsOpeningToBytes_length _]
  rfl

/-- The randomizer and the FORS openings take `16 + 24 · 176 = 4240` bytes. -/
private theorem randomizerForsOpenings_length (signature : Signature) :
    (littleEndianBytes 16 signature.randomizer ++
      (List.ofFn signature.forsOpening).flatMap forsOpeningToBytes).length = 4240 := by
  rw [List.length_append, length_littleEndianBytes_digest, forsOpenings_length]

private theorem finRange_layerCount : List.finRange layerCount = [0, 1, 2] := rfl

theorem signatureToBytes_length (signature : Signature) :
    (signatureToBytes signature).length = 7740 := by
  simp only [signatureToBytes, List.length_append, length_littleEndianBytes_digest,
    forsOpenings_length, finRange_layerCount, List.flatMap_cons, List.flatMap_nil,
    layerSignatureToBytes_length, List.length_nil]
  rfl

/-- A slice within FORS tree `forsTree`'s opening. -/
private theorem signatureToBytes_fors (signature : Signature) (forsTree : ForsTreeIndex)
    {offset inner count : Nat} (hoffset : offset = 16 + 176 * forsTree.val + inner)
    (hcount : inner + count ≤ 176) :
    ((signatureToBytes signature).drop offset).take count =
      ((forsOpeningToBytes (signature.forsOpening forsTree)).drop inner).take count := by
  have : forsTree.val < 24 := forsTree.isLt
  rw [signatureToBytes,
    take_drop_append_left (by rw [randomizerForsOpenings_length]; omega),
    take_drop_append_right (176 * forsTree.val + inner)
      (by simp only [length_littleEndianBytes_digest]; omega),
    flatMap_ofFn,
    take_drop_flatten_ofFn forsTree (fun _ _ => forsOpeningToBytes_length _) rfl (by simpa)]

/-- A slice within layer `layer`'s signature. -/
private theorem signatureToBytes_layer (signature : Signature) (layer : Layer)
    {offset inner count : Nat} (hoffset : offset = layerOffset layer + inner)
    (hcount : inner + count ≤ 1028 + 16 * layerHeight layer) :
    ((signatureToBytes signature).drop offset).take count =
      ((layerSignatureToBytes (signature.layers layer)).drop inner).take count := by
  rw [signatureToBytes,
    take_drop_append_right (1156 * layer.val + inner)
      (by rw [randomizerForsOpenings_length, hoffset, layerOffset]; omega),
    List.finRange, flatMap_ofFn,
    take_drop_flatten_ofFn layer (fun _ h => layerSignatureToBytes_length_of_lt h _) rfl
      (by simpa)]

/-! ## A signature read from its bytes -/

theorem signatureOfBytes_signatureToBytes (signature : Signature) :
    signatureOfBytes (signatureToBytes signature) = signature := by
  have randomizer : digestAt (signatureToBytes signature) 0 = signature.randomizer := by
    apply digestAt_eq
    rw [signatureToBytes,
      take_drop_append_left (by rw [randomizerForsOpenings_length]; omega),
      take_drop_append_left (by simp)]
    simp
  have secret (forsTree : ForsTreeIndex) :
      digestAt (signatureToBytes signature) (16 + 176 * forsTree.val) =
        (signature.forsOpening forsTree).secret := by
    apply digestAt_eq
    rw [signatureToBytes_fors signature forsTree (inner := 0) (by omega) (by omega),
      forsOpeningToBytes,
      take_drop_append_left (by simp)]
    simp
  have path (forsTree : ForsTreeIndex) (level : Fin forsTreeHeight) :
      digestAt (signatureToBytes signature) (32 + 176 * forsTree.val + 16 * level.val) =
        (signature.forsOpening forsTree).path level := by
    have : level.val < 10 := level.isLt
    apply digestAt_eq
    rw [signatureToBytes_fors signature forsTree (inner := 16 + 16 * level.val) (by omega)
        (by omega),
      forsOpeningToBytes, take_drop_append_right (16 * level.val) (by simp),
      digestsPayload_slice _ _ rfl]
  have counter (layer : Layer) :
      counterAt (signatureToBytes signature) (layerOffset layer) =
        (signature.layers layer).counter := by
    apply counterAt_eq
    rw [signatureToBytes_layer signature layer (inner := 0) (by omega) (by omega),
      layerSignatureToBytes,
      take_drop_append_left (by simp), take_drop_append_left (by simp)]
    simp
  have chainValue (layer : Layer) (chain : ChainIndex) :
      digestAt (signatureToBytes signature) (layerOffset layer + 4 + 16 * chain.val) =
        (signature.layers layer).chainValues chain := by
    have : chain.val < 64 := chain.isLt
    apply digestAt_eq
    rw [signatureToBytes_layer signature layer (inner := 4 + 16 * chain.val) (by omega)
        (by omega),
      layerSignatureToBytes,
      take_drop_append_left (by
        rw [List.length_append, length_bigEndianBytes_counter, digestsPayload_length]
        exact (by omega : 4 + 16 * chain.val + 16 ≤ 4 + 16 * 64)),
      take_drop_append_right (16 * chain.val) (by simp),
      digestsPayload_slice _ _ rfl]
  have authentication (layer : Layer) (level : Fin (layerHeight layer)) :
      digestAt (signatureToBytes signature) (layerOffset layer + 4 + 1024 + 16 * level.val) =
        (signature.layers layer).authenticationPath level := by
    have := level.isLt
    apply digestAt_eq
    rw [signatureToBytes_layer signature layer (inner := 1028 + 16 * level.val) (by omega)
        (by omega),
      layerSignatureToBytes,
      take_drop_append_right (16 * level.val)
        (by rw [List.length_append, length_bigEndianBytes_counter, digestsPayload_length]; rfl),
      digestsPayload_slice _ _ rfl]
  -- Each field is read where the layout puts it.
  simp only [signatureOfBytes, randomizer, secret, path, counter, chainValue, authentication]

/-- Every 7740 bytes are the bytes of the signature they read. -/
theorem signatureToBytes_signatureOfBytes {bytes : List UInt8} (h : bytes.length = 7740) :
    signatureToBytes (signatureOfBytes bytes) = bytes := by
  have heights : forsTreeHeight = 10 ∧ chainCount = 64 := ⟨rfl, rfl⟩
  have fors (forsTree : ForsTreeIndex) :
      forsOpeningToBytes ((signatureOfBytes bytes).forsOpening forsTree) =
        (bytes.drop (16 + 176 * forsTree.val)).take (16 + 16 * forsTreeHeight) := by
    have : forsTree.val < 24 := forsTree.isLt
    rw [forsOpeningToBytes, take_drop_add bytes _ 16 _ (next := 32 + 176 * forsTree.val) (by omega)]
    exact congrArg₂ (· ++ ·) (digestAt_bytes (by omega)) (digestsPayload_digestAt (by omega))
  have layer (layer : Layer) :
      layerSignatureToBytes ((signatureOfBytes bytes).layers layer) =
        (bytes.drop (layerOffset layer)).take (4 + 16 * chainCount + 16 * layerHeight layer) := by
    have : layerOffset layer + 1028 + 16 * layerHeight layer ≤ 7740 := by
      have : layer.val < 3 := layer.isLt
      unfold layerOffset layerHeight
      split <;> omega
    rw [layerSignatureToBytes,
      take_drop_add bytes _ _ _ (next := layerOffset layer + 4 + 1024) (by omega),
      take_drop_add bytes _ 4 _ (next := layerOffset layer + 4) rfl]
    exact congrArg₂ (· ++ ·)
      (congrArg₂ (· ++ ·) (counterAt_bytes (by omega)) (digestsPayload_digestAt (by omega)))
      (digestsPayload_digestAt (by omega))
  have randomizer : littleEndianBytes 16 (signatureOfBytes bytes).randomizer =
      (bytes.drop 0).take 16 := digestAt_bytes (by omega)
  have forsOpenings : (List.ofFn (signatureOfBytes bytes).forsOpening).flatMap forsOpeningToBytes =
      (bytes.drop 16).take 4224 := by
    rw [flatMap_ofFn, show 4224 = 176 * forsTreeCount from rfl, take_drop_mul]
    simp only [fors]
    rfl
  have layers : (List.finRange layerCount).flatMap
      (fun layer => layerSignatureToBytes ((signatureOfBytes bytes).layers layer)) =
        (bytes.drop 4240).take 3500 := by
    have offsets : layerOffset 0 = 4240 ∧ layerOffset 1 = 5396 ∧ layerOffset 2 = 6552 :=
      ⟨rfl, rfl, rfl⟩
    have lengths : layerHeight 0 = 8 ∧ layerHeight 1 = 8 ∧ layerHeight 2 = 10 := ⟨rfl, rfl, rfl⟩
    simp only [finRange_layerCount, List.flatMap_cons, List.flatMap_nil, List.append_nil, layer,
      offsets, lengths, heights]
    rw [show 3500 = 1156 + (1156 + 1188) by omega,
      take_drop_add bytes 4240 1156 _ (next := 5396) (by omega),
      take_drop_add bytes 5396 1156 1188 (next := 6552) (by omega)]
  calc signatureToBytes (signatureOfBytes bytes)
      = (bytes.drop 0).take 16 ++ (bytes.drop 16).take 4224 ++ (bytes.drop 4240).take 3500 := by
        rw [signatureToBytes, randomizer, forsOpenings, layers]
    _ = (bytes.drop 0).take (16 + 4224 + 3500) := by
        rw [take_drop_add bytes 0 (16 + 4224) 3500 (next := 4240) (by omega),
          take_drop_add bytes 0 16 4224 (next := 16) (by omega)]
    _ = bytes := by rw [List.drop_zero, List.take_of_length_le (by omega)]

/-! ## A public key and a message -/

theorem publicKeyOfBytes_toBytes (publicKey : Sphincs.PublicKey) :
    publicKeyOfBytes publicKey.toBytes = publicKey := by
  have seedLength : (littleEndianBytes 16 publicKey.publicSeed).length = 16 := List.length_ofFn
  have seed : digestAt publicKey.toBytes 0 = publicKey.publicSeed := by
    apply digestAt_eq
    rw [Sphincs.PublicKey.toBytes, take_drop_append_left (by omega), List.drop_zero,
      List.take_of_length_le (by omega)]
  have root : digestAt publicKey.toBytes 16 = publicKey.root := by
    apply digestAt_eq
    rw [Sphincs.PublicKey.toBytes, take_drop_append_right 0 (by omega), List.drop_zero,
      List.take_of_length_le (by simp)]
  rw [publicKeyOfBytes, seed, root]

/-- Every 32 bytes are the bytes of the public key they read. -/
theorem toBytes_publicKeyOfBytes {bytes : List UInt8} (h : bytes.length = 32) :
    (publicKeyOfBytes bytes).toBytes = bytes :=
  calc (publicKeyOfBytes bytes).toBytes
      = (bytes.drop 0).take 16 ++ (bytes.drop 16).take 16 :=
        congrArg₂ (· ++ ·) (digestAt_bytes (by omega)) (digestAt_bytes (by omega))
    _ = bytes := by
        rw [← take_drop_add bytes 0 16 16 (next := 16) rfl, List.drop_zero,
          List.take_of_length_le (by omega)]

/-- The message of a word lays out its bytes little-endian. -/
theorem littleEndianBytes_messageOfWord (hash : Word) :
    littleEndianBytes 32 (messageOfWord hash) = hash.bytes :=
  littleEndianBytes_littleEndianNat (Word.bytes_length hash)

theorem messageOfWord_injective : Function.Injective messageOfWord := by
  intro hash hash' h
  have bytes : hash.bytes = hash'.bytes := by
    rw [← littleEndianBytes_messageOfWord, h, littleEndianBytes_messageOfWord]
  have toNat (word : Word) : word.toNat = bigEndianNat word.bytes :=
    (bigEndianNat_bigEndianBytes (n := 32) word).symm
  exact BitVec.eq_of_toNat_eq (by rw [toNat, toNat hash', bytes])

end LeanSphincsVerifier
