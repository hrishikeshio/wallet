import LeanSphincsVerifier.Proofs.Digest
import LeanSphincsVerifier.Proofs.DigitSum

/-!
# A layer of the hypertree

`_layer` is the statement's one-time leaf (`otsLeaf`) followed by the fold of the key's path
(`treeFold`), `layer_result`: the encoding hash is the statement's (`Enc`), its 64 two-bit digits
are `base_2b`'s (`digit_toNat`) and their sum, added two digits then two nibbles at a time
(`digitSums_eq`), the codeword check (`layerSum_eq`); `_wotsLeaf` walks
each chain from its digit and hashes the ends (`wotsLeaf_digest`); `_climb` folds the path.
-/

namespace LeanSphincsVerifier

open HashSig HashSig.OverPermutation Sphincs Sphincs.Verification
open LeanVM.Semantics (KeccakState)

/-- A layer's answer as an option: the root the layer's signature leads to, when its counter
encodes what it signs. -/
def layerResult (result : Bool × Word) : Option Digest :=
  if result.1 then some result.2.digest else none

theorem layerResult_false (w : Word) : layerResult (false, w) = none := rfl

theorem layerResult_true (w : Word) : layerResult (true, w) = some w.digest := rfl

/-! ## Address words -/

/-- A one-time key's word: the prefix's layer and tree, the leaf as the key pair. -/
theorem keyWord_toNat {treePrefix leaf : Word} {lay tr e : Nat}
    (hp : treePrefix.toNat = lay * 2 ^ 224 + tr * 2 ^ 128) (hl : leaf.toNat = e)
    (he : e < 2 ^ 32) :
    (treePrefix ||| (leaf <<< 64)).toNat = lay * 2 ^ 224 + tr * 2 ^ 128 + e * 2 ^ 64 := by
  have hs : (leaf <<< 64 : Word).toNat = e * 2 ^ 64 := by
    rw [toNat_shiftLeft_of_lt 64 (by rw [hl]; omega), hl]
  rw [toNat_or_of_lt 128 (by rw [hp]; omega) (by rw [hs]; omega), hp, hs]

/-- Setting an address's type, between its tree and its key pair. -/
theorem typeWord_toNat {adrs ty : Word} {high e t : Nat} (ha : adrs.toNat = high + e * 2 ^ 64)
    (hhigh : high % 2 ^ 128 = 0) (he : e < 2 ^ 32) (hty : ty.toNat = t * 2 ^ 96)
    (ht : t < 2 ^ 32) :
    (adrs ||| ty).toNat = high + t * 2 ^ 96 + e * 2 ^ 64 := by
  rw [toNat_or_between 128 96 ha hhigh (by omega) (by omega) (by rw [hty]; omega)
    (by rw [hty]; omega), hty]

/-- An address's last two words, `z << 32 | n`. -/
theorem lowWords_toNat (z n : Nat) (hz : z < 2 ^ 32) (hn : n < 2 ^ 32) :
    ((BitVec.ofNat 256 z <<< 32) ||| BitVec.ofNat 256 n : Word).toNat = z * 2 ^ 32 + n := by
  have h1 : (BitVec.ofNat 256 z <<< 32 : Word).toNat = z * 2 ^ 32 := by
    rw [toNat_shiftLeft_of_lt 32 (by rw [toNat_ofNat_of_lt (by omega)]; omega),
      toNat_ofNat_of_lt (by omega)]
  rw [toNat_or_of_lt 32 (by rw [h1]; omega) (by rw [toNat_ofNat_of_lt (by omega)]; omega), h1,
    toNat_ofNat_of_lt (by omega)]

theorem word_eq_ofNat {w : Word} {a : Nat} (h : w.toNat = a) : w = BitVec.ofNat 256 a := by
  apply BitVec.eq_of_toNat_eq
  rw [h, toNat_ofNat_of_lt (h ▸ w.isLt)]

/-! ## The encoding's digits -/

theorem base2bDigits_val (d : Digest) (i : ChainIndex) :
    (TargetSum.base2bDigits d i).val =
      d.toNat / 2 ^ (8 * (i.val / 4) + 6 - 2 * (i.val % 4)) % 2 ^ 2 := by
  simp [TargetSum.base2bDigits, Nat.shiftRight_eq_div_pow, winternitzBits]

/-- **A digit**: the contract's digit `i` of the encoding hash, `(digits >> (126 - 2i)) & 3`, is
`base_2b`'s digit `i` of the statement's digest. -/
theorem digit_toNat (K : Word) (i : ChainIndex) :
    (((K >>> 128) >>> (126 - 2 * i.val)) &&& 3 : Word).toNat =
      (TargetSum.base2bDigits K.digest i).val := by
  have hi : i.val < 64 := i.isLt
  have hbytes : beBytes 16 (K.toNat / 2 ^ 128) = leBytes 16 K.digest.toNat := by
    have h := littleEndianBytes_digest K
    rw [littleEndianBytes_eq 16 K.digest] at h
    rw [← Word.head_eq]
    exact h.symm
  have hb : K.toNat / 2 ^ 128 / 2 ^ (8 * (15 - i.val / 4)) % 2 ^ 8 =
      K.digest.toNat / 2 ^ (8 * (i.val / 4)) % 2 ^ 8 :=
    byte_of_beBytes_eq_leBytes hbytes (p := i.val / 4) (by omega)
  have e1 := div_mod_div_mod (K.toNat / 2 ^ 128) (8 * (15 - i.val / 4)) (6 - 2 * (i.val % 4)) 2 8
    (by omega)
  have e2 := div_mod_div_mod K.digest.toNat (8 * (i.val / 4)) (6 - 2 * (i.val % 4)) 2 8 (by omega)
  rw [base2bDigits_val, toNat_and_mask _ 2 _ rfl, toNat_ushiftRight', toNat_ushiftRight',
    show 126 - 2 * i.val = 8 * (15 - i.val / 4) + (6 - 2 * (i.val % 4)) by omega, ← e1, hb,
    show 8 * (i.val / 4) + 6 - 2 * (i.val % 4) = 8 * (i.val / 4) + (6 - 2 * (i.val % 4)) by omega,
    ← e2]

theorem digit_eq (K : Word) (i : ChainIndex) :
    (((K >>> 128) >>> (126 - 2 * i.val)) &&& 3 : Word) =
      BitVec.ofNat 256 (TargetSum.base2bDigits K.digest i).val :=
  word_eq_ofNat (digit_toNat K i)

theorem digitSum_le (x : Encoding) : digitSum x ≤ 192 := by
  unfold digitSum
  calc ∑ i, (x i).val ≤ ∑ _i : ChainIndex, 3 :=
        Finset.sum_le_sum fun i _ => by
          have := (x i).isLt
          simp only [chainLength, winternitzBits] at this
          omega
    _ = 192 := by simp [chainCount]

/-- **The codeword check**: the contract's sum of the digits is their digit sum. -/
theorem layerSum_eq (K : Word) :
    (List.range 64).foldl (fun sum k => sum + (((K >>> 128) >>> (2 * k)) &&& 3)) 0 =
      BitVec.ofNat 256 (digitSum (TargetSum.base2bDigits K.digest)) := by
  rw [foldl_add_word]
  suffices h : ∑ k ∈ Finset.range 64, (((K >>> 128) >>> (2 * k)) &&& 3 : Word).toNat =
      digitSum (TargetSum.base2bDigits K.digest) by rw [h]
  let g : Nat → Nat := fun j => (((K >>> 128) >>> (126 - 2 * j)) &&& 3 : Word).toNat
  have hdigits : digitSum (TargetSum.base2bDigits K.digest) = ∑ j ∈ Finset.range 64, g j := by
    unfold digitSum
    rw [← show ∑ i : ChainIndex, g i.val = ∑ j ∈ Finset.range 64, g j from
      Fin.sum_univ_eq_sum_range g 64]
    exact Finset.sum_congr rfl fun i _ => (digit_toNat K i).symm
  rw [hdigits, ← Finset.sum_range_reflect]
  exact Finset.sum_congr rfl fun j hj => by
    have := Finset.mem_range.mp hj
    simp only [g]
    rw [show 2 * (64 - 1 - j) = 126 - 2 * j by omega]

/-! ## The statement's one-time leaf -/

variable (π : KeccakState → KeccakState)

theorem otsLeaf_run (publicSeed : PublicParameter) (layer : Layer) (tree : TreeIndex)
    (leaf : TreeLeafIndex) (message : Digest) (counter : EncodingCounter)
    (values : ChainIndex → Digest) :
    Id.run (otsLeaf π publicSeed layer tree leaf message counter values) =
      (TargetSum.decodeDigest (Id.run (tweakableHash π publicSeed (.encoding layer tree leaf)
        (littleEndianBytes 16 message ++ bigEndianBytes 4 counter)))).map fun encoding =>
          Id.run (leafHash π publicSeed layer tree leaf fun i =>
            Id.run (recoverChain π publicSeed layer tree leaf i (encoding i) (values i))) := by
  unfold otsLeaf encode
  simp only [Id.run_bind, bind_assoc, pure_bind]
  generalize TargetSum.decodeDigest (Id.run (tweakableHash π publicSeed (.encoding layer tree leaf)
    (littleEndianBytes 16 message ++ bigEndianBytes 4 counter))) = d
  cases d with
  | none => rfl
  | some encoding =>
    simp only [Option.map_some, Id.run_bind, Id.run_pure, sequenceFin_run]

/-- `_hashList`'s payload: each word's head, the statement's digests one after the other. -/
theorem flatMap_head_eq {n : Nat} (g : Nat → Word) (e : Fin n → Digest)
    (h : ∀ i : Fin n, (g i.val).digest = e i) :
    ((List.range n).map g).flatMap Word.head = digestsPayload e := by
  unfold digestsPayload
  have hhead : (Word.head : Word → List UInt8) = fun w => littleEndianBytes 16 w.digest :=
    funext fun w => (littleEndianBytes_digest w).symm
  rw [hhead, ← List.flatMap_map (f := Word.digest) (g := littleEndianBytes 16), List.map_map]
  congr 1
  apply List.ext_getElem
  · simp
  · intro i h1 h2
    simp only [List.getElem_map, List.getElem_range, List.getElem_ofFn, Function.comp]
    simp only [List.length_map, List.length_range] at h1
    exact h ⟨i, h1⟩

/-! ## The layer -/

variable (calldata : List UInt8)

section Layer

variable {off : Nat} (hcd : off + 7740 ≤ calldata.length) {seed : Word}
  {publicSeed : PublicParameter} (hseedHead : seed.head = littleEndianBytes 16 publicSeed)
  (hseed : seed &&& (BitVec.allOnes 256 >>> 128) = 0) (layer : Layer) (index : Index)

include hcd hseedHead hseed in
/-- **`_wotsLeaf`**: the chains walked from the encoding's digits to their ends, hashed, are the
statement's one-time leaf of the chain values. -/
theorem wotsLeaf_digest {adrs : Word}
    (hadrs : adrs.toNat = layer.val * 2 ^ 224 + (treeOfIndex layer index).val * 2 ^ 128 +
      (leafOfIndex layer index).val * 2 ^ 64)
    (K : Word) {offset : Nat} (hoffset : offset = off + layerOffset layer + 4) :
    (Contract.wotsLeaf π calldata seed adrs (K >>> 128) offset).digest =
      Id.run (leafHash π publicSeed layer (treeOfIndex layer index) (leafOfIndex layer index)
        fun i => Id.run (recoverChain π publicSeed layer (treeOfIndex layer index)
          (leafOfIndex layer index) i (TargetSum.base2bDigits K.digest i)
          (((signatureOfBytes ((calldata.drop off).take 7740)).layers layer).chainValues i))) := by
  have hlay : layer.val < 3 := layer.isLt
  have htr : (treeOfIndex layer index).val < 2 ^ 26 := (treeOfIndex layer index).isLt
  have he : (leafOfIndex layer index).val < 2 ^ 10 := (leafOfIndex layer index).isLt
  have hlo : layerOffset layer ≤ 6552 := by unfold layerOffset; omega
  have hpk : (adrs ||| Contract.WOTS_PK).bytes =
      (hashDomainFields (.leaf layer (treeOfIndex layer index)
        (leafOfIndex layer index))).toBytes := by
    refine Word.bytes_eq_address .wotsPublicKey ?_ (by omega) (by omega) (by omega) (by omega)
      (by omega)
    rw [typeWord_toNat (high := layer.val * 2 ^ 224 + (treeOfIndex layer index).val * 2 ^ 128)
      hadrs (by omega) (by omega) (show Contract.WOTS_PK.toNat = 1 * 2 ^ 96 from rfl) (by omega)]
    simp only [AddressType.word]
    omega
  rw [wotsLeaf_eq π calldata hseed, show Contract.chains = chainCount from rfl]
  rw [flatMap_head_eq _ _ fun i => ?_]
  · exact keccak_addressedHash π _ hseedHead hpk
  -- chain `i`
  have hi : i.val < 64 := i.isLt
  have hd := (TargetSum.base2bDigits K.digest i).isLt
  simp only [chainLength, winternitzBits] at hd
  unfold chainEnd
  rw [digit_eq K i]
  have hchain : ∀ t : Fin (chainLength - 1),
      ((adrs ||| (BitVec.ofNat 256 i.val <<< 32)) ||| BitVec.ofNat 256 t.val).bytes =
        (hashDomainFields (.chain layer (treeOfIndex layer index) (leafOfIndex layer index) i
          t)).toBytes := by
    intro t
    have ht : t.val < 3 := t.isLt
    refine Word.bytes_eq_address .wotsHash ?_ (by omega) (by omega) (by omega) (by omega)
      (by omega)
    have hc : (BitVec.ofNat 256 i.val <<< 32 : Word).toNat = i.val * 2 ^ 32 := by
      rw [toNat_shiftLeft_of_lt 32 (by rw [toNat_ofNat_of_lt (by omega)]; omega),
        toNat_ofNat_of_lt (by omega)]
    have h1 : (adrs ||| (BitVec.ofNat 256 i.val <<< 32)).toNat =
        adrs.toNat + i.val * 2 ^ 32 := by
      rw [toNat_or_of_lt 64 (by rw [hadrs]; omega) (by rw [hc]; omega), hc]
    rw [toNat_or_of_lt 32 (by rw [h1, hadrs]; omega)
      (by rw [toNat_ofNat_of_lt (by omega)]; omega), h1, hadrs, toNat_ofNat_of_lt (by omega)]
    simp only [AddressType.word]
    omega
  rw [chain_digest π calldata hseedHead _ _ hchain (by omega),
    show offset + 16 * i.val = off + (layerOffset layer + 4 + 16 * i.val) by omega,
    calldataload_digest hcd (by omega)]
  rfl

include hcd hseedHead hseed in
/-- **`_layer`**: whether the counter encodes `signed`, and the root of the tree its signature
leads to, are the statement's one-time leaf and the fold of its path, at `K_l(idx)`. -/
theorem layer_result {treePrefix leaf height signed : Word} {message : Digest} {offset : Nat}
    (hprefix : treePrefix.toNat = layer.val * 2 ^ 224 + (treeOfIndex layer index).val * 2 ^ 128)
    (hleaf : leaf.toNat = (leafOfIndex layer index).val)
    (hheight : height = BitVec.ofNat 256 (layerHeight layer))
    (hsigned : signed.digest = message) (hoffset : offset = off + layerOffset layer) :
    layerResult (Contract.layer π calldata seed treePrefix leaf height signed offset) =
      (Id.run (otsLeaf π publicSeed layer (treeOfIndex layer index) (leafOfIndex layer index)
        message ((signatureOfBytes ((calldata.drop off).take 7740)).layers layer).counter
        ((signatureOfBytes ((calldata.drop off).take 7740)).layers layer).chainValues)).map
        fun value => Id.run (treeFold π publicSeed layer (treeOfIndex layer index)
          (leafOfIndex layer index) (layerPath (signatureOfBytes ((calldata.drop off).take 7740))
            layer) (layerHeight layer) value) := by
  have hlay : layer.val < 3 := layer.isLt
  have htr : (treeOfIndex layer index).val < 2 ^ 26 := (treeOfIndex layer index).isLt
  have he : (leafOfIndex layer index).val < 2 ^ 10 := (leafOfIndex layer index).isLt
  have hlo : layerOffset layer ≤ 6552 := by unfold layerOffset; omega
  have hH : layerHeight layer ≤ 10 := by unfold layerHeight; split <;> omega
  have hH' : layer.val ≠ 2 → layerHeight layer = 8 := fun h => by unfold layerHeight; simp [h]
  have hlo' : layer.val = 2 → layerOffset layer = 6552 := fun h => by unfold layerOffset; omega
  have hA := keyWord_toNat hprefix hleaf (by omega)
  have hE : ((treePrefix ||| (leaf <<< 64)) ||| Contract.WOTS_ENC).bytes =
      (hashDomainFields (.encoding layer (treeOfIndex layer index)
        (leafOfIndex layer index))).toBytes := by
    refine Word.bytes_eq_address .wotsEncoding ?_ (by omega) (by omega) (by omega) (by omega)
      (by omega)
    rw [typeWord_toNat (high := layer.val * 2 ^ 224 + (treeOfIndex layer index).val * 2 ^ 128)
      hA (by omega) (by omega) (show Contract.WOTS_ENC.toNat = 7 * 2 ^ 96 from rfl) (by omega)]
    simp only [AddressType.word]
    omega
  have hctr : (calldataload calldata offset).bytes.take 4 =
      bigEndianBytes 4
        ((signatureOfBytes ((calldata.drop off).take 7740)).layers layer).counter := by
    rw [hoffset]
    exact calldataload_counter hcd (by omega)
  have hmsg : signed.head = littleEndianBytes 16 message := by
    rw [← hsigned, littleEndianBytes_digest]
  rw [otsLeaf_run]
  simp only [Contract.layer]
  rw [encoding_eq]
  have hK : (keccak π (seed.head ++ ((treePrefix ||| (leaf <<< 64)) ||| Contract.WOTS_ENC).bytes ++
      signed.head ++ (calldataload calldata offset).bytes.take 4)).digest =
      Id.run (tweakableHash π publicSeed (.encoding layer (treeOfIndex layer index)
        (leafOfIndex layer index)) (littleEndianBytes 16 message ++ bigEndianBytes 4
          ((signatureOfBytes ((calldata.drop off).take 7740)).layers layer).counter)) := by
    rw [List.append_assoc (seed.head ++ _), keccak_addressedHash π _ hseedHead hE, hmsg, hctr]
  generalize keccak π (seed.head ++ ((treePrefix ||| (leaf <<< 64)) ||| Contract.WOTS_ENC).bytes ++
      signed.head ++ (calldataload calldata offset).bytes.take 4) = K at hK ⊢
  rw [← hK, digitSums_eq, layerSum_eq K]
  unfold TargetSum.decodeDigest
  have hsum := digitSum_le (TargetSum.base2bDigits K.digest)
  by_cases hv : TargetSum.Valid (TargetSum.base2bDigits K.digest)
  · have hv' : digitSum (TargetSum.base2bDigits K.digest) = 128 := hv
    rw [ite_eq_right (by rw [hv']; exact fun h => h rfl), ite_eq_left hv]
    simp only [layerResult, Option.map_some, ite_true]
    refine congrArg some ?_
    rw [hheight, word_eq_ofNat hleaf]
    rw [climb_digest π calldata hseedHead (treePrefix ||| Contract.TREE) _ (layerHeight layer)
      (leafOfIndex layer index).val (leafOfIndex layer index).val _ (by omega) (by omega)
      (fun l n => hashDomainFields (.node layer (treeOfIndex layer index) (l + 1) n))
      (layerPath (signatureOfBytes ((calldata.drop off).take 7740)) layer) (fun _ _ => rfl)
      ?_ ?_]
    · have hA' := keyWord_toNat hprefix (toNat_ofNat_of_lt (a := (leafOfIndex layer index).val)
        (by omega)) (by omega)
      rw [wotsLeaf_digest π calldata hcd hseedHead hseed layer index hA' K (by omega)]
      rfl
    · -- the nodes' addresses
      intro l hl
      have hn : (leafOfIndex layer index).val / 2 ^ (l + 1) < 2 ^ 10 :=
        lt_of_le_of_lt (Nat.div_le_self _ _) he
      refine Word.bytes_eq_address .tree ?_ (by omega) (by omega) (by omega) (by omega)
        (by omega)
      have hT : (treePrefix ||| Contract.TREE).toNat = treePrefix.toNat + 2 * 2 ^ 96 := by
        rw [toNat_or_of_lt 128 (by rw [hprefix]; omega)
          (by rw [show Contract.TREE.toNat = 2 * 2 ^ 96 from rfl]; omega),
          show Contract.TREE.toNat = 2 * 2 ^ 96 from rfl]
      rw [toNat_or_of_lt 64 (by rw [hT, hprefix]; omega)
        (by rw [lowWords_toNat _ _ (by omega) (by omega)]; omega), hT, hprefix,
        lowWords_toNat _ _ (by omega) (by omega)]
      simp only [AddressType.word]
      omega
    · -- the path
      intro l hl
      have hpath : layerPath (signatureOfBytes ((calldata.drop off).take 7740)) layer l =
          digestAt ((calldata.drop off).take 7740) (layerOffset layer + 4 + 1024 + 16 * l) := by
        unfold layerPath
        rw [dite_eq_left hl]
        rfl
      rw [hpath, show offset + 4 + Contract.chains * 16 + 16 * l =
        off + (layerOffset layer + 4 + 1024 + 16 * l) by
          rw [hoffset, show Contract.chains = 64 from rfl]; omega]
      refine calldataload_head hcd ?_
      by_cases h2 : layer.val = 2
      · have := hlo' h2
        unfold layerHeight at hl
        simp [h2] at hl
        omega
      · have := hH' h2
        unfold layerOffset at hlo ⊢
        omega
  · have hv' : digitSum (TargetSum.base2bDigits K.digest) ≠ 128 := hv
    rw [ite_eq_left (by
      intro h
      have := congrArg BitVec.toNat h
      rw [toNat_ofNat_of_lt (by omega), toNat_ofNat_of_lt (by unfold Contract.targetSum; omega)]
        at this
      exact hv' this), ite_eq_right hv]
    rfl

end Layer

end LeanSphincsVerifier
