import LeanSphincsVerifier.Proofs.Layer

/-!
# FORS

`_forsKey` is the statement's `fors_pkFromSig` (`forsKey_digest`): for each tree `κ`, the leaf is
`F` of the opening's secret at the digest's leaf `s_κ` (`_f`), climbed up the tree's ten levels
(`_climb`); the contract numbers the leaf `κ 2^10 + s_κ` across the trees, which is the
statement's `forsTreeIndex` at every height (`forsIndex_div`), and reads the same bits of it on the
way up. The roots are hashed with `T_k` at the instance's `FORS_ROOTS` address.
-/

namespace LeanSphincsVerifier

open HashSig HashSig.OverPermutation Sphincs Sphincs.Verification
open LeanVM.Semantics (KeccakState)

/-- The contract's number of leaf `s` of tree `k`, at height `l + 1`: the statement's node number in
its tree, `forsTreeIndex`. -/
theorem forsIndex_div (k s l : Nat) (hl : l < 10) :
    (k * 2 ^ 10 + s) / 2 ^ (l + 1) = k * 2 ^ (10 - (l + 1)) + s / 2 ^ (l + 1) := by
  have h : k * 2 ^ 10 = 2 ^ (l + 1) * (k * 2 ^ (10 - (l + 1))) := by
    rw [Nat.mul_comm (2 ^ (l + 1)), Nat.mul_assoc, ← Nat.pow_add,
      show 10 - (l + 1) + (l + 1) = 10 by omega]
  rw [h, Nat.mul_add_div (Nat.two_pow_pos _)]

/-- The tree's number's low ten bits are the leaf's. -/
theorem forsIndex_testBit (k s l : Nat) (hs : s < 2 ^ 10) (hl : l < 10) :
    (k * 2 ^ 10 + s).testBit l = s.testBit l := by
  rw [Nat.mul_comm, Nat.testBit_two_pow_mul_add _ hs, ite_eq_left hl]

variable (π : KeccakState → KeccakState) (calldata : List UInt8)

theorem forsRecover_run (publicSeed : PublicParameter) (index : Index)
    (leaves : ForsTreeIndex → ForsLeafIndex) (opening : ForsTreeIndex → ForsTreeOpening) :
    Id.run (forsRecover π publicSeed index leaves opening) =
      Id.run (forsPublicKey π publicSeed index fun forsTree =>
        Id.run (forsTreeRecover π publicSeed index forsTree (leaves forsTree)
          (opening forsTree))) := by
  simp only [forsRecover, Id.run_bind, sequenceFin_run]

/-- **`_forsKey`**: the FORS public key the opening reaches at the digest's leaves, `low` holding
them ten bits each from the top. `adrs` holds the instance: the bottom key of the index. -/
theorem forsKey_digest {off : Nat} (hcd : off + 7740 ≤ calldata.length) {seed : Word}
    {publicSeed : PublicParameter} (hseedHead : seed.head = littleEndianBytes 16 publicSeed)
    (hseed : seed &&& (BitVec.allOnes 256 >>> 128) = 0) (index : Index) {adrs low : Word}
    (hadrs : adrs.toNat =
      (treeOfIndex 0 index).val * 2 ^ 128 + (leafOfIndex 0 index).val * 2 ^ 64)
    (leaves : ForsTreeIndex → ForsLeafIndex)
    (hleaves : ∀ forsTree : ForsTreeIndex,
      (leaves forsTree).val = low.toNat / 2 ^ (246 - 10 * forsTree.val) % 2 ^ 10) :
    (Contract.forsKey π calldata seed adrs low (off + 16)).digest =
      Id.run (forsRecover π publicSeed index leaves
        (signatureOfBytes ((calldata.drop off).take 7740)).forsOpening) := by
  have htr : (treeOfIndex 0 index).val < 2 ^ 26 := (treeOfIndex 0 index).isLt
  have he : (leafOfIndex 0 index).val < 2 ^ 10 := (leafOfIndex 0 index).isLt
  have hFT : Contract.FORS_TREE.toNat = 3 * 2 ^ 96 := rfl
  have hA : (adrs ||| Contract.FORS_TREE).toNat =
      (treeOfIndex 0 index).val * 2 ^ 128 + 3 * 2 ^ 96 + (leafOfIndex 0 index).val * 2 ^ 64 :=
    typeWord_toNat hadrs (by omega) (by omega) hFT (by omega)
  have hroots : (adrs ||| Contract.FORS_ROOTS).bytes =
      (hashDomainFields (.forsRoots index)).toBytes := by
    refine Word.bytes_eq_address .forsRoots ?_ (by omega) (by omega) (by omega) (by omega)
      (by omega)
    rw [typeWord_toNat hadrs (by omega) (by omega)
      (show Contract.FORS_ROOTS.toNat = 4 * 2 ^ 96 from rfl) (by omega)]
    simp only [AddressType.word]
    omega
  rw [forsRecover_run]
  unfold Contract.forsKey
  rw [hashList_eq π hseed _ 0 (by simp [Contract.forsTrees]) Contract.blank,
    show Contract.forsTrees = forsTreeCount from rfl]
  rw [flatMap_head_eq _ _ fun κ => ?_]
  · exact keccak_addressedHash π _ hseedHead hroots
  -- tree `κ`
  have hκ : κ.val < 24 := κ.isLt
  have hs : (leaves κ).val < 2 ^ 10 := (leaves κ).isLt
  have hidx : ((BitVec.ofNat 256 κ.val <<< Contract.forsHeight) |||
      ((low >>> (246 - 10 * κ.val)) &&& 0x3ff) : Word) =
      BitVec.ofNat 256 (κ.val * 2 ^ 10 + (leaves κ).val) := by
    apply word_eq_ofNat
    have h1 : (BitVec.ofNat 256 κ.val <<< Contract.forsHeight : Word).toNat = κ.val * 2 ^ 10 := by
      rw [show Contract.forsHeight = 10 from rfl,
        toNat_shiftLeft_of_lt 10 (by rw [toNat_ofNat_of_lt (by omega)]; omega),
        toNat_ofNat_of_lt (by omega)]
    have h2 : ((low >>> (246 - 10 * κ.val)) &&& 0x3ff : Word).toNat = (leaves κ).val := by
      rw [toNat_and_mask _ 10 _ rfl, toNat_ushiftRight', hleaves]
    rw [toNat_or_of_lt 10 (by rw [h1]; omega) (by rw [h2]; omega), h1, h2]
  simp only []
  rw [hidx, show Contract.forsHeight = 10 from rfl, f_eq]
  -- the leaf
  have hleafAdrs : ((adrs ||| Contract.FORS_TREE) |||
      BitVec.ofNat 256 (κ.val * 2 ^ 10 + (leaves κ).val)).bytes =
      (hashDomainFields (.forsLeaf index κ (leaves κ))).toBytes := by
    refine Word.bytes_eq_address .forsTree ?_ (by omega) (by omega) (by omega) (by omega)
      (by unfold forsTreeIndex forsTreeHeight; omega)
    rw [toNat_or_of_lt 64 (by rw [hA]; omega) (by rw [toNat_ofNat_of_lt (by omega)]; omega), hA,
      toNat_ofNat_of_lt (by omega)]
    simp only [AddressType.word, forsTreeIndex, forsTreeHeight]
    omega
  have hnode : (keccak π (seed.head ++ ((adrs ||| Contract.FORS_TREE) |||
      BitVec.ofNat 256 (κ.val * 2 ^ 10 + (leaves κ).val)).bytes ++
      (calldataload calldata (off + 16 + 176 * κ.val)).head)).digest =
      Id.run (forsLeafHash π publicSeed index κ (leaves κ)
        ((signatureOfBytes ((calldata.drop off).take 7740)).forsOpening κ).secret) := by
    rw [keccak_addressedHash π _ hseedHead hleafAdrs,
      show off + 16 + 176 * κ.val = off + (16 + 176 * κ.val) by omega,
      calldataload_head hcd (by omega)]
    rfl
  -- the climb
  rw [climb_digest π calldata hseedHead (adrs ||| Contract.FORS_TREE) _ 10
    (κ.val * 2 ^ 10 + (leaves κ).val) (leaves κ).val _ (by omega) (by omega)
    (fun l n => hashDomainFields (.forsNode index κ (l + 1) n))
    (fun level => if h : level < forsTreeHeight then
      ((signatureOfBytes ((calldata.drop off).take 7740)).forsOpening κ).path ⟨level, h⟩
      else 0)
    (fun l hl => forsIndex_testBit _ _ _ hs hl) ?_ ?_, hnode]
  · rfl
  · -- the nodes' addresses
    intro l hl
    have hn : (leaves κ).val / 2 ^ (l + 1) < 2 ^ 10 := lt_of_le_of_lt (Nat.div_le_self _ _) hs
    have hp : κ.val * 2 ^ (10 - (l + 1)) < 2 ^ 15 := by
      have : 2 ^ (10 - (l + 1)) ≤ 2 ^ 10 := Nat.pow_le_pow_right (by omega) (by omega)
      have : κ.val * 2 ^ (10 - (l + 1)) ≤ 23 * 2 ^ 10 := Nat.mul_le_mul (by omega) this
      omega
    rw [forsIndex_div _ _ _ hl]
    refine Word.bytes_eq_address .forsTree ?_ (by omega) (by omega) (by omega) (by omega)
      (by unfold forsTreeIndex forsTreeHeight; omega)
    rw [toNat_or_of_lt 64 (by rw [hA]; omega)
      (by rw [lowWords_toNat _ _ (by omega) (by omega)]; omega), hA,
      lowWords_toNat _ _ (by omega) (by omega)]
    simp only [AddressType.word, forsTreeIndex, forsTreeHeight]
    omega
  · -- the path
    intro l hl
    rw [dite_eq_left (show l < forsTreeHeight from hl),
      show off + 16 + 176 * κ.val + 16 + 16 * l = off + (32 + 176 * κ.val + 16 * l) by omega,
      calldataload_head hcd (by omega)]
    rfl

end LeanSphincsVerifier
