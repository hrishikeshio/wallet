import LeanSphincsVerifier.Proofs.Statement

/-!
# The contract is the statement's verifier

`verify_eq_verify`: for every permutation `π`, every calldata holding the signature, every key and
every hash, the contract's answer is ERC-7913's magic value exactly when the key is 32 bytes, the
signature 7740, and the statement's `Verification.verify` over `π` accepts them, read as
`Bytes.lean` reads them; and it refuses everything else. `verify_eq_verifyWithKeccak` is the
same over Keccak-f[1600]: the contract on chain is leanSPHINCS's verification as deployed.

The proof is `verifyAt_eq`: `_verify` on a 32-byte key and the signature in calldata is the
statement's verifier, run (`verify_run`). The digest's two calls hash the statement's input
(`digestInput_eq`); the words they give hold the index and the FORS leaves (`digestIndex_val`,
`digestForsLeaves_val`); `_forsKey` is the FORS key (`forsKey_digest`); each `_layer` is the
statement's layer step (`layer_result`), the contract stopping where the statement finds no
codeword; and the last check is the comparison with `PK.root` (`root_check`).
-/

namespace LeanSphincsVerifier

open HashSig Sphincs
open LeanVM.Semantics (KeccakState keccakF1600)

section VerifyAt

open HashSig.OverPermutation Sphincs.Verification

variable (π : KeccakState → KeccakState) (calldata : List UInt8)

/-- **`_verify`**: on a 32-byte key and the signature the calldata's 7740 bytes from `off`, the
statement's verifier. -/
theorem verifyAt_eq {key : List UInt8} (hkey : key.length = 32) {off : Nat}
    (hcd : off + 7740 ≤ calldata.length) (hash : Word) :
    Contract.verifyAt π calldata (Word.ofBytes key) hash off =
      Id.run (Verification.verify π (publicKeyOfBytes key) (messageOfWord hash)
        (signatureOfBytes ((calldata.drop off).take 7740))) := by
  rw [verify_run]
  -- the digest's two calls
  have hlow : (keccak π ((List.ofFn fun i : Fin 16 => calldata.getD (off + i.val) 0) ++
      (Word.ofBytes key).bytes ++ hash.bytes ++ bigEndianBytes 4 (0 : BitVec 32))).bytes =
      littleEndianBytes 32 (Id.run (messageDigestCall π
        (signatureOfBytes ((calldata.drop off).take 7740)).randomizer
        (publicKeyOfBytes key).publicSeed (publicKeyOfBytes key).root (messageOfWord hash) 0)) := by
    rw [keccak_bytes, digestInput_eq hkey hcd]
    rfl
  have hhigh : (keccak π ((List.ofFn fun i : Fin 16 => calldata.getD (off + i.val) 0) ++
      (Word.ofBytes key).bytes ++ hash.bytes ++ bigEndianBytes 4 (1 : BitVec 32))).bytes =
      littleEndianBytes 32 (Id.run (messageDigestCall π
        (signatureOfBytes ((calldata.drop off).take 7740)).randomizer
        (publicKeyOfBytes key).publicSeed (publicKeyOfBytes key).root (messageOfWord hash) 1)) := by
    rw [keccak_bytes, digestInput_eq hkey hcd]
    rfl
  unfold Contract.verifyAt
  dsimp only
  generalize keccak π ((List.ofFn fun i : Fin 16 => calldata.getD (off + i.val) 0) ++
      (Word.ofBytes key).bytes ++ hash.bytes ++ bigEndianBytes 4 (0 : BitVec 32)) = low at hlow ⊢
  generalize keccak π ((List.ofFn fun i : Fin 16 => calldata.getD (off + i.val) 0) ++
      (Word.ofBytes key).bytes ++ hash.bytes ++ bigEndianBytes 4 (1 : BitVec 32)) =
      high at hhigh ⊢
  -- the digest's index and leaves
  have hidx := digestIndex_val (outputs := fun call => Id.run (messageDigestCall π
    (signatureOfBytes ((calldata.drop off).take 7740)).randomizer
    (publicKeyOfBytes key).publicSeed (publicKeyOfBytes key).root (messageOfWord hash) call))
    hlow hhigh
  have hleaves := digestForsLeaves_val (outputs := fun call => Id.run (messageDigestCall π
    (signatureOfBytes ((calldata.drop off).take 7740)).randomizer
    (publicKeyOfBytes key).publicSeed (publicKeyOfBytes key).root (messageOfWord hash) call))
    hlow
  have hT := tree_toNat low high
  have hL := leaf_toNat high
  have hseedHead := seed_head_eq hkey
  have hseed := seed_and_low (Word.ofBytes key)
  generalize (Word.ofBytes key &&& BitVec.allOnes 256 <<< 128) = seed at hseedHead hseed ⊢
  generalize ((((low &&& 0xffff) <<< 8) ||| (high >>> 248)) &&& 0x3ffff : Word) = tree
    at hT hidx ⊢
  generalize BitVec.ofNat 256 (high.bytes.getD 1 0).toNat = leaf at hL hidx ⊢
  generalize digestIndex (truncateMessageDigest fun call => Id.run (messageDigestCall π
    (signatureOfBytes ((calldata.drop off).take 7740)).randomizer
    (publicKeyOfBytes key).publicSeed (publicKeyOfBytes key).root (messageOfWord hash) call)) =
    index at hidx ⊢
  generalize digestForsLeaves (truncateMessageDigest fun call => Id.run (messageDigestCall π
    (signatureOfBytes ((calldata.drop off).take 7740)).randomizer
    (publicKeyOfBytes key).publicSeed (publicKeyOfBytes key).root (messageOfWord hash) call)) =
    leaves at hleaves ⊢
  have hT18 : tree.toNat < 2 ^ 18 := by rw [hT]; omega
  have hL8 : leaf.toNat < 2 ^ 8 := by rw [hL]; omega
  have hidx26 : index.val < 2 ^ 26 := index.isLt
  -- the FORS key
  have hprefix0 : (tree <<< 128 : Word).toNat =
      (0 : Layer).val * 2 ^ 224 + (treeOfIndex 0 index).val * 2 ^ 128 := by
    rw [toNat_shiftLeft_of_lt 128 (by omega), treeOfIndex_val_zero, hidx]
    simp only [Fin.val_zero]
    omega
  have hleaf0 : leaf.toNat = (leafOfIndex 0 index).val := by
    rw [leafOfIndex_val_zero, hidx]
    omega
  have hadrs := keyWord_toNat hprefix0 hleaf0 (by omega)
  simp only [Fin.val_zero, Nat.zero_mul, Nat.zero_add] at hadrs
  have hF := forsKey_digest π calldata hcd hseedHead hseed index hadrs leaves hleaves
  -- the bottom layer
  have h0 := layer_result π calldata hcd hseedHead hseed 0 index (height := 8) hprefix0 hleaf0 rfl
    hF
    (show off + 4240 = off + layerOffset 0 from rfl)
  change layerResult _ = layerStep π _ index _ 0 _ at h0
  rcases hc0 : Contract.layer π calldata seed (tree <<< 128) leaf 8
    (Contract.forsKey π calldata seed (tree <<< 128 ||| leaf <<< 64) low (off + 16)) (off + 4240)
    with ⟨b0, s0⟩
  rw [hc0] at h0
  cases b0
  · rw [← h0]
    rfl
  rw [← h0, layerResult_true, Option.bind_some]
  dsimp only
  -- the middle layer
  have hprefix1 : (((↑(1 <<< 224 : Nat) : Word) ||| ((tree >>> 8) <<< 128)) : Word).toNat =
      (1 : Layer).val * 2 ^ 224 + (treeOfIndex 1 index).val * 2 ^ 128 := by
    have h1 : ((↑(1 <<< 224 : Nat) : Word)).toNat = 2 ^ 224 :=
      toNat_ofNat_of_lt (a := 1 <<< 224) (by rw [Nat.shiftLeft_eq]; omega)
    have h2 : ((tree >>> 8) <<< 128 : Word).toNat = tree.toNat / 2 ^ 8 * 2 ^ 128 := by
      rw [toNat_shiftLeft_of_lt 128 (by rw [toNat_ushiftRight']; omega), toNat_ushiftRight']
    rw [toNat_or_of_lt 224 (by rw [h1]; omega) (by rw [h2]; omega), h1, h2,
      treeOfIndex_val_one, hidx, show (1 : Layer).val = 1 from rfl]
    omega
  have hleaf1 : (tree &&& 255 : Word).toNat = (leafOfIndex 1 index).val := by
    rw [toNat_and_mask _ 8 _ rfl, leafOfIndex_val_one, hidx]
    omega
  have h1 := layer_result π calldata hcd hseedHead hseed 1 index (height := 8) (signed := s0)
    hprefix1 hleaf1 rfl rfl (show off + 5396 = off + layerOffset 1 from rfl)
  change layerResult _ = layerStep π _ index _ 1 _ at h1
  rcases hc1 : Contract.layer π calldata seed (↑(1 <<< 224 : Nat) ||| tree >>> 8 <<< 128)
    (tree &&& 255) 8 s0 (off + 5396) with ⟨b1, s1⟩
  rw [hc1] at h1
  cases b1
  · rw [← h1]
    rfl
  rw [← h1, layerResult_true, Option.bind_some]
  dsimp only
  -- the top layer
  have hprefix2 : ((↑(2 <<< 224 : Nat) : Word)).toNat =
      (2 : Layer).val * 2 ^ 224 + (treeOfIndex 2 index).val * 2 ^ 128 := by
    have h : ((↑(2 <<< 224 : Nat) : Word)).toNat = 2 * 2 ^ 224 :=
      toNat_ofNat_of_lt (a := 2 <<< 224) (by rw [Nat.shiftLeft_eq]; omega)
    rw [h, treeOfIndex_val_two, Nat.div_eq_of_lt hidx26, show (2 : Layer).val = 2 from rfl,
      Nat.zero_mul, Nat.add_zero]
  have hleaf2 : (tree >>> 8 : Word).toNat = (leafOfIndex 2 index).val := by
    rw [toNat_ushiftRight', leafOfIndex_val_two, hidx]
    omega
  have h2 := layer_result π calldata hcd hseedHead hseed 2 index (height := 10) (signed := s1)
    hprefix2 hleaf2 rfl rfl (show off + 6552 = off + layerOffset 2 from rfl)
  change layerResult _ = layerStep π _ index _ 2 _ at h2
  rcases hc2 : Contract.layer π calldata seed (↑(2 <<< 224 : Nat)) (tree >>> 8) 10 s1
    (off + 6552) with ⟨b2, s2⟩
  rw [hc2] at h2
  cases b2
  · rw [← h2]
    rfl
  rw [← h2, layerResult_true]
  exact root_check s2 hkey

end VerifyAt


theorem verify_eq_verify (π : KeccakState → KeccakState) (calldata key : List UInt8) (hash : Word)
    (signatureOffset signatureLength : Nat)
    (h : signatureOffset + signatureLength ≤ calldata.length) :
    Contract.verify π calldata key hash signatureOffset signatureLength =
      if key.length = 32 ∧ signatureLength = 7740 ∧
          Id.run (Verification.verify π (publicKeyOfBytes key) (messageOfWord hash)
            (signatureOfBytes ((calldata.drop signatureOffset).take 7740))) = true
      then Contract.magic else Contract.refused := by
  unfold Contract.verify
  by_cases hk : key.length = 32
  · by_cases hl : signatureLength = 7740
    · subst hl
      rw [verifyAt_eq π calldata hk h hash]
      rfl
    · rw [ite_eq_right fun c => hl c.2.1, ite_eq_right fun c => hl c.2.1]
  · rw [ite_eq_right fun c => hk c.1, ite_eq_right fun c => hk c.1]

theorem verify_eq_verifyWithKeccak (calldata key : List UInt8) (hash : Word)
    (signatureOffset signatureLength : Nat)
    (h : signatureOffset + signatureLength ≤ calldata.length) :
    Contract.verify keccakF1600 calldata key hash signatureOffset signatureLength =
      if key.length = 32 ∧ signatureLength = 7740 ∧
          verifyWithKeccak (publicKeyOfBytes key) (messageOfWord hash)
            (signatureOfBytes ((calldata.drop signatureOffset).take 7740)) = true
      then Contract.magic else Contract.refused :=
  verify_eq_verify keccakF1600 calldata key hash signatureOffset signatureLength h

end LeanSphincsVerifier
