import LeanSphincsVerifier.Proofs.Fors

/-!
# The statement's verifier, run

`Verification.verify` in `Id`, its calls run: the message digest of the two calls, the index and
the FORS key, then the three layers from the bottom (`verifyLayers_run`), each the one-time leaf of
`K_l(idx)` and the fold of its path (`layerStep`), and the comparison with `PK.root`
(`verify_run`). The index's tree and leaf at each layer (`treeOfIndex_val_zero`, …).
-/

namespace LeanSphincsVerifier

open HashSig HashSig.OverPermutation Sphincs Sphincs.Verification
open LeanVM.Semantics (KeccakState)

/-! ## The index at each layer -/

theorem treeOfIndex_val_zero (index : Index) : (treeOfIndex 0 index).val = index.val / 2 ^ 8 :=
  rfl

theorem leafOfIndex_val_zero (index : Index) : (leafOfIndex 0 index).val = index.val % 2 ^ 8 := by
  show index.val / 2 ^ 0 % 2 ^ 8 = _
  rw [Nat.pow_zero, Nat.div_one]

theorem treeOfIndex_val_one (index : Index) : (treeOfIndex 1 index).val = index.val / 2 ^ 16 :=
  rfl

theorem leafOfIndex_val_one (index : Index) :
    (leafOfIndex 1 index).val = index.val / 2 ^ 8 % 2 ^ 8 :=
  rfl

theorem treeOfIndex_val_two (index : Index) : (treeOfIndex 2 index).val = index.val / 2 ^ 26 :=
  rfl

theorem leafOfIndex_val_two (index : Index) :
    (leafOfIndex 2 index).val = index.val / 2 ^ 16 % 2 ^ 10 :=
  rfl

/-! ## The layers -/

variable (π : KeccakState → KeccakState)

/-- Layer `l`'s step of the walk up: the one-time leaf of `K_l(idx)` that `message`'s signature
recovers, then its path folded to the tree's root. -/
def layerStep (publicSeed : PublicParameter) (index : Index) (signature : Signature)
    (layer : Layer) (message : Digest) : Option Digest :=
  (Id.run (otsLeaf π publicSeed layer (treeOfIndex layer index) (leafOfIndex layer index) message
    (signature.layers layer).counter (signature.layers layer).chainValues)).map fun value =>
      Id.run (treeFold π publicSeed layer (treeOfIndex layer index) (leafOfIndex layer index)
        (layerPath signature layer) (layerHeight layer) value)

theorem verifyLayers_succ (publicSeed : PublicParameter) (index : Index) (signature : Signature)
    (k : Nat) (hk : k < layerCount) (message : Digest) :
    Id.run (verifyLayers π publicSeed index signature (k + 1) message) =
      (layerStep π publicSeed index signature ⟨layerCount - 1 - k, by omega⟩ message).bind
        fun root => if k = 0 then some root
          else Id.run (verifyLayers π publicSeed index signature k root) := by
  simp only [verifyLayers, dite_eq_left hk, Id.run_bind, layerStep]
  split
  · next value heq =>
    rw [heq]
    simp only [Option.map_some, Option.bind_some]
    split <;> rfl
  · next x hx =>
    cases h : Id.run (otsLeaf π publicSeed ⟨layerCount - 1 - k, by omega⟩
      (treeOfIndex ⟨layerCount - 1 - k, by omega⟩ index)
      (leafOfIndex ⟨layerCount - 1 - k, by omega⟩ index) message
      (signature.layers ⟨layerCount - 1 - k, by omega⟩).counter
      (signature.layers ⟨layerCount - 1 - k, by omega⟩).chainValues) with
    | none => simp only [Option.map_none, Option.bind_none]; rfl
    | some v => exact absurd h (hx v)

/-- **The walk up the hypertree**: the bottom layer, then the middle, then the top. -/
theorem verifyLayers_run (publicSeed : PublicParameter) (index : Index) (signature : Signature)
    (message : Digest) :
    Id.run (verifyLayers π publicSeed index signature layerCount message) =
      (layerStep π publicSeed index signature 0 message).bind fun bottom =>
        (layerStep π publicSeed index signature 1 bottom).bind fun middle =>
          layerStep π publicSeed index signature 2 middle := by
  have e0 : ∀ h, (⟨layerCount - 1 - 2, h⟩ : Layer) = 0 := fun _ => rfl
  have e1 : ∀ h, (⟨layerCount - 1 - 1, h⟩ : Layer) = 1 := fun _ => rfl
  have e2 : ∀ h, (⟨layerCount - 1 - 0, h⟩ : Layer) = 2 := fun _ => rfl
  have top : ∀ root, Id.run (verifyLayers π publicSeed index signature 1 root) =
      layerStep π publicSeed index signature 2 root := by
    intro root
    refine (verifyLayers_succ π publicSeed index signature 0 (by decide) root).trans ?_
    simp only [e2, ite_true]
    cases layerStep π publicSeed index signature 2 root <;> rfl
  have middle : ∀ root, Id.run (verifyLayers π publicSeed index signature 2 root) =
      (layerStep π publicSeed index signature 1 root).bind fun middle =>
        layerStep π publicSeed index signature 2 middle := by
    intro root
    refine (verifyLayers_succ π publicSeed index signature 1 (by decide) root).trans ?_
    simp only [e1, Nat.one_ne_zero, ite_false, top]
  refine (verifyLayers_succ π publicSeed index signature 2 (by decide) message).trans ?_
  simp only [e0, OfNat.ofNat_ne_zero, ite_false, middle]

/-- **The statement's verifier, run**: the digest of the two calls, its index and leaves, the FORS
key, the three layers, and the comparison with `PK.root`. -/
theorem verify_run (publicKey : Sphincs.PublicKey) (message : Message) (signature : Signature) :
    Id.run (Verification.verify π publicKey message signature) =
      let digest := truncateMessageDigest fun call => Id.run (messageDigestCall π
        signature.randomizer publicKey.publicSeed publicKey.root message call)
      let index := digestIndex digest
      let forsKey := Id.run (forsRecover π publicKey.publicSeed index (digestForsLeaves digest)
        signature.forsOpening)
      ((layerStep π publicKey.publicSeed index signature 0 forsKey).bind fun bottom =>
        (layerStep π publicKey.publicSeed index signature 1 bottom).bind fun middle =>
          layerStep π publicKey.publicSeed index signature 2 middle).elim false
        fun root => decide (root = publicKey.root) := by
  simp only [Verification.verify, messageDigest, Id.run_bind, sequenceFin_run, Id.run_pure]
  rw [verifyLayers_run]
  split
  · next root h => rw [h]; rfl
  · next x h =>
    cases h' : (layerStep π publicKey.publicSeed _ signature 0 _).bind fun bottom =>
        (layerStep π publicKey.publicSeed _ signature 1 bottom).bind fun middle =>
          layerStep π publicKey.publicSeed _ signature 2 middle with
    | none => rfl
    | some r => exact absurd h' (h r)

end LeanSphincsVerifier
