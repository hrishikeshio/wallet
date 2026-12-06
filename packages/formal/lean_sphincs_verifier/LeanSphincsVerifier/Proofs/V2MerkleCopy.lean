import LeanSphincsVerifier.Proofs.V2

namespace LeanSphincsVerifier.V2Cursor

open LeanVM.Semantics (KeccakState)

variable (π : KeccakState → KeccakState) (calldata : List UInt8)

/-- The 16-byte CALLDATACOPY writes zero past the calldata boundary. -/
def copy16 (memory : Memory) (dst src : Nat) : Memory := fun p =>
  if dst ≤ p ∧ p < dst+16 then calldata.getD (src+(p-dst)) 0 else memory p

private theorem read_copy16 (memory : Memory) (dst src : Nat) :
    (copy16 calldata memory dst src).read dst 16 = (calldataload calldata src).head := by
  rw [Word.head, calldataload_bytes]
  apply List.ext_getElem (by simp [Memory.read_length])
  intro i hi hj
  simp only [Memory.read_length] at hi
  simp only [Memory.read, copy16, List.getElem_ofFn, List.getElem_take]
  rw [ite_eq_left (by omega), show dst+i-dst=i by omega]

private theorem read_copy16_before (memory : Memory) (dst src b n : Nat) (h : b+n≤dst) :
    (copy16 calldata memory dst src).read b n = memory.read b n := by
  simp only [Memory.read, copy16]
  congr 1
  funext i
  rw [ite_eq_right (by omega : ¬(dst≤b+i.val ∧ b+i.val<dst+16))]

private theorem read_copy16_after (memory : Memory) (dst src b n : Nat) (h : dst+16≤b) :
    (copy16 calldata memory dst src).read b n = memory.read b n := by
  simp only [Memory.read, copy16]
  congr 1
  funext i
  rw [ite_eq_right (by omega : ¬(dst≤b+i.val ∧ b+i.val<dst+16))]

def children (memory : Memory) (b src : Nat) (index root : Word) : Memory :=
  let side := 16*(index.toNat%2)
  copy16 calldata (memory.store (b+side) root) (b+16-side) src

theorem parity_zero (index : Word) : index.toNat%2=0 ↔ index &&& 1=0 := by
  have h : (index &&& 1).toNat = index.toNat % 2 := toNat_and_mask index 1 1 rfl
  constructor
  · intro left
    apply BitVec.eq_of_toNat_eq
    rw [h,left]
    rfl
  · intro right
    rw [right] at h
    exact h.symm

/-- This covers both the overwritten low half on the left and the unused low half on the right. -/
theorem children_read (memory : Memory) (b src : Nat) (index root : Word) :
    (children calldata memory b src index root).read b 32 =
      if index &&& 1=0 then root.head ++ (calldataload calldata src).head
      else (calldataload calldata src).head ++ root.head := by
  rw [show 32=16+16 by decide, Memory.read_add]
  unfold children
  by_cases left : index.toNat%2=0
  · have h := (parity_zero index).mp left
    simp only [left, h, Nat.mul_zero, Nat.add_zero, Nat.sub_zero, ↓reduceIte]
    rw [read_copy16_before _ _ _ _ _ _ (by omega), read_copy16,
      Memory.read_store_self _ _ _ (by omega)]
    rfl
  · have h : index.toNat%2=1 := by omega
    have notLeft : ¬index &&& 1=0 := fun right => left ((parity_zero index).mpr right)
    simp only [h, notLeft, Nat.mul_one, Nat.add_sub_cancel, ↓reduceIte]
    rw [read_copy16, read_copy16_after _ _ _ _ _ _ (by omega), Memory.read_store_self _ _ _ (by omega)]
    rfl

theorem children_read_before (memory : Memory) (b src a n : Nat) (index root : Word)
    (h : a+n≤b) :
    (children calldata memory b src index root).read a n = memory.read a n := by
  unfold children
  have hb : 16*(index.toNat%2)≤16 := by omega
  rw [read_copy16_before _ _ _ _ _ _ (by omega), Memory.read_store_of_le _ _ (by omega)]

theorem scratch80_read (memory : Memory) (m src : Nat) (adrs index root : Word) :
    (children calldata (memory.store (m+16) adrs) (m+48) src index root).read m 80 =
      memory.read m 16 ++ adrs.bytes ++
        (if index &&& 1=0 then root.head ++ (calldataload calldata src).head
          else (calldataload calldata src).head ++ root.head) := by
  rw [show 80=48+32 by decide, Memory.read_add, children_read_before calldata (memory.store (m+16) adrs) (m+48) src m 48 index root (by omega),
    read_store_adrs rfl, children_read]


def emittedSide (index : Word) (level : Nat) : Word :=
  if level < 4 then (index <<< (4-level)) &&& 16
  else (index >>> (level-4)) &&& 16

/-- The generator uses the fourth bit position directly, equivalent to scaling the parity. -/
theorem emittedSide_eq (index : Word) (level : Nat) :
    emittedSide index level = ((index >>> level) &&& 1) <<< 4 := by
  have mask (j : Nat) (hj : j<256) : (16:Word).getLsbD j = decide (4=j) := by
    change (16#256).getLsbD j = _
    rw [BitVec.getLsbD_ofNat]
    simpa only [hj, decide_true, Bool.true_and, show (2:Nat)^4=16 by decide] using
      (Nat.testBit_two_pow (n:=4) (m:=j))
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  by_cases low : level<4
  · simp only [emittedSide, low, ↓reduceIte, BitVec.getLsbD_and, BitVec.getLsbD_shiftLeft,
      BitVec.getLsbD_ushiftRight]
    rw [mask j hj]
    by_cases bit : j=4
    · subst j
      have he : 4-(4-level)=level := by omega
      simp [he]
    · by_cases below : j<4
      · simp [hj, below, Ne.symm bit]
      · have nz : j-4≠0 := by omega
        simp [hj, below, Ne.symm bit, nz]
  · simp only [emittedSide, low, ↓reduceIte, BitVec.getLsbD_and, BitVec.getLsbD_shiftLeft,
      BitVec.getLsbD_ushiftRight]
    rw [mask j hj]
    by_cases bit : j=4
    · subst j
      have he : level-4+4=level := by omega
      simp [he]
    · by_cases below : j<4
      · simp [hj, below, Ne.symm bit]
      · have nz : j-4≠0 := by omega
        simp [hj, below, Ne.symm bit, nz]

theorem emittedSide_nat (index : Word) (level : Nat) :
    (emittedSide index level).toNat = 16*((index >>> level).toNat%2) := by
  rw [emittedSide_eq, toNat_shiftLeft_of_lt 4 (by rw [toNat_and_mask _ 1 _ rfl]; omega)]
  rw [toNat_and_mask _ 1 _ rfl]
  omega

def emittedChildren (memory : Memory) (b src : Nat) (original root : Word)
    (level : Nat) : Memory :=
  let side := (emittedSide original level).toNat
  copy16 calldata (memory.store (b+side) root) (b+16-side) src

theorem emittedChildren_eq (memory : Memory) (b src : Nat) (original root : Word)
    (level : Nat) :
    emittedChildren calldata memory b src original root level =
      children calldata memory b src (original >>> level) root := by
  unfold emittedChildren children
  rw [emittedSide_nat]

/-- The copy-based climb preserves the seed, address, ordered children, and next root. -/
def copyClimbLevels (adrs height : Word) (m : Nat) :
    Nat → Memory → Word → Word → Nat → Word → Word
  | 0, _, _, _, _, root => root
  | fuel+1, memory, z, index, src, root =>
    if z≤height then
      let parent := index >>> 1
      let address := adrs ||| ((z <<< 32) ||| parent)
      let memory := children calldata (memory.store (m+16) address) (m+48) src index root
      copyClimbLevels adrs height m fuel memory (z+1) parent (src+16)
        (keccak π (memory.read m 80))
    else root

theorem copyClimbLevels_eq_hashes (adrs height : Word) (m : Nat) (seedHead : List UInt8) :
    ∀ (fuel : Nat) (memory : Memory) (z index : Word) (src : Nat) (root : Word),
      memory.read m 16=seedHead →
      copyClimbLevels π calldata adrs height m fuel memory z index src root =
        climbHashes π calldata seedHead adrs height fuel z index src root
  | 0, _, _, _, _, _, _ => rfl
  | fuel+1, memory, z, index, src, root, seed => by
    by_cases guard : z≤height
    · simp only [copyClimbLevels, climbHashes, guard, ↓reduceIte]
      rw [scratch80_read, seed]
      apply copyClimbLevels_eq_hashes adrs height m seedHead fuel
      rw [children_read_before calldata _ _ _ m 16 index root (by omega)]
      exact read_seed_store seed _ (by omega)
    · simp only [copyClimbLevels, climbHashes, guard, ↓reduceIte]

theorem copyClimb_eq (seed adrs node index height : Word) (src : Nat) (memory : Memory) (m : Nat) :
    copyClimbLevels π calldata adrs height m height.toNat (memory.store m seed) 1 index src node =
      Contract.climb π calldata seed adrs node index height src memory m := by
  rw [copyClimbLevels_eq_hashes π calldata adrs height m seed.head _ _ _ _ _ _
      (Memory.read_store_self _ _ _ (by omega)), LeanSphincsVerifier.climb_eq]

end LeanSphincsVerifier.V2Cursor


namespace LeanSphincsVerifier.V2Cursor

open LeanVM.Semantics (KeccakState)
variable (π : KeccakState → KeccakState) (calldata : List UInt8)

/-- Each generated level keeps its original index and selects its constant level and sibling displacement. -/
def emittedLevels (adrs original : Word) (m start : Nat) :
    Nat → Nat → Memory → Word → Word
  | 0, _, _, root => root
  | fuel+1, j, memory, root =>
    let address := (adrs ||| (BitVec.ofNat 256 (j+1) <<< 32)) ||| (original >>> (j+1))
    let memory := emittedChildren calldata (memory.store (m+16) address) (m+48)
      (start+16*j) original root j
    emittedLevels adrs original m start fuel (j+1) memory (keccak π (memory.read m 80))

theorem emittedLevels_eq (adrs original : Word) (m start height : Nat) (bounded : height<2^256) :
    ∀ (fuel j : Nat) (memory : Memory) (root : Word), j+fuel=height →
      emittedLevels π calldata adrs original m start fuel j memory root =
        copyClimbLevels π calldata adrs (BitVec.ofNat 256 height) m fuel memory
          (BitVec.ofNat 256 (j+1)) (original>>>j) (start+16*j) root
  | 0, _, _, _, _ => rfl
  | fuel+1, j, memory, root, covers => by
    have guard : BitVec.ofNat 256 (j+1) ≤ BitVec.ofNat 256 height := by
      rw [BitVec.le_def,toNat_ofNat_of_lt (by omega),toNat_ofNat_of_lt bounded]
      omega
    simp only [emittedLevels, copyClimbLevels, guard, ↓reduceIte]
    rw [emittedChildren_eq, BitVec.or_assoc, ← BitVec.shiftRight_add original j 1,
      word_ofNat_add_one, show start+16*j+16=start+16*(j+1) by omega]
    exact emittedLevels_eq adrs original m start height bounded fuel (j+1) _ _ (by omega)

theorem emittedClimb_eq (seed adrs node index : Word) (height : Nat)
    (supported : height=8 ∨ height=10) (src : Nat) (memory : Memory) (m : Nat) :
    emittedLevels π calldata adrs index m src height 0 (memory.store m seed) node =
      Contract.climb π calldata seed adrs node index (BitVec.ofNat 256 height) src memory m := by
  have h := emittedLevels_eq π calldata adrs index m src height (by omega) height 0
    (memory.store m seed) node (by omega)
  have tail := copyClimb_eq π calldata seed adrs node index (BitVec.ofNat 256 height) src memory m
  rw [toNat_ofNat_of_lt (by omega : height<2^256)] at tail
  exact (by simpa using h :
    emittedLevels π calldata adrs index m src height 0 (memory.store m seed) node =
      copyClimbLevels π calldata adrs (BitVec.ofNat 256 height) m height (memory.store m seed) 1 index src node).trans tail

end LeanSphincsVerifier.V2Cursor
