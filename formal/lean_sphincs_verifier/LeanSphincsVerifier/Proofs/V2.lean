import LeanSphincsVerifier.Proofs.Layer

/-!
# Cursor and unrolling invariants for the V2 verifier

The V2 WOTS loop advances three cursors as it consumes each chain. Its unrolled branch
performs the same suffix of hash steps as the original loop. The V2 climb similarly
advances the signature and tree-height cursors together. The unchanged hash operations
and bounds are modeled in Contract.lean.
-/

namespace LeanSphincsVerifier

/-- Advancing the WOTS digest cursor twice by one bit exposes the next two-bit digit. -/
theorem wotsCursor_digit (digits : Word) (i : Nat) (hi : i < 64) :
    ((digits <<< (128 + 2 * i)) >>> 254) = (digits >>> (126 - 2 * i)) &&& 3 := by
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  simp only [BitVec.getLsbD_ushiftRight, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_and]
  by_cases h : j < 2
  · have hsum : 254 + j < 256 := by omega
    have hle : ¬ 254 + j < 128 + 2 * i := by omega
    have heq : 254 + j - (128 + 2 * i) = 126 - 2 * i + j := by omega
    have hmask : (3#256).getLsbD j = true := by
      have : j = 0 ∨ j = 1 := by omega
      rcases this with rfl | rfl <;> decide
    simp [hsum, hle, heq, hmask]
  · have hsum : ¬ 254 + j < 256 := by omega
    have hmask : (3#256).getLsbD j = false := by
      rw [BitVec.getLsbD_ofNat]
      have hj2 : 2 ≤ j := by omega
      have hpow : 2 ^ 2 ≤ 2 ^ j := Nat.pow_le_pow_right (by omega) hj2
      simp [hj, Nat.testBit_lt_two_pow (by omega : 3 < 2 ^ j)]
    simp [hsum, hmask]

/-- Updating the digest cursor after a chain maintains the invariant for the next chain. -/
theorem wotsCursor_shift (digits : Word) (i : Nat) :
    (digits <<< (128 + 2 * i)) <<< 2 = digits <<< (128 + 2 * (i + 1)) := by
  rw [← BitVec.shiftLeft_add]
  congr 1

/-- The loop's output and calldata cursors advance by one 16-byte chain value. -/
theorem wotsCursor_offsets (first offset i : Nat) :
    first + 16 * i + 16 = first + 16 * (i + 1) ∧
      offset + 16 * i + 16 = offset + 16 * (i + 1) ∧
      (first + 16 * i < first + 1024 ↔ i < 64) := by omega

/-- Positioning a chain or height adds only to the cleared 32-bit field. -/
theorem addressCursor_base (adrs : Word) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (z : Nat) (hz : z < 2 ^ 32) :
    adrs + (BitVec.ofNat 256 z <<< 32) = (adrs ||| (BitVec.ofNat 256 z <<< 32)) := by
  have hfield : (BitVec.ofNat 256 z <<< 32 : Word).toNat = z * 2 ^ 32 := by
    rw [toNat_shiftLeft_of_lt 32 (by rw [toNat_ofNat_of_lt (by omega)]; omega),
      toNat_ofNat_of_lt (by omega)]
  apply BitVec.eq_of_toNat_eq
  rw [toNat_or_of_lt 64 hclear (by rw [hfield]; omega), BitVec.toNat_add, hfield]
  have := adrs.isLt
  exact Nat.mod_eq_of_lt (by omega)

/-- Appending the lower field preserves the original packed climb address. -/
theorem addressCursor_eq (adrs : Word) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (z n : Nat) (hz : z < 2 ^ 32) :
    ((adrs + (BitVec.ofNat 256 z <<< 32)) ||| BitVec.ofNat 256 n) =
      (adrs ||| ((BitVec.ofNat 256 z <<< 32) ||| BitVec.ofNat 256 n)) := by
  rw [addressCursor_base adrs hclear z hz, BitVec.or_assoc]
/-- At zero-based level j the V2 climb reads the same sibling and has the same stop condition. -/
theorem climbCursor_offsets (offset j height : Nat) :
    offset + 16 * j + 16 = offset + 16 * (j + 1) ∧
      (offset + 16 * j < offset + 16 * height ↔ j + 1 ≤ height) := by omega

/-- A cursor update increments exactly the 32-bit height or chain field. -/
theorem addressCursor_next (adrs : Word) (i : Nat) :
    adrs + (BitVec.ofNat 256 i <<< 32) + ((1 : Word) <<< 32) =
      adrs + (BitVec.ofNat 256 (i + 1) <<< 32) := by
  have hword := (word_ofNat_add_one i).symm
  rw [hword, BitVec.shiftLeft_add_distrib, BitVec.add_assoc]

namespace V2

open LeanVM.Semantics (KeccakState)

variable (π : KeccakState → KeccakState) (calldata : List UInt8)

private def wotsStep (chain : Word) (m : Nat) (state : Memory × Word) (step : Nat) :
    Memory × Word :=
  Contract.chainSteps π chain m 1 state.1 (BitVec.ofNat 256 step) state.2

/-- The candidate uses fixed hash transitions under three nested guards. -/
def wotsBody (chain : Word) (m : Nat) (memory : Memory) (step value : Word) : Memory × Word :=
  let run := wotsStep π chain m
  let afterZero := if step = 0 then run (memory, value) 0 else (memory, value)
  let afterOne := if step < 2 then run afterZero 1 else afterZero
  if step < 3 then run afterOne 2 else afterOne

theorem wotsBody_eq (chain : Word) (m : Nat) (memory : Memory) (step value : Word)
    (h : step.toNat < 4) :
    wotsBody π chain m memory step value = Contract.chainSteps π chain m 3 memory step value := by
  rw [word_eq_ofNat (w := step) rfl]
  have hCases : step.toNat = 0 ∨ step.toNat = 1 ∨ step.toNat = 2 ∨ step.toNat = 3 := by omega
  rcases hCases with hd | hd | hd | hd <;> rw [hd] <;>
    simp [wotsBody, wotsStep, Contract.chainSteps, BitVec.lt_def]

/-- The cursor loop hashes from scratch m and stores each result at out. -/
def wotsCursorChains (m limit : Nat) :
    Nat → Memory → Nat → Nat → Word → Word → Memory
  | 0, memory, _, _, _, _ => memory
  | fuel + 1, memory, out, offset, chain, digits =>
      if out < limit then
        let ended := wotsBody π chain m memory (digits >>> 254) (calldataload calldata offset)
        wotsCursorChains m limit fuel (ended.1.store out ended.2)
          (out + 16) (offset + 16) (chain + ((1 : Word) <<< 32)) (digits <<< 2)
      else memory

theorem wotsCursorChains_eq (adrs digits : Word) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (offset first m : Nat) :
    ∀ (fuel i : Nat) (memory : Memory), i + fuel = 64 →
      wotsCursorChains π calldata m (first + 48 + 1024) fuel memory
        (first + 48 + 16 * i) (offset + 16 * i)
        (adrs + (BitVec.ofNat 256 i <<< 32)) (digits <<< (128 + 2 * i)) =
      (Contract.wotsChains π calldata adrs digits offset first m fuel memory i).1
  | 0, _, _, _ => rfl
  | fuel + 1, i, memory, hi => by
    have hi64 : i < 64 := by omega
    have hbound : first + 48 + 16 * i < first + 48 + 1024 := by omega
    have hchain := addressCursor_base adrs hclear i (by omega)
    have hdigit : (((digits >>> (126 - 2 * i)) &&& 3 : Word).toNat) < 4 := by
      rw [toNat_and_mask _ 2 _ rfl]
      exact Nat.mod_lt _ (by omega)
    simp only [wotsCursorChains, Contract.wotsChains, hbound, hi64, ↓reduceIte]
    rw [wotsCursor_digit digits i hi64, wotsBody_eq _ _ _ _ _ _ hdigit,
      addressCursor_next, wotsCursor_shift, hchain]
    rw [show first + 48 + 16 * i + 16 = first + 48 + 16 * (i + 1) by omega,
      show offset + 16 * i + 16 = offset + 16 * (i + 1) by omega]
    exact wotsCursorChains_eq adrs digits hclear offset first m fuel (i + 1) _ (by omega)

/-- WOTS initializes both models with the same seed and hashes the unchanged 64 chain ends. -/
theorem wotsLeaf_eq (seed adrs digits : Word) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (offset : Nat) :
    let m := 96 + 16 * Contract.chains
    Contract.hashListAt π seed (adrs ||| Contract.WOTS_PK) 0 Contract.chains
      (wotsCursorChains π calldata m (48 + 1024) Contract.chains
        (Contract.blank.store m seed) 48 offset adrs (digits <<< 128)) =
      Contract.wotsLeaf π calldata seed adrs digits offset := by
  have h := wotsCursorChains_eq π calldata adrs digits hclear offset 0
    (96 + 16 * Contract.chains) Contract.chains 0
    (Contract.blank.store (96 + 16 * Contract.chains) seed) rfl
  have h' : (BitVec.ofNat 256 0 <<< 32 : Word) = 0 := rfl
  simpa [Contract.wotsLeaf, h', BitVec.add_zero] using
    congrArg (Contract.hashListAt π seed (adrs ||| Contract.WOTS_PK) 0 Contract.chains) h

/-- V2's climb increments the address before the step and tests the calldata cursor. The two
writes preserve the left/right order of the reference hash, at the same scratch offsets. -/
def climbCursorLevels (m limit : Nat) : Nat → Memory → Word → Word → Nat → Word → Word
  | 0, _, _, _, _, root => root
  | fuel + 1, memory, address, index, offset, root =>
      if offset < limit then
        let address := address + ((1 : Word) <<< 32)
        let right := index &&& 1
        let index := index >>> 1
        let memory := memory.store (m + 16) (address ||| index)
        let memory :=
          if right = 0 then
            (memory.store (m + 48) root).store (m + 64) (calldataload calldata offset)
          else
            (memory.store (m + 48) (calldataload calldata offset)).store (m + 64) root
        climbCursorLevels m limit fuel memory address index (offset + 16)
          (keccak π (memory.read m 80))
      else root

theorem climbCursorLevels_eq (adrs : Word) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (offset m height : Nat) (hheight : height < 2 ^ 32) :
    ∀ (fuel j : Nat) (memory : Memory) (index root : Word), j + fuel = height →
      climbCursorLevels π calldata m (offset + 16 * height) fuel memory
        (adrs + (BitVec.ofNat 256 j <<< 32)) index (offset + 16 * j) root =
      Contract.climbLevels π calldata adrs (BitVec.ofNat 256 height) m fuel memory
        (BitVec.ofNat 256 (j + 1)) index (offset + 16 * j) root
  | 0, _, _, _, _, _ => rfl
  | fuel + 1, j, memory, index, root, hj => by
    have hbound : offset + 16 * j < offset + 16 * height := by omega
    have hz : (BitVec.ofNat 256 (j + 1)) ≤ BitVec.ofNat 256 height := by
      rw [BitVec.le_def, toNat_ofNat_of_lt (by omega), toNat_ofNat_of_lt (by omega)]
      omega
    have hadd := word_ofNat_add_one (j + 1)
    have haddress := addressCursor_eq adrs hclear (j + 1) ((index >>> 1).toNat) (by omega)
    rw [← word_eq_ofNat (w := index >>> 1) rfl] at haddress
    simp only [climbCursorLevels, Contract.climbLevels, hbound, hz, ↓reduceIte]
    rw [addressCursor_next, haddress, hadd,
      show offset + 16 * j + 16 = offset + 16 * (j + 1) by omega]
    exact climbCursorLevels_eq adrs hclear offset m height hheight fuel (j + 1) _ _ _ (by omega)

/-- V2 climbs from the same seed and root, using the same ordered sibling hashes. -/
theorem climb_eq (seed adrs node index : Word) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (height : Nat) (hheight : height < 2 ^ 32) (offset : Nat) (memory : Memory) (m : Nat) :
    climbCursorLevels π calldata m (offset + 16 * height) height (memory.store m seed)
      adrs index offset node =
    Contract.climb π calldata seed adrs node index (BitVec.ofNat 256 height) offset memory m := by
  have h := climbCursorLevels_eq π calldata adrs hclear offset m height hheight height 0
    (memory.store m seed) index node (by omega)
  have h' : (BitVec.ofNat 256 0 <<< 32 : Word) = 0 := rfl
  simpa [Contract.climb, h', BitVec.add_zero, toNat_ofNat_of_lt (by omega : height < 2 ^ 256)]
    using h

end V2
end LeanSphincsVerifier
