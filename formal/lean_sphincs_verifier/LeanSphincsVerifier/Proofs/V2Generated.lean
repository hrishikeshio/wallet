import LeanSphincsVerifier.Proofs.V2

/-!
# Generated V2 hash schedules

The Solidity generator emits one body for each of two consecutive WOTS chains and
one body for each of eight or ten Merkle levels. The models below describe those
bodies and relate them to the original verifier's hashes.
-/

namespace LeanSphincsVerifier.V2Generated

open LeanVM.Semantics (KeccakState)
open LeanSphincsVerifier

variable (π : KeccakState → KeccakState) (calldata : List UInt8)

private def packedSecondDigit (digits : Word) : Word :=
    (digits >>> (252 : ℕ)) &&& (3#256)

private theorem secondDigit (digits : Word) :
    packedSecondDigit digits = ((digits <<< 2) >>> 254) := by
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  simp only [packedSecondDigit, BitVec.getLsbD_and, BitVec.getLsbD_ushiftRight, BitVec.getLsbD_shiftLeft]
  by_cases h : j < 2
  · have hmask : (3#256).getLsbD j = true := by
      obtain rfl | rfl : j = 0 ∨ j = 1 := by omega
      all_goals decide
    simp [hmask, show 254 + j < 256 by omega, show 1 < 254 + j by omega,
      show 254 + j - 2 = 252 + j by omega]
  · have hmask : (3#256).getLsbD j = false := by
      rw [BitVec.getLsbD_ofNat]
      have hpow : 2 ^ 2 ≤ 2 ^ j := Nat.pow_le_pow_right (by omega) (by omega)
      simp [hj, Nat.testBit_lt_two_pow (by omega : 3 < 2 ^ j)]
    simp [hmask, show ¬ 254 + j < 256 by omega]

private theorem secondChain (adrs : Word) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (i : Nat) (hi : i < 64) (heven : i % 2 = 0) :
    (adrs + (BitVec.ofNat 256 i <<< 32)) ||| ((1 : Word) <<< 32) =
      adrs + (BitVec.ofNat 256 (i + 1) <<< 32) := by
  have hword : (BitVec.ofNat 256 i ||| (1 : Word)) = BitVec.ofNat 256 (i + 1) := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_or, toNat_ofNat_of_lt (by omega), toNat_ofNat_of_lt (by omega)]
    exact (nat_add_eq_or 1 heven (by decide : 1 < 2 ^ 1)).symm
  rw [addressCursor_base adrs hclear _ (by omega), BitVec.or_assoc,
    ← BitVec.shiftLeft_or_distrib, hword, ← addressCursor_base adrs hclear _ (by omega)]

private def wotsWrite (m out offset : Nat) (chain digits : Word) (memory : Memory) : Memory :=
  let ended := V2.wotsBody π chain m memory digits (calldataload calldata offset)
  ended.1.store out ended.2

/-- The WOTS outer iteration consumes two successive chain values and their digits. -/
def wotsPairs (m limit : Nat) : Nat → Memory → Nat → Nat → Word → Word → Memory
  | 0, memory, _, _, _, _ => memory
  | fuel + 1, memory, out, offset, chain, digits =>
      if out < limit then
        let memory := wotsWrite π calldata m out offset chain (digits >>> 254) memory
        let memory := wotsWrite π calldata m (out + 16) (offset + 16)
          (chain ||| ((1 : Word) <<< 32)) (packedSecondDigit digits) memory
        wotsPairs m limit fuel memory (out + 32) (offset + 32) (chain + ((2 : Word) <<< 32)) (digits <<< 4)
      else memory

private theorem addressAdvanceTwo (adrs : Word) (i : Nat) :
    adrs + (BitVec.ofNat 256 i <<< 32) + ((2 : Word) <<< 32) =
      adrs + (BitVec.ofNat 256 (i + 2) <<< 32) := by
  rw [show (2 : Word) <<< 32 = ((1 : Word) <<< 32) + ((1 : Word) <<< 32) by decide,
      ← BitVec.add_assoc, addressCursor_next, addressCursor_next]

private theorem digestAdvanceTwo (digits : Word) (i : Nat) :
    (digits <<< (128 + 2 * i)) <<< 4 = digits <<< (128 + 2 * (i + 2)) := by
  rw [← BitVec.shiftLeft_add]
  congr 1

theorem wotsPairs_eq_cursor (adrs digits : Word) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (offset first m : Nat) :
    ∀ (fuel i : Nat) (memory : Memory), i + 2 * fuel = 64 → i % 2 = 0 →
      wotsPairs π calldata m (first + 48 + 1024) fuel memory
        (first + 48 + 16 * i) (offset + 16 * i)
        (adrs + (BitVec.ofNat 256 i <<< 32)) (digits <<< (128 + 2 * i)) =
      V2.wotsCursorChains π calldata m (first + 48 + 1024) (2 * fuel) memory
        (first + 48 + 16 * i) (offset + 16 * i)
        (adrs + (BitVec.ofNat 256 i <<< 32)) (digits <<< (128 + 2 * i))
  | 0, _, _, _, _ => rfl
  | fuel + 1, i, memory, hi, heven => by
    have bound₀ : first + 48 + 16 * i < first + 48 + 1024 := by omega
    have bound₁ : first + 48 + 16 * i + 16 < first + 48 + 1024 := by omega
    rw [show 2 * (fuel + 1) = (2 * fuel + 1) + 1 by omega]
    simp only [wotsPairs, V2.wotsCursorChains, wotsWrite, bound₀, bound₁, ↓reduceIte]
    have hcast := secondChain adrs hclear i (by omega) heven
    have hnext := addressCursor_next adrs i
    have hnext' := addressCursor_next adrs (i + 1)
    have hshift : (((digits <<< (128 + 2 * i)) <<< 2) <<< 2) =
        digits <<< (128 + 2 * (i + 2)) := by
      rw [← BitVec.shiftLeft_add]
      exact digestAdvanceTwo digits i
    simp only [secondDigit, hcast, hnext, hnext', addressAdvanceTwo, digestAdvanceTwo, hshift]
    rw [show first + 48 + 16 * i + 16 + 16 = first + 48 + 16 * (i + 2) by omega,
      show offset + 16 * i + 16 + 16 = offset + 16 * (i + 2) by omega,
      show i + 1 + 1 = i + 2 by omega]
    exact wotsPairs_eq_cursor adrs digits hclear offset first m fuel (i + 2) _ (by omega) (by omega)

private def directHashList (seed adrs : Word) (list count : Nat) (memory : Memory) : Word :=
  keccak π (((memory.store list seed).store (list + 16) adrs).read list (48 + 16 * count))

private theorem directHashList_eq (seed adrs : Word) (list count : Nat) (memory : Memory) :
    directHashList π seed adrs list count memory =
      keccak π (seed.head ++ adrs.bytes ++ memory.read (list + 48) (16 * count)) := by
  rw [directHashList, Memory.read_add, read_store_adrs (Memory.read_store_self _ _ _ (by omega)),
    Memory.read_store_of_ge _ _ (by omega), Memory.read_store_of_ge _ _ (by omega)]
  rfl

/-- Reusing temporary memory for the WOTS list and scratch space preserves the hashes. -/
theorem wotsLeaf_eq (seed adrs digits : Word)
    (hseed : seed &&& (BitVec.allOnes 256 >>> 128) = 0) (hclear : adrs.toNat % 2 ^ 64 = 0)
    (offset : Nat) :
    directHashList π seed (adrs ||| Contract.WOTS_PK) 0 64
      (wotsPairs π calldata 1088 (48 + 1024) 32 (Contract.blank.store 1088 seed) 48 offset adrs (digits <<< 128)) =
      Contract.wotsLeaf π calldata seed adrs digits offset := by
  have hzero : adrs + (BitVec.ofNat 256 0 <<< 32) = adrs := by
    change adrs + (0 : Word) = adrs
    exact BitVec.add_zero _
  have hp := wotsPairs_eq_cursor π calldata adrs digits hclear offset 0 1088 32 0
    (Contract.blank.store 1088 seed) rfl rfl
  have hc := V2.wotsCursorChains_eq π calldata adrs digits hclear offset 0 1088 64 0
    (Contract.blank.store 1088 seed) rfl
  rw [directHashList_eq, LeanSphincsVerifier.wotsLeaf_eq π calldata hseed,
    show 48 + 16 * 64 = 48 + 1024 by decide]
  simp only [hzero, Nat.mul_zero, Nat.add_zero, Nat.zero_add] at hp hc
  rw [hp, hc, wotsChains_read π calldata adrs digits offset 0 1088 seed.head (by decide) 64 _ 0 rfl
      (Memory.read_store_self _ _ _ (by omega)) (by simp [Memory.read])]
  simp [Contract.chains, List.flatMap_map]

/-- The generated implementation uses the original index and the fixed height at each level. -/
def staticClimb (adrs index : Word) (m base : Nat) :
    Nat → Nat → Memory → Word → Word
  | 0, _, _, root => root
  | fuel + 1, level, memory, root =>
      let child := index >>> level
      let height := BitVec.ofNat 256 (level + 1)
      let memory := memory.store (m + 16) ((adrs ||| (height <<< 32)) ||| (index >>> (level + 1)))
      let sibling := calldataload calldata (base + 16 * level)
      let memory :=
        if child &&& 1 = 0 then (memory.store (m + 48) root).store (m + 64) sibling
        else (memory.store (m + 48) sibling).store (m + 64) root
      staticClimb adrs index m base fuel (level + 1) memory (keccak π (memory.read m 80))

private theorem staticClimb_eq_levels (adrs index : Word) (m base height : Nat) (hh : height < 2 ^ 32) :
    ∀ (fuel level : Nat) (memory : Memory) (root : Word), level + fuel = height →
      staticClimb π calldata adrs index m base fuel level memory root =
        Contract.climbLevels π calldata adrs (BitVec.ofNat 256 height) m fuel memory
          (BitVec.ofNat 256 (level + 1)) (index >>> level) (base + 16 * level) root
  | 0, _, _, _, _ => rfl
  | fuel + 1, level, memory, root, h => by
    have hz : (BitVec.ofNat 256 (level + 1)) ≤ BitVec.ofNat 256 height := by
      rw [BitVec.le_def, toNat_ofNat_of_lt (by omega), toNat_ofNat_of_lt (by omega)]
      omega
    simp only [staticClimb, Contract.climbLevels, hz, ↓reduceIte, BitVec.or_assoc]
    rw [word_ofNat_add_one, ← BitVec.shiftRight_add,
      show base + 16 * level + 16 = base + 16 * (level + 1) by omega]
    exact staticClimb_eq_levels adrs index m base height hh fuel (level + 1) _ _ (by omega)

/-- The code emits eight fixed steps and a two-step tail at height ten. -/
theorem climb_eq (seed adrs index node : Word) (height : Nat) (h : height = 8 ∨ height = 10)
    (m offset : Nat) (memory : Memory) :
    staticClimb π calldata adrs index m offset (if height = 10 then 10 else 8) 0
      (memory.store m seed) node =
      Contract.climb π calldata seed adrs node index (BitVec.ofNat 256 height) offset memory m := by
  have hh : height < 2 ^ 32 := by omega
  have hn : (if height = 10 then 10 else 8) = height := by
    rcases h with rfl | rfl
    · rfl
    · rfl
  simpa [Contract.climb, hn, toNat_ofNat_of_lt (by omega : height < 2 ^ 256)] using
    staticClimb_eq_levels π calldata adrs index m offset height hh height 0 (memory.store m seed) node (by omega)

end LeanSphincsVerifier.V2Generated
