import LeanSphincsVerifier.Proofs.Numbers
import LeanSphincsVerifier.Proofs.Assembly
import LeanSphincsVerifier.Bytes

/-!
# Hashes, chains and paths

A `KECCAK256` of a seed's head, an address word and a payload is the statement's addressed hash
(`keccak_addressedHash`). On that, each of `_wotsLeaf`'s chains is the statement's hash chain
(`walkChain`), from the digit it starts at to the chain's end (`chain_digest`), and `_climb` its Merkle path (`foldPath`),
from the leaf up (`climb_digest`): the contract walks forward, one hash then the rest, where the
statement recurses on the last step, which `walkChain_succ_left` and an induction on the levels
left reconcile. The signature's digests and counters are the calldata the contract reads
(`calldataload_digest`, `calldataload_counter`).
-/

namespace LeanSphincsVerifier

open HashSig HashSig.OverPermutation Sphincs Sphincs.Verification
open LeanVM.Semantics (KeccakState)

/-! ## The statement's monad -/

/-- `sequenceFin` in `Id` runs each computation. -/
theorem sequenceFin_run {α : Type} : ∀ {n : Nat} (f : Fin n → Id α),
    Id.run (sequenceFin f) = fun i => Id.run (f i)
  | 0, _ => funext fun i => i.elim0
  | n + 1, f => by
    funext i
    have ih := sequenceFin_run (fun j : Fin n => f j.succ)
    show (if h : i.val = 0 then _ else _) = _
    split
    · next h => congr 1; exact Fin.ext h.symm
    · next h =>
      refine (congrFun ih ⟨i.val - 1, by omega⟩).trans ?_
      have hi : (⟨i.val - 1, by omega⟩ : Fin n).succ = i := Fin.ext (by simp; omega)
      rw [hi]

/-- A chain walk's first step, then the rest. -/
theorem walkChain_succ_left {N : Nat} (step : Fin N → Digest → Id Digest) :
    ∀ (k s : Nat) (x : Digest) (hs : s < N),
      Id.run (walkChain step s (k + 1) x) =
        Id.run (walkChain step (s + 1) k (Id.run (step ⟨s, hs⟩ x)))
  | 0, s, x, hs => by
    show (if h : s + 0 < N then step ⟨s + 0, h⟩ x else pure 0) = step ⟨s, hs⟩ x
    split
    · rfl
    · omega
  | k + 1, s, x, hs => by
    have ih := walkChain_succ_left step k s x hs
    show (if h : s + (k + 1) < N then
        step ⟨s + (k + 1), h⟩ (Id.run (walkChain step s (k + 1) x)) else pure 0) =
      (if h : s + 1 + k < N then
        step ⟨s + 1 + k, h⟩ (Id.run (walkChain step (s + 1) k (Id.run (step ⟨s, hs⟩ x))))
        else pure 0)
    rw [ih]
    split <;> split
    · congr 2; omega
    · omega
    · omega
    · rfl

/-! ## A hash at an address -/

variable (π : KeccakState → KeccakState)

/-- **A hash at an address**: `KECCAK256` of the seed's 16 bytes, an address word whose bytes are
the address, and a payload, read as a digest, is the statement's addressed hash. -/
theorem keccak_addressedHash {seedHead : List UInt8} {publicSeed : PublicParameter} {adrs : Word}
    {address : Address} (payload : List UInt8) (hseed : seedHead = littleEndianBytes 16 publicSeed)
    (hadrs : adrs.bytes = address.toBytes) :
    (keccak π (seedHead ++ adrs.bytes ++ payload)).digest =
      Id.run (addressedHash π publicSeed address payload) := by
  rw [keccak_digest, hseed, hadrs]
  rfl

theorem word_ofNat_add_one (s : Nat) : BitVec.ofNat 256 s + 1 = BitVec.ofNat 256 (s + 1) := by
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_add]

/-! ## Chains -/

/-- A chain's steps from position `s`: the statement's walk of the `3 - s` steps left. -/
theorem chainHashes_digest {seedHead : List UInt8} {publicSeed : PublicParameter}
    (hseed : seedHead = littleEndianBytes 16 publicSeed) (adrs : Word)
    (address : Fin (chainLength - 1) → Address)
    (hadrs : ∀ t : Fin (chainLength - 1),
      (adrs ||| BitVec.ofNat 256 t.val).bytes = (address t).toBytes) :
    ∀ (fuel s : Nat) (value : Word), s ≤ 3 → 3 - s ≤ fuel →
      (chainHashes π seedHead adrs fuel (BitVec.ofNat 256 s) value).digest =
        Id.run (walkChain (fun t v => addressedHash π publicSeed (address t)
          (littleEndianBytes 16 v)) s (3 - s) value.digest)
  | 0, s, value, hs, hf => by
    obtain rfl : s = 3 := by omega
    rfl
  | fuel + 1, s, value, hs, hf => by
    simp only [chainHashes]
    by_cases h3 : s < 3
    · have hstep : (keccak π (seedHead ++ (adrs ||| BitVec.ofNat 256 s).bytes ++
          value.head)).digest = Id.run (addressedHash π publicSeed (address ⟨s, h3⟩)
            (littleEndianBytes 16 value.digest)) := by
        rw [littleEndianBytes_digest]
        exact keccak_addressedHash π _ hseed (hadrs ⟨s, h3⟩)
      rw [ite_eq_left (by rw [BitVec.lt_def, toNat_ofNat_of_lt (by omega)]; exact h3),
        word_ofNat_add_one,
        chainHashes_digest hseed adrs address hadrs fuel (s + 1) _ (by omega) (by omega),
        hstep, show 3 - s = 3 - (s + 1) + 1 by omega,
        walkChain_succ_left _ _ _ _ (show s < chainLength - 1 from h3)]
    · obtain rfl : s = 3 := by omega
      rw [ite_eq_right (by rw [BitVec.lt_def, toNat_ofNat_of_lt (by omega)]; exact Nat.lt_irrefl 3)]
      rfl

/-- **A chain of `_wotsLeaf`**: from the value at `offset` in position `d`, the statement's walk
to the chain's end, each step at the address the contract sets its position in. -/
theorem chain_digest (calldata : List UInt8) {seedHead : List UInt8} {publicSeed : PublicParameter}
    (hseed : seedHead = littleEndianBytes 16 publicSeed) (adrs : Word)
    (address : Fin (chainLength - 1) → Address)
    (hadrs : ∀ t : Fin (chainLength - 1),
      (adrs ||| BitVec.ofNat 256 t.val).bytes = (address t).toBytes)
    {d : Nat} (hd : d ≤ 3) (offset : Nat) :
    (chainHashes π seedHead adrs 3 (BitVec.ofNat 256 d) (calldataload calldata offset)).digest =
      Id.run (walkChain (fun t v => addressedHash π publicSeed (address t)
        (littleEndianBytes 16 v)) d (3 - d) (calldataload calldata offset).digest) :=
  chainHashes_digest π hseed adrs address hadrs 3 d _ hd (by omega)

/-! ## Paths -/

theorem word_ofNat_shiftRight_one {a : Nat} (j : Nat) (h : a < 2 ^ 256) :
    BitVec.ofNat 256 (a / 2 ^ j) >>> 1 = BitVec.ofNat 256 (a / 2 ^ (j + 1)) := by
  apply BitVec.eq_of_toNat_eq
  have h1 : a / 2 ^ j < 2 ^ 256 := lt_of_le_of_lt (Nat.div_le_self _ _) h
  have h2 : a / 2 ^ (j + 1) < 2 ^ 256 := lt_of_le_of_lt (Nat.div_le_self _ _) h
  rw [toNat_ushiftRight', toNat_ofNat_of_lt h1, toNat_ofNat_of_lt h2, Nat.div_div_eq_div_mul,
    ← Nat.pow_add]

theorem word_ofNat_and_one_eq_zero {a : Nat} (j : Nat) (h : a < 2 ^ 256) :
    (BitVec.ofNat 256 (a / 2 ^ j) &&& 1 = 0) ↔ a.testBit j = false := by
  have h1 : a / 2 ^ j < 2 ^ 256 := lt_of_le_of_lt (Nat.div_le_self _ _) h
  rw [← BitVec.toNat_inj, BitVec.toNat_and, toNat_ofNat_of_lt h1,
    Nat.testBit_eq_decide_div_mod_eq]
  show a / 2 ^ j &&& 1 = 0 ↔ _
  rw [Nat.and_one_is_mod]
  simp

/-- `_climb`'s loop from level `j + 1`, the node reached so far the statement's fold of `j`
levels: the statement's fold of all `H`. The contract's index `idx` may carry bits above the
statement's `leafIndex` (a FORS tree's number): the levels read the same bits, and the addresses
the same nodes. -/
theorem climbHashes_digest (calldata : List UInt8) {seedHead : List UInt8}
    {publicSeed : PublicParameter} (hseed : seedHead = littleEndianBytes 16 publicSeed)
    (adrs : Word) (H idx leafIndex offset : Nat) (hH : H < 2 ^ 256) (hidx : idx < 2 ^ 256)
    (address : Nat → Nat → Address) (sibling : Nat → Digest)
    (hbit : ∀ l < H, idx.testBit l = leafIndex.testBit l)
    (hadrs : ∀ l < H, (adrs ||| ((BitVec.ofNat 256 (l + 1) <<< 32) |||
      BitVec.ofNat 256 (idx / 2 ^ (l + 1)))).bytes = (address l (leafIndex / 2 ^ (l + 1))).toBytes)
    (hsib : ∀ l < H,
      (calldataload calldata (offset + 16 * l)).head = littleEndianBytes 16 (sibling l))
    (v : Digest) :
    ∀ (fuel j : Nat) (root : Word), j + fuel = H →
      root.digest = Id.run (foldPath (fun l n => addressedHash π publicSeed (address l n))
        leafIndex sibling j v) →
      (climbHashes π calldata seedHead adrs (BitVec.ofNat 256 H) fuel (BitVec.ofNat 256 (j + 1))
        (BitVec.ofNat 256 (idx / 2 ^ j)) (offset + 16 * j) root).digest =
        Id.run (foldPath (fun l n => addressedHash π publicSeed (address l n)) leafIndex sibling
          H v)
  | 0, j, root, hj, hroot => by
    obtain rfl : j = H := by omega
    exact hroot
  | fuel + 1, j, root, hj, hroot => by
    have hjH : j < H := by omega
    have hz : BitVec.ofNat 256 (j + 1) ≤ BitVec.ofNat 256 H := by
      rw [BitVec.le_def, toNat_ofNat_of_lt (by omega), toNat_ofNat_of_lt hH]
      omega
    have hright := word_ofNat_and_one_eq_zero j hidx
    rw [hbit j hjH] at hright
    have hstep : (keccak π (seedHead ++ (adrs ||| ((BitVec.ofNat 256 (j + 1) <<< 32) |||
          BitVec.ofNat 256 (idx / 2 ^ (j + 1)))).bytes ++
          (if BitVec.ofNat 256 (idx / 2 ^ j) &&& 1 = 0 then
            root.head ++ (calldataload calldata (offset + 16 * j)).head
          else (calldataload calldata (offset + 16 * j)).head ++ root.head))).digest =
        Id.run (foldPath (fun l n => addressedHash π publicSeed (address l n)) leafIndex sibling
          (j + 1) v) := by
      rw [keccak_addressedHash π _ hseed (hadrs j hjH), hsib j hjH,
        ← littleEndianBytes_digest root, hroot]
      show _ = Id.run (addressedHash π publicSeed (address j (leafIndex / 2 ^ (j + 1)))
        (if leafIndex.testBit j then nodePayload (sibling j) _ else nodePayload _ (sibling j)))
      by_cases hb : leafIndex.testBit j
      · rw [ite_eq_right (fun h => by simp [hright.mp h] at hb), ite_eq_left hb]
        rfl
      · rw [ite_eq_left (hright.mpr (by simpa using hb)), ite_eq_right hb]
        rfl
    simp only [climbHashes]
    rw [ite_eq_left hz, word_ofNat_add_one, word_ofNat_shiftRight_one j hidx,
      show offset + 16 * j + 16 = offset + 16 * (j + 1) by omega]
    exact climbHashes_digest calldata hseed adrs H idx leafIndex offset hH hidx address sibling
      hbit hadrs hsib v fuel (j + 1) _ (by omega) hstep

/-- **`_climb`**: from `node`, number `idx` at height 0, up `H` levels of the path at `offset`,
the statement's fold of the path, each node at the address the contract sets its height and
number in. -/
theorem climb_digest (calldata : List UInt8) {seed : Word} {publicSeed : PublicParameter}
    (hseed : seed.head = littleEndianBytes 16 publicSeed) (adrs node : Word)
    (H idx leafIndex offset : Nat) (hH : H < 2 ^ 256) (hidx : idx < 2 ^ 256)
    (address : Nat → Nat → Address) (sibling : Nat → Digest)
    (hbit : ∀ l < H, idx.testBit l = leafIndex.testBit l)
    (hadrs : ∀ l < H, (adrs ||| ((BitVec.ofNat 256 (l + 1) <<< 32) |||
      BitVec.ofNat 256 (idx / 2 ^ (l + 1)))).bytes = (address l (leafIndex / 2 ^ (l + 1))).toBytes)
    (hsib : ∀ l < H,
      (calldataload calldata (offset + 16 * l)).head = littleEndianBytes 16 (sibling l))
    (memory : Memory) (m : Nat) :
    (Contract.climb π calldata seed adrs node (BitVec.ofNat 256 idx) (BitVec.ofNat 256 H) offset
      memory m).digest =
      Id.run (foldPath (fun l n => addressedHash π publicSeed (address l n)) leafIndex sibling H
        node.digest) := by
  rw [climb_eq, toNat_ofNat_of_lt hH]
  have h := climbHashes_digest π calldata hseed adrs H idx leafIndex offset hH hidx address sibling
    hbit hadrs hsib node.digest H 0 node (Nat.zero_add H) rfl
  rw [Nat.pow_zero, Nat.div_one, Nat.mul_zero, Nat.add_zero] at h
  exact h

/-! ## The signature in calldata -/

section Signature

variable {calldata : List UInt8} {off : Nat}

theorem signature_length (h : off + 7740 ≤ calldata.length) :
    ((calldata.drop off).take 7740).length = 7740 := by
  simp only [List.length_take, List.length_drop]
  omega

/-- The bytes `CALLDATALOAD` reads at a signature's offset `o`, the signature's `k` from `o`. -/
theorem calldataload_take_signature (h : off + 7740 ≤ calldata.length) {o k : Nat} (hk : k ≤ 32)
    (ho : o + k ≤ 7740) :
    (calldataload calldata (off + o)).bytes.take k =
      (((calldata.drop off).take 7740).drop o).take k := by
  rw [calldataload_take hk (by omega), List.drop_take, List.take_take, List.drop_drop,
    Nat.min_eq_left (by omega)]

/-- **A digest of the signature**: the word `CALLDATALOAD` reads at its offset holds it. -/
theorem calldataload_digest (h : off + 7740 ≤ calldata.length) {o : Nat} (ho : o + 16 ≤ 7740) :
    (calldataload calldata (off + o)).digest = digestAt ((calldata.drop off).take 7740) o := by
  rw [Word.digest, Word.head, calldataload_take_signature h (by omega) ho]
  rfl

theorem calldataload_head (h : off + 7740 ≤ calldata.length) {o : Nat} (ho : o + 16 ≤ 7740) :
    (calldataload calldata (off + o)).head =
      littleEndianBytes 16 (digestAt ((calldata.drop off).take 7740) o) := by
  rw [← calldataload_digest h ho, littleEndianBytes_digest]

/-- **A counter of the signature**: the first 4 bytes `CALLDATALOAD` reads at its offset. -/
theorem calldataload_counter (h : off + 7740 ≤ calldata.length) {o : Nat} (ho : o + 4 ≤ 7740) :
    (calldataload calldata (off + o)).bytes.take 4 =
      bigEndianBytes 4 (counterAt ((calldata.drop off).take 7740) o) := by
  rw [counterAt_bytes (by rw [signature_length h]; omega),
    calldataload_take_signature h (by omega) ho]

end Signature

end LeanSphincsVerifier
