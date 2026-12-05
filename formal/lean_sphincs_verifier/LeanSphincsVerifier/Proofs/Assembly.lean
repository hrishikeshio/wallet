import LeanSphincsVerifier.Proofs.Words

/-!
# The assembly functions, as the bytes they hash

Each of `_f`, `_climb`, `_encoding`, `_hashList` and `_wotsLeaf`'s chains writes every byte it
hashes before it hashes it, so what it computes is `KECCAK256` of a list of bytes, whatever memory
it finds and wherever its scratch space starts: the seed's first 16 bytes, an address's 32, then the
digests (`f_eq`, `chainSteps_eq`, `climb_eq`, `encoding_eq`, `hashList_eq`, `wotsLeaf_eq`). The
overlapping writes are where the work is: a word written at `m + 48` then `m + 64` keeps only the
first's first 16 bytes, and so does each `_put` but the last.
-/

namespace LeanSphincsVerifier

open HashSig Sphincs
open LeanVM.Semantics (KeccakState)

variable (π : KeccakState → KeccakState) (calldata : List UInt8)

/-! ## The scratch space

Every function but `_hashList` hashes from its scratch address `m`: the seed's first 16 bytes,
which it stores once, the address it stores at `m + 16`, then the words it stores from `m + 48`. -/

section Scratch

variable {memory : Memory} {m : Nat} {seedHead : List UInt8}

/-- The scratch space's first 48 bytes once the address is stored: the seed's first 16, which
nothing below `m + 16` overwrites, then the address. -/
theorem read_store_adrs (h : memory.read m 16 = seedHead) (adrs : Word) :
    (memory.store (m + 16) adrs).read m 48 = seedHead ++ adrs.bytes := by
  rw [show (48 : Nat) = 16 + 32 from rfl, Memory.read_add,
    Memory.read_store_of_le _ _ (Nat.le_refl _), h, Memory.read_store_word]

/-- `_f`'s and a chain step's input: the address, then a word's first 16 bytes. -/
theorem read_scratch64 (h : memory.read m 16 = seedHead) (adrs value : Word) :
    ((memory.store (m + 16) adrs).store (m + 48) value).read m 64 =
      seedHead ++ adrs.bytes ++ value.head := by
  rw [show (64 : Nat) = 48 + 16 from rfl, Memory.read_add,
    Memory.read_store_of_le _ _ (Nat.le_refl _), read_store_adrs h,
    Memory.read_store_self _ _ _ (by omega)]
  rfl

/-- `_climb`'s input: the address, then two words' first 16 bytes. -/
theorem read_scratch80 (h : memory.read m 16 = seedHead) (adrs left right : Word) :
    (((memory.store (m + 16) adrs).store (m + 48) left).store (m + 64) right).read m 80 =
      seedHead ++ adrs.bytes ++ left.head ++ right.head := by
  rw [show (80 : Nat) = 64 + 16 from rfl, Memory.read_add,
    Memory.read_store_of_le _ _ (Nat.le_refl _), read_scratch64 h,
    Memory.read_store_self _ _ _ (by omega)]
  rfl

/-- The seed's first 16 bytes stay in place: the loops write only from `m + 16`. -/
theorem read_seed_store (h : memory.read m 16 = seedHead) {address : Nat} (word : Word)
    (haddress : m + 16 ≤ address) : (memory.store address word).read m 16 = seedHead := by
  rw [Memory.read_store_of_le _ _ haddress, h]

end Scratch

theorem f_eq (seed adrs : Word) (offset : Nat) (memory : Memory) (m : Nat) :
    Contract.f π calldata seed adrs offset memory m =
      keccak π (seed.head ++ adrs.bytes ++ (calldataload calldata offset).head) := by
  simp only [Contract.f]
  rw [read_scratch64 (Memory.read_store_self _ _ _ (by omega))]
  rfl

/-- A chain's steps on the bytes they hash. -/
def chainHashes (seedHead : List UInt8) (adrs : Word) : Nat → Word → Word → Word
  | 0, _, value => value
  | fuel + 1, step, value =>
      if step < 3 then
        chainHashes seedHead adrs fuel (step + 1)
          (keccak π (seedHead ++ (adrs ||| step).bytes ++ value.head))
      else value

/-- A chain's steps hash what `chainHashes` hashes, from any memory whose scratch space starts
with the seed's first 16 bytes. -/
theorem chainSteps_eq (adrs : Word) (m : Nat) (seedHead : List UInt8) :
    ∀ (fuel : Nat) (memory : Memory) (step value : Word), memory.read m 16 = seedHead →
      (Contract.chainSteps π adrs m fuel memory step value).2 =
        chainHashes π seedHead adrs fuel step value
  | 0, _, _, _, _ => rfl
  | fuel + 1, memory, step, value, h => by
    simp only [Contract.chainSteps, chainHashes]
    by_cases hstep : step < 3
    · simp only [hstep, ↓reduceIte]
      rw [read_scratch64 h, chainSteps_eq adrs m seedHead fuel _ _ _
        (read_seed_store (read_seed_store h _ (Nat.le_refl _)) _ (by omega))]
    · simp only [hstep, ↓reduceIte]

/-- A chain's steps leave the memory below its address alone. -/
theorem chainSteps_read (adrs : Word) (m : Nat) {b c : Nat} (h : b + c ≤ m + 16) :
    ∀ (fuel : Nat) (memory : Memory) (step value : Word),
      (Contract.chainSteps π adrs m fuel memory step value).1.read b c = memory.read b c
  | 0, _, _, _ => rfl
  | fuel + 1, memory, step, value => by
    simp only [Contract.chainSteps]
    split
    · rw [chainSteps_read adrs m h fuel, Memory.read_store_of_le _ _ (by omega),
        Memory.read_store_of_le _ _ h]
    · rfl

/-- `_climb`'s loop on the bytes it hashes: the node and the path's sibling in index order. -/
def climbHashes (seedHead : List UInt8) (adrs height : Word) :
    Nat → Word → Word → Nat → Word → Word
  | 0, _, _, _, root => root
  | fuel + 1, z, index, offset, root =>
      if z ≤ height then
        let sibling := (calldataload calldata offset).head
        let parent := index >>> 1
        climbHashes seedHead adrs height fuel (z + 1) parent (offset + 16)
          (keccak π (seedHead ++ (adrs ||| ((z <<< 32) ||| parent)).bytes ++
            (if index &&& 1 = 0 then root.head ++ sibling else sibling ++ root.head)))
      else root

/-- `_climb`'s loop hashes what `climbHashes` hashes, from any memory whose scratch space starts
with the seed's first 16 bytes. -/
theorem climbLevels_eq (adrs height : Word) (m : Nat) (seedHead : List UInt8) :
    ∀ (fuel : Nat) (memory : Memory) (z index : Word) (offset : Nat) (root : Word),
      memory.read m 16 = seedHead →
      Contract.climbLevels π calldata adrs height m fuel memory z index offset root =
        climbHashes π calldata seedHead adrs height fuel z index offset root
  | 0, _, _, _, _, _, _ => rfl
  | fuel + 1, memory, z, index, offset, root, h => by
    simp only [Contract.climbLevels, climbHashes]
    by_cases hz : z ≤ height
    · simp only [hz, ↓reduceIte]
      have hadrs := read_seed_store h (adrs ||| ((z <<< 32) ||| (index >>> 1))) (Nat.le_refl _)
      -- The node and the sibling go to `m + 48` and `m + 64`, in index order either way.
      by_cases hright : index &&& 1 = 0 <;> simp only [hright, ↓reduceIte] <;>
      · rw [read_scratch80 h, climbLevels_eq adrs height m seedHead fuel _ _ _ _ _
          (read_seed_store (read_seed_store hadrs _ (by omega)) _ (by omega))]
        simp only [List.append_assoc]
    · simp only [hz, ↓reduceIte]

theorem climb_eq (seed adrs node index height : Word) (offset : Nat) (memory : Memory) (m : Nat) :
    Contract.climb π calldata seed adrs node index height offset memory m =
      climbHashes π calldata seed.head adrs height height.toNat 1 index offset node :=
  climbLevels_eq π calldata adrs height m seed.head height.toNat _ 1 index offset node
    (Memory.read_store_self _ _ _ (by omega))

theorem encoding_eq (seed adrs message : Word) (offset : Nat) (memory : Memory) (m : Nat) :
    Contract.encoding π calldata seed adrs message offset memory m =
      keccak π (seed.head ++ adrs.bytes ++ message.head ++
        (calldataload calldata offset).bytes.take 4) >>> 128 := by
  simp only [Contract.encoding]
  rw [show (68 : Nat) = 64 + 4 from rfl, Memory.read_add,
    Memory.read_store_of_le _ _ (Nat.le_refl _),
    read_scratch64 (Memory.read_store_self _ _ _ (by omega)),
    Memory.read_store_self _ _ _ (by omega)]
  rfl

/-! ## `_hashList` -/

/-- `putAll`'s fold, from the value numbered `k`. -/
private def putFrom (list : Nat) (memory : Memory) (values : List Word) (k : Nat) : Memory :=
  (values.zipIdx k).foldl (fun memory entry => memory.store (list + 48 + 16 * entry.2) entry.1)
    memory

private theorem putFrom_cons (list : Nat) (memory : Memory) (value : Word) (values : List Word)
    (k : Nat) :
    putFrom list memory (value :: values) k =
      putFrom list (memory.store (list + 48 + 16 * k) value) values (k + 1) := by
  simp only [putFrom, List.zipIdx_cons, List.foldl_cons]

/-- The puts from value `k` leave the bytes below value `k`'s slot alone. -/
private theorem putFrom_read_of_le (list : Nat) {b c : Nat} :
    ∀ (values : List Word) (k : Nat) (memory : Memory), b + c ≤ list + 48 + 16 * k →
      (putFrom list memory values k).read b c = memory.read b c
  | [], _, _, _ => rfl
  | value :: values, k, memory, h => by
    rw [putFrom_cons, putFrom_read_of_le list values (k + 1) _ (by omega),
      Memory.read_store_of_le _ _ h]

/-- After the puts from value `k`, the slots from value `k`'s hold each value's first 16
bytes: each put but the last is overwritten from 16 bytes on by the next. -/
private theorem putFrom_read (list : Nat) :
    ∀ (values : List Word) (k : Nat) (memory : Memory),
      (putFrom list memory values k).read (list + 48 + 16 * k) (16 * values.length) =
        values.flatMap Word.head
  | [], _, _ => rfl
  | value :: values, k, memory => by
    rw [putFrom_cons, List.length_cons, Nat.mul_succ, Nat.add_comm (16 * _) 16, Memory.read_add,
      putFrom_read_of_le list values (k + 1) _ (by omega),
      Memory.read_store_self _ _ _ (by omega),
      show list + 48 + 16 * k + 16 = list + 48 + 16 * (k + 1) by omega,
      putFrom_read list values (k + 1), List.flatMap_cons]
    rfl

/-- The bytes of `_hashList`'s first word: the seed's first 16 bytes (its last 16 are zero), then
the address's first 16. -/
theorem Word.bytes_or_shiftRight {seed : Word} (hseed : seed &&& (BitVec.allOnes 256 >>> 128) = 0)
    (adrs : Word) : (seed ||| (adrs >>> 128)).bytes = seed.head ++ adrs.bytes.take 16 := by
  have hlow : ∀ k < 128, seed.getLsbD k = false := by
    intro k hk
    have := congrArg (fun word : Word => word.getLsbD k) hseed
    simp only [BitVec.getLsbD_and, BitVec.getLsbD_ushiftRight, BitVec.getLsbD_allOnes] at this
    rw [decide_eq_true (by omega : 128 + k < 256), Bool.and_true] at this
    simpa using this
  apply List.ext_getElem (by simp [Word.bytes_length, Word.head_length])
  intro i h₁ h₂
  rw [Word.bytes_length] at h₁
  have hhead := seed.head_length
  rw [List.getElem_append]
  split
  · simp only [Word.head, List.getElem_take]
    apply Word.getElem_bytes_eq
    intro k hk
    rw [BitVec.getLsbD_or, BitVec.getLsbD_ushiftRight, BitVec.getLsbD_of_ge adrs _ (by omega),
      Bool.or_false]
  · simp only [List.getElem_take]
    apply Word.getElem_bytes_eq
    intro k hk
    rw [BitVec.getLsbD_or, BitVec.getLsbD_ushiftRight, hlow _ (by omega), Bool.false_or]
    exact congrArg adrs.getLsbD (by omega)

/-- The bytes of `_hashList`'s second word: the address's last 16 bytes, then a word's first 16. -/
theorem Word.bytes_shiftLeft_or_shiftRight (adrs word : Word) :
    Word.bytes ((adrs <<< 128) ||| (word >>> 128)) = adrs.bytes.drop 16 ++ word.bytes.take 16 := by
  apply List.ext_getElem (by simp [Word.bytes_length])
  intro i h₁ h₂
  rw [Word.bytes_length] at h₁
  rw [List.getElem_append]
  split
  · rename_i hi
    simp only [List.length_drop, Word.bytes_length] at hi
    simp only [List.getElem_drop]
    apply Word.getElem_bytes_eq
    intro k hk
    rw [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_ushiftRight,
      BitVec.getLsbD_of_ge word _ (by omega), Bool.or_false,
      decide_eq_true (by omega : 8 * (31 - i) + k < 256),
      decide_eq_false (by omega : ¬ 8 * (31 - i) + k < 128)]
    simp only [Bool.true_and, Bool.not_false]
    exact congrArg adrs.getLsbD (by omega)
  · rename_i hi
    simp only [List.length_drop, Word.bytes_length] at hi
    simp only [List.getElem_take, List.length_drop, Word.bytes_length]
    apply Word.getElem_bytes_eq
    intro k hk
    rw [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_ushiftRight,
      decide_eq_true (by omega : 8 * (31 - i) + k < 128)]
    simp only [Bool.not_true, Bool.and_false, Bool.false_and, Bool.false_or]
    exact congrArg word.getLsbD (by omega)

/-- `_hashList` of a seed whose last 16 bytes are zero, as `_verify` makes it, of the `count`
hashes from `list + 48`: its first word is the seed's first half and the address's first, its
second the address's second half and the first hash's first 16 bytes, which it loads. -/
theorem hashListAt_eq {seed : Word} (hseed : seed &&& (BitVec.allOnes 256 >>> 128) = 0)
    (adrs : Word) (list : Nat) {count : Nat} (hcount : 0 < count) (memory : Memory) :
    Contract.hashListAt π seed adrs list count memory =
      keccak π (seed.head ++ adrs.bytes ++ memory.read (list + 48) (16 * count)) := by
  obtain ⟨n, rfl⟩ : ∃ n, count = n + 1 := ⟨count - 1, by omega⟩
  simp only [Contract.hashListAt]
  rw [show 48 + 16 * (n + 1) = 32 + (32 + 16 * n) by omega,
    Memory.read_add, Memory.read_add, Memory.read_store_of_le _ _ (Nat.le_refl _),
    Memory.read_store_word, Memory.read_store_word, Memory.read_store_of_ge _ _ (Nat.le_refl _),
    Memory.read_store_of_ge _ _ (by omega), Word.bytes_or_shiftRight hseed,
    Word.bytes_shiftLeft_or_shiftRight, Memory.load_eq, Memory.read_store_of_ge _ _ (by omega),
    Memory.take_read _ _ (by omega), show 16 * (n + 1) = 16 + 16 * n by omega,
    Memory.read_add memory (list + 48), show list + 48 + 16 = list + 32 + 32 by omega]
  conv_rhs => rw [← List.take_append_drop 16 adrs.bytes]
  simp only [List.append_assoc]

/-- `_hashList` after a `_put` of each of `values`. -/
theorem hashList_eq {seed : Word} (hseed : seed &&& (BitVec.allOnes 256 >>> 128) = 0)
    (adrs : Word) (list : Nat) {values : List Word} (hvalues : values ≠ []) (memory : Memory) :
    Contract.hashList π seed adrs list values memory =
      keccak π (seed.head ++ adrs.bytes ++ values.flatMap Word.head) := by
  have hcount : 0 < values.length := by
    cases values with
    | nil => contradiction
    | cons => simp
  have hread := putFrom_read list values 0 memory
  rw [Nat.mul_zero, Nat.add_zero] at hread
  rw [Contract.hashList, hashListAt_eq π hseed adrs list hcount]
  exact congrArg (fun bytes => keccak π (seed.head ++ adrs.bytes ++ bytes)) hread

/-! ## `_wotsLeaf` -/

/-- Chain `i`'s end: its value at `offset + 16 * i` walked from its digit's position to 3. -/
def chainEnd (seedHead : List UInt8) (adrs digits : Word) (offset i : Nat) : Word :=
  chainHashes π seedHead (adrs ||| (BitVec.ofNat 256 i <<< 32)) 3
    ((digits >>> (126 - 2 * i)) &&& 3) (calldataload calldata (offset + 16 * i))

/-- `_wotsLeaf`'s loop, from chain `i` with the ends before it in its list: every chain's end in
the list. The list lies below the scratch space, so neither overwrites the other. -/
theorem wotsChains_read (adrs digits : Word) (offset ends m : Nat) (seedHead : List UInt8)
    (hm : ends + 1088 ≤ m) :
    ∀ (fuel : Nat) (memory : Memory) (i : Nat), i + fuel = 64 → memory.read m 16 = seedHead →
      memory.read (ends + 48) (16 * i) =
        (List.range i).flatMap (fun j => (chainEnd π calldata seedHead adrs digits offset j).head) →
      (Contract.wotsChains π calldata adrs digits offset ends m fuel memory i).1.read (ends + 48)
          (16 * 64) =
        (List.range 64).flatMap (fun j => (chainEnd π calldata seedHead adrs digits offset j).head)
  | 0, memory, i, hi, _, hlist => by
    obtain rfl : i = 64 := by omega
    exact hlist
  | fuel + 1, memory, i, hi, hseed, hlist => by
    have hi64 : i < 64 := by omega
    simp only [Contract.wotsChains, hi64, ↓reduceIte]
    apply wotsChains_read adrs digits offset ends m seedHead hm fuel _ (i + 1) (by omega)
    · rw [Memory.read_store_of_ge _ _ (by omega),
        chainSteps_read π _ m (b := m) (c := 16) (by omega), hseed]
    · rw [show 16 * (i + 1) = 16 * i + 16 by omega, Memory.read_add,
        Memory.read_store_of_le (b := ends + 48) (k := 16 * i) _ _ (by omega),
        chainSteps_read π _ m (b := ends + 48) (c := 16 * i) (by omega), hlist,
        Memory.read_store_self _ _ _ (by omega), chainSteps_eq π _ m seedHead 3 _ _ _ hseed,
        List.range_succ, List.flatMap_append]
      simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil]
      rfl

/-- `_wotsLeaf` hashes its chains' ends, its list at `0` and its scratch space past it. -/
theorem wotsLeaf_eq {seed : Word} (hseed : seed &&& (BitVec.allOnes 256 >>> 128) = 0)
    (adrs digits : Word) (offset : Nat) :
    Contract.wotsLeaf π calldata seed adrs digits offset =
      keccak π (seed.head ++ (adrs ||| Contract.WOTS_PK).bytes ++
        ((List.range Contract.chains).map (chainEnd π calldata seed.head adrs digits offset)).flatMap
          Word.head) := by
  simp only [Contract.wotsLeaf, Contract.chains]
  rw [List.flatMap_map, hashListAt_eq π hseed _ 0 (by norm_num),
    wotsChains_read π calldata adrs digits offset 0 _ seed.head (by norm_num) 64 _ 0 rfl
      (Memory.read_store_self _ _ _ (by omega)) (by simp [Memory.read])]

end LeanSphincsVerifier
