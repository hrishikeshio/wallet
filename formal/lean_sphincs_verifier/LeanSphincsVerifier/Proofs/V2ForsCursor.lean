import LeanSphincsVerifier.Proofs.Fors

/-! The V2 FORS loop advances through the digest, signature openings and packed roots in order. -/

namespace LeanSphincsVerifier.ForsCursor

open LeanVM.Semantics (KeccakState)

structure Cursor where
  digest : Word
  treeBase : Nat
  offset : Nat
  destination : Nat

def atSlot (digest : Word) (start roots k : Nat) : Cursor :=
  ⟨digest <<< (10 * k), 1024 * k, start + 176 * k, roots + 48 + 16 * k⟩

def advance (c : Cursor) : Cursor :=
  ⟨c.digest <<< 10, c.treeBase + 1024, c.offset + 176, c.destination + 16⟩

theorem advance_at (digest : Word) (start roots k : Nat) :
    advance (atSlot digest start roots k) = atSlot digest start roots (k + 1) := by
  unfold advance atSlot
  simp only [← BitVec.shiftLeft_add, show 10 * k + 10 = 10 * (k + 1) by omega,
    show 1024 * k + 1024 = 1024 * (k + 1) by omega,
    show start + 176 * k + 176 = start + 176 * (k + 1) by omega,
    show roots + 48 + 16 * k + 16 = roots + 48 + 16 * (k + 1) by omega]

theorem stop_iff (digest : Word) (start roots k : Nat) :
    (atSlot digest start roots k).offset < start + 24 * 176 ↔ k < 24 := by
  change start + 176 * k < start + 24 * 176 ↔ k < 24
  omega

/-- All live and final cursor coordinates fit an EVM word given room for the
    signature interval and the root - list allocation. -/
theorem cursor_noWrap (digest : Word) (start roots k : Nat)
    (hk : k ≤ 24) (input : start + 24 * 176 < 2 ^ 256) (allocation : roots + 48 + 16 * 24 < 2 ^ 256) :
    (atSlot digest start roots k).offset < 2 ^ 256 ∧
    (atSlot digest start roots k).treeBase < 2 ^ 256 ∧
    (atSlot digest start roots k).destination < 2 ^ 256 := by
  change start + 176 * k < 2 ^ 256 ∧ 1024 * k < 2 ^ 256 ∧ roots + 48 + 16 * k < 2 ^ 256
  omega

/-- Each live opening and its full 32 - byte store fit their allocated intervals. -/
theorem slot_fits (digest : Word) (start roots k : Nat) (hk : k < 24) :
    (atSlot digest start roots k).offset + 16 + 10 * 16 ≤ start + 24 * 176 ∧
    (atSlot digest start roots k).destination + 32 ≤ roots + 48 + 16 * 24 + 16 := by
  change start + 176 * k + 16 + 10 * 16 ≤ start + 24 * 176 ∧
    roots + 48 + 16 * k + 32 ≤ roots + 48 + 16 * 24 + 16
  omega

/-- A shifting digest exposes the same 10 - bit window as the indexed mask. -/
theorem digit_eq (digest : Word) (k : Nat) (hk : k < 24) :
    (digest <<< (10 * k)) >>> 246 = (digest >>> (246 - 10 * k)) &&& 0x3ff := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_ushiftRight, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_and]
  have hmask : (0x3ff : Word).getLsbD i = decide (i < 10) := by
    change (BitVec.ofNat 256 1023).getLsbD i = decide (i < 10)
    rw [BitVec.getLsbD_ofNat]
    change ((decide (i < 256)) && Nat.testBit (2 ^ 10 - 1) i) = _
    rw [Nat.testBit_two_pow_sub_one]
    simp [hi]
  rw [hmask]
  by_cases small : i < 10
  · have a : 246 + i < 256 := by omega
    have b : ¬246 + i < 10 * k := by omega
    have c : 246 + i - 10 * k = 246 - 10 * k + i := by omega
    simp [a, b, c, small]
  · have a : ¬246 + i < 256 := by omega
    simp [a, small]

theorem base_eq (k : Nat) (hk : k < 24) :
    BitVec.ofNat 256 (1024 * k) = ((BitVec.ofNat 256 k : Word) <<< Contract.forsHeight) := by
  symm
  apply word_eq_ofNat
  rw [show Contract.forsHeight = 10 from rfl,
    toNat_shiftLeft_of_lt 10 (by rw [toNat_ofNat_of_lt (by omega)]; omega),
    toNat_ofNat_of_lt (by omega)]
  omega

def index (c : Cursor) : Word := BitVec.ofNat 256 c.treeBase ||| (c.digest >>> 246)

def indexedIndex (digest : Word) (k : Nat) : Word :=
  (BitVec.ofNat 256 k <<< Contract.forsHeight) ||| ((digest >>> (246 - 10 * k)) &&& 0x3ff)

theorem index_eq (digest : Word) (start roots k : Nat) (hk : k < 24) :
    index (atSlot digest start roots k) = indexedIndex digest k := by
  simp only [index, atSlot, indexedIndex, digit_eq digest k hk, base_eq k hk]

variable (π : KeccakState → KeccakState) (calldata : List UInt8)

def opening (seed domain i : Word) (offset : Nat) : Word :=
  let node := Contract.f π calldata seed (domain ||| i) offset Contract.blank 0
  Contract.climb π calldata seed domain node i (BitVec.ofNat 256 Contract.forsHeight)
    (offset + 16) Contract.blank 0

def indexedRoot (seed adrs digest : Word) (start k : Nat) : Word :=
  opening π calldata seed (adrs ||| Contract.FORS_TREE) (indexedIndex digest k) (start + 176 * k)

def cursorRoot (seed adrs : Word) (c : Cursor) : Word :=
  opening π calldata seed (adrs ||| Contract.FORS_TREE) (index c) c.offset

/-- The opening's hashes do not depend on its initial scratch memory or addresses. -/
theorem opening_scratch (seed domain i : Word) (offset fMem climbMem : Nat)
    (initialF initialClimb : Memory) :
    Contract.climb π calldata seed domain
      (Contract.f π calldata seed (domain ||| i) offset initialF fMem)
      i (BitVec.ofNat 256 Contract.forsHeight) (offset + 16) initialClimb climbMem = opening π calldata seed domain i offset := by
  simp only [opening, f_eq, climb_eq]

theorem root_eq (seed adrs digest : Word) (start roots k : Nat) (hk : k < 24) :
    cursorRoot π calldata seed adrs (atSlot digest start roots k) =
      indexedRoot π calldata seed adrs digest start k := by
  unfold cursorRoot indexedRoot
  rw [index_eq digest start roots k hk]
  rfl

/-- The loop writes the full root word at each cursor destination, advancing 16 bytes. -/
def walk (seed adrs : Word) : Nat → Cursor → Memory → Memory
  | 0, _, memory => memory
  | n + 1, c, memory =>
    walk seed adrs n (advance c) (memory.store c.destination (cursorRoot π calldata seed adrs c))

def rootList (seed adrs : Word) : Nat → Cursor → List Word
  | 0, _ => []
  | n + 1, c => cursorRoot π calldata seed adrs c :: rootList seed adrs n (advance c)

theorem rootList_eq (seed adrs digest : Word) (start roots k n : Nat) (endOk : k + n ≤ 24) :
    rootList π calldata seed adrs n (atSlot digest start roots k) =
      ((List.range' k n).map (indexedRoot π calldata seed adrs digest start)) := by
  induction n generalizing k with
  | zero => rfl
  | succ n ih =>
    simp only [rootList, List.range', List.map_cons, advance_at, root_eq π calldata seed adrs digest start roots k (by omega)]
    rw [ih (k + 1) (by omega)]

def putFrom (roots k : Nat) (memory : Memory) (values : List Word) : Memory :=
  (values.zipIdx k).foldl (fun m entry => m.store (roots + 48 + 16 * entry.2) entry.1) memory

private theorem putFrom_cons (roots k : Nat) (memory : Memory) (value : Word) (rest : List Word) :
    putFrom roots k memory (value::rest) =
      putFrom roots (k + 1) (memory.store (roots + 48 + 16 * k) value) rest := rfl

theorem walk_eq (seed adrs digest : Word) (start roots k n : Nat) (memory : Memory)
    (endOk : k + n ≤ 24) :
    walk π calldata seed adrs n (atSlot digest start roots k) memory = putFrom roots k memory ((List.range' k n).map (indexedRoot π calldata seed adrs digest start)) := by
  induction n generalizing k memory with
  | zero => rfl
  | succ n ih =>
    rw [walk, advance_at, root_eq π calldata seed adrs digest start roots k (by omega)]
    simp only [List.range', List.map_cons, putFrom_cons]
    exact ih (k + 1) _ (by omega)

def initial (digest : Word) (start roots : Nat) : Cursor :=
  ⟨digest, 0, start, roots + 48⟩

theorem initial_eq (digest : Word) (start roots : Nat) :
    initial digest start roots = atSlot digest start roots 0 := by simp [initial, atSlot]

def forsKey (seed adrs digest : Word) (start roots : Nat) (memory : Memory) : Word :=
  Contract.hashListAt π seed (adrs ||| Contract.FORS_ROOTS) roots 24
    (walk π calldata seed adrs 24 (initial digest start roots) memory)

theorem forsKey_eq (seed adrs digest : Word) (start : Nat) :
    forsKey π calldata seed adrs digest start 0 Contract.blank =
      Contract.forsKey π calldata seed adrs digest start := by
  unfold forsKey Contract.forsKey
  rw [initial_eq, walk_eq π calldata seed adrs digest start 0 0 24 _ (by decide)]
  simp only [Contract.hashList, List.length_map, List.length_range, Contract.forsTrees]
  rfl

open HashSig HashSig.OverPermutation Sphincs Sphincs.Verification

theorem forsKey_digest {off : Nat} (hcd : off + 7740 ≤ calldata.length) {seed : Word}
    {publicSeed : PublicParameter} (hseedHead : seed.head = littleEndianBytes 16 publicSeed)
    (hseed : seed &&& (BitVec.allOnes 256 >>> 128) = 0) (instanceIndex : Index) {adrs low : Word}
    (hadrs : adrs.toNat =
      (treeOfIndex 0 instanceIndex).val * 2 ^ 128 + (leafOfIndex 0 instanceIndex).val * 2 ^ 64)
    (leaves : ForsTreeIndex → ForsLeafIndex)
    (hleaves : ∀ i : ForsTreeIndex, (leaves i).val = low.toNat / 2 ^ (246 - 10 * i.val) % 2 ^ 10) :
    (forsKey π calldata seed adrs low (off + 16) 0 Contract.blank).digest =
      Id.run (forsRecover π publicSeed instanceIndex leaves
        (signatureOfBytes ((calldata.drop off).take 7740)).forsOpening) := by
  rw [forsKey_eq π calldata seed adrs low (off + 16)]
  exact LeanSphincsVerifier.forsKey_digest π calldata hcd hseedHead hseed instanceIndex
    hadrs leaves hleaves

end LeanSphincsVerifier.ForsCursor
