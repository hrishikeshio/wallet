import LeanSphincsVerifier.Proofs.V2

namespace LeanSphincsVerifier.V2Cursor

open LeanVM.Semantics (KeccakState)
variable (π : KeccakState → KeccakState) (calldata : List UInt8)

private def chainWord (i : Nat) : Word := BitVec.ofNat 256 i <<< 32

/-- Constant offsets within a group expose exactly the next radix-4 digits. -/
theorem groupDigit_eq (digits : Word) (i j : Nat) (h : i+j<64) :
    (((digits <<< (128+2*i)) >>> (254-2*j)) &&& 3) =
      ((digits >>> (126-2*(i+j))) &&& 3) := by
  apply BitVec.eq_of_getLsbD_eq
  intro k hk
  simp only [BitVec.getLsbD_ushiftRight, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_and]
  by_cases ksmall : k<2
  · have high : 254-2*j+k<256 := by omega
    have low : ¬254-2*j+k<128+2*i := by omega
    have addr : 254-2*j+k-(128+2*i)=126-2*(i+j)+k := by omega
    have inWord : 126-2*(i+j)+k<256 := by omega
    simp [high,low,addr,inWord]
  · have hmask : (3#256).getLsbD k=false := by
      rw [BitVec.getLsbD_ofNat]
      have pow : 2^2≤2^k := Nat.pow_le_pow_right (by omega) (by omega)
      simp [hk, Nat.testBit_lt_two_pow (by omega : 3<2^k)]
    simp [hmask]

theorem emittedDigit_eq (digits : Word) (i j : Nat) (h : i+j<64) :
    (if j=0 then ((digits <<< (128+2*i)) >>> 254)
      else (((digits <<< (128+2*i)) >>> (254-2*j)) &&& 3)) =
        ((digits >>> (126-2*(i+j))) &&& 3) := by
  by_cases first : j=0
  · subst j
    simpa using wotsCursor_digit digits i (by omega)
  · rw [ite_eq_right first]
    exact groupDigit_eq digits i j h

private theorem chainWord_nat (i : Nat) (hi : i<2^32) : (chainWord i).toNat=i*2^32 := by
  unfold chainWord
  rw [toNat_shiftLeft_of_lt 32 (by rw [toNat_ofNat_of_lt (by omega)]; omega),
    toNat_ofNat_of_lt (by omega)]

theorem groupChain_eq (adrs : Word) (bits i j : Nat) (hbits : bits≤6)
    (clear : adrs.toNat%2^64=0) (aligned : i%2^bits=0)
    (member : j<2^bits) (bound : i+j<64) :
    (adrs+chainWord i) ||| chainWord j = adrs ||| chainWord (i+j) := by
  have iWord := chainWord_nat i (by omega)
  have jWord := chainWord_nat j (by omega)
  have sumWord := chainWord_nat (i+j) (by omega)
  have plus : (adrs+chainWord i).toNat=adrs.toNat+i*2^32 := by
    have field : adrs+chainWord i = adrs ||| chainWord i :=
      addressCursor_base adrs clear i (by omega)
    rw [field, toNat_or_of_lt 64 clear (by rw [iWord]; omega), iWord]
  have d1 : 2^(32+bits) ∣ adrs.toNat :=
    (Nat.pow_dvd_pow 2 (by omega : 32+bits≤64)).trans (Nat.dvd_iff_mod_eq_zero.mpr clear)
  have d2 : 2^(32+bits) ∣ i*2^32 := by
    rw [Nat.pow_add, Nat.mul_comm i]
    exact Nat.mul_dvd_mul_left (2^32) (Nat.dvd_iff_mod_eq_zero.mpr aligned)
  have groupClear : (adrs+chainWord i).toNat%2^(32+bits)=0 := by
    rw [plus]
    exact Nat.dvd_iff_mod_eq_zero.mp (Nat.dvd_add d1 d2)
  have within : (chainWord j).toNat<2^(32+bits) := by
    rw [jWord,Nat.pow_add,Nat.mul_comm j]
    exact Nat.mul_lt_mul_of_pos_left member (by decide)
  apply BitVec.eq_of_toNat_eq
  rw [toNat_or_of_lt _ groupClear within, toNat_or_of_lt 64 clear (by rw [sumWord]; omega),
    plus, jWord, sumWord]
  omega

/-- Combining a local chain selector with a step literal matches the emitted OR. -/
theorem groupStepLiteral_eq (chain : Word) (j step : Nat) (hj : j<64) (hs : step<4) :
    (chain ||| chainWord j) ||| BitVec.ofNat 256 step =
      chain ||| (chainWord j + BitVec.ofNat 256 step) := by
  have jWord := chainWord_nat j (by omega)
  have sWord : (BitVec.ofNat 256 step : Word).toNat=step := toNat_ofNat_of_lt (by omega)
  have orAdd : chainWord j ||| BitVec.ofNat 256 step = chainWord j + BitVec.ofNat 256 step := by
    apply BitVec.eq_of_toNat_eq
    rw [toNat_or_of_lt 32 (by rw [jWord]; simp) (by rw [sWord]; omega),
      BitVec.toNat_add, jWord,sWord,Nat.mod_eq_of_lt (by omega)]
  rw [BitVec.or_assoc, orAdd]

theorem groupOffsets (first offset i j : Nat) :
    (first+16*i)+16*j=first+16*(i+j) ∧ (offset+16*i)+16*j=offset+16*(i+j) := by
  omega

theorem groupShift (digits : Word) (i stride : Nat) :
    (digits<<<(128+2*i))<<<(2*stride) = digits<<<(128+2*(i+stride)) := by
  rw [← BitVec.shiftLeft_add, show 128+2*i+2*stride=128+2*(i+stride) by omega]

theorem groupChainAdvance (adrs : Word) (i stride : Nat) :
    adrs+chainWord i+chainWord stride = adrs+chainWord (i+stride) := by
  unfold chainWord
  rw [BitVec.ofNat_add, BitVec.shiftLeft_add_distrib, BitVec.add_assoc]

/-- A group fixes its base fields and schedules the successive relative chain constants. -/
def wotsGroup (m out offset : Nat) (chain cursor : Word) : Nat → Nat → Memory → Memory
  | 0, _, memory => memory
  | fuel+1, j, memory =>
      let ended := V2.wotsBody π (chain ||| chainWord j) m memory
        (if j=0 then cursor>>>254 else (cursor >>> (254-2*j)) &&& 3)
        (calldataload calldata (offset+16*j))
      wotsGroup m out offset chain cursor fuel (j+1) (ended.1.store (out+16*j) ended.2)

theorem wotsGroup_eq (adrs digits : Word) (bits i first offset m : Nat)
    (hbits : bits≤6) (clear : adrs.toNat%2^64=0) (aligned : i%2^bits=0) :
    ∀ (fuel j : Nat) (memory : Memory), j+fuel≤2^bits → i+j+fuel≤64 →
      wotsGroup π calldata m (first+48+16*i) (offset+16*i) (adrs+chainWord i)
        (digits<<<(128+2*i)) fuel j memory =
        (Contract.wotsChains π calldata adrs digits offset first m fuel memory (i+j)).1
  | 0, _, _, _, _ => rfl
  | fuel+1, j, memory, localFit, wholeFit => by
    have bound : i+j<64 := by omega
    have digitBound : (((digits >>> (126-2*(i+j))) &&& 3 : Word).toNat)<4 := by
      rw [toNat_and_mask _ 2 _ rfl]
      exact Nat.mod_lt _ (by decide)
    simp only [wotsGroup, Contract.wotsChains, bound, ↓reduceIte]
    rw [emittedDigit_eq digits i j bound,
      groupChain_eq adrs bits i j hbits clear aligned (by omega) bound,
      V2.wotsBody_eq _ _ _ _ _ _ digitBound,
      (groupOffsets (first+48) offset i j).1, (groupOffsets (first+48) offset i j).2]
    unfold chainWord
    rw [show i+j+1=i+(j+1) by omega]
    exact wotsGroup_eq adrs digits bits i first offset m hbits clear aligned fuel (j+1) _
      (by omega) (by omega)

private theorem wotsChains_add (adrs digits : Word) (offset first m : Nat) :
    ∀ (a b : Nat) (memory : Memory) (i : Nat),
      Contract.wotsChains π calldata adrs digits offset first m (a+b) memory i =
        let next := Contract.wotsChains π calldata adrs digits offset first m a memory i
        Contract.wotsChains π calldata adrs digits offset first m b next.1 next.2
  | 0, _, _, _ => by simp only [Nat.zero_add, Contract.wotsChains]
  | a+1, b, memory, i => by
    rw [show a+1+b=(a+b)+1 by omega]
    by_cases active : i<64
    · simp only [Contract.wotsChains, active, ↓reduceIte]
      exact wotsChains_add adrs digits offset first m a b _ (i+1)
    · cases b <;> simp [Contract.wotsChains, active]

private theorem wotsChains_index (adrs digits : Word) (offset first m : Nat) :
    ∀ (fuel : Nat) (memory : Memory) (i : Nat), i+fuel≤64 →
      (Contract.wotsChains π calldata adrs digits offset first m fuel memory i).2=i+fuel
  | 0, _, _, _ => rfl
  | fuel+1, memory, i, fit => by
    have active : i<64 := by omega
    simp only [Contract.wotsChains, active, ↓reduceIte]
    rw [wotsChains_index adrs digits offset first m fuel _ (i+1) (by omega)]
    omega

def wotsStrideGroups (stride m limit : Nat) :
    Nat → Memory → Nat → Nat → Word → Word → Memory
  | 0, memory, _, _, _, _ => memory
  | groups+1, memory, out, offset, chain, cursor =>
    if out<limit then
      let memory := wotsGroup π calldata m out offset chain cursor stride 0 memory
      wotsStrideGroups stride m limit groups memory (out+16*stride) (offset+16*stride)
        (chain+chainWord stride) (cursor<<<(2*stride))
    else memory

/-- Groups of a power-of-two size preserve the chain traversal. -/
theorem wotsStrideGroups_eq (adrs digits : Word) (bits first offset m : Nat)
    (hbits : bits≤6) (clear : adrs.toNat%2^64=0) :
    ∀ (groups i : Nat) (memory : Memory), i%2^bits=0 → i+2^bits*groups=64 →
      wotsStrideGroups π calldata (2^bits) m (first+48+1024) groups memory
        (first+48+16*i) (offset+16*i) (adrs+chainWord i) (digits<<<(128+2*i)) =
      (Contract.wotsChains π calldata adrs digits offset first m (2^bits*groups) memory i).1
  | 0, _, _, _, _ => rfl
  | groups+1, i, memory, aligned, fit => by
    have together : i+2^bits+2^bits*groups=64 := by rw [Nat.mul_succ] at fit; omega
    have pos : 0<2^bits := Nat.two_pow_pos _
    have outBound : first+48+16*i<first+48+1024 := by omega
    simp only [wotsStrideGroups, outBound, ↓reduceIte]
    have inner := wotsGroup_eq π calldata adrs digits bits i first offset m hbits clear aligned
      (2^bits) 0 memory (by omega) (by omega)
    simp only [Nat.add_zero] at inner
    rw [inner, groupShift, groupChainAdvance, (groupOffsets (first+48) offset i (2^bits)).1,
      (groupOffsets (first+48) offset i (2^bits)).2]
    rw [show 2^bits*(groups+1)=2^bits+2^bits*groups by rw [Nat.mul_succ, Nat.add_comm],
      wotsChains_add]
    dsimp only
    rw [wotsChains_index π calldata adrs digits offset first m (2^bits) memory i (by omega)]
    exact wotsStrideGroups_eq adrs digits bits first offset m hbits clear groups (i+2^bits) _
      (by simp [aligned]) together

end LeanSphincsVerifier.V2Cursor

namespace LeanSphincsVerifier.V2Cursor

/-- The four emitted lanes use the explicit output and calldata cursors, the aligned chain field
and the radix-4 digit selected by the local shift. -/
theorem emittedWotsLane_eq (adrs digits : Word) (first offset i j : Nat)
    (clear : adrs.toNat%2^64=0) (aligned : i%4=0) (member : j<4) (bound : i+j<64) :
    let out := first+16*i
    let inCursor := offset+16*i
    let groupAddress := adrs+chainWord i
    let cursor := digits<<<(128+2*i)
    out+16*j=first+16*(i+j) ∧
    inCursor+16*j=offset+16*(i+j) ∧
    groupAddress ||| chainWord j=adrs ||| chainWord (i+j) ∧
    (if j=0 then cursor>>>254 else ((cursor >>> (254-2*j)) &&& 3))=
      ((digits >>> (126-2*(i+j))) &&& 3) := by
  dsimp only
  exact ⟨(groupOffsets first offset i j).1, (groupOffsets first offset i j).2,
    groupChain_eq adrs 2 i j (by decide) clear aligned member bound,
    emittedDigit_eq digits i j bound⟩

open LeanVM.Semantics (KeccakState)

theorem wotsFourLeaf_eq (π : KeccakState → KeccakState) (calldata : List UInt8)
    (seed adrs digits : Word) (offset ends : Nat) (memory : Memory)
    (seedShape : seed &&& (BitVec.allOnes 256 >>> 128)=0) (clear : adrs.toNat%2^64=0) :
    let m := ends+1088
    let filled := wotsStrideGroups π calldata 4 m (ends+48+1024) 16
      (memory.store m seed) (ends+48) offset adrs (digits<<<128)
    keccak π (((filled.store ends seed).store (ends+16) (adrs ||| Contract.WOTS_PK)).read ends 1072) =
      Contract.wotsLeaf π calldata seed adrs digits offset := by
  have group := wotsStrideGroups_eq π calldata adrs digits 2 ends offset (ends+1088)
    (by decide) clear 16 0 (memory.store (ends+1088) seed) (by decide) (by decide)
  have start : adrs+chainWord 0=adrs := by
    change adrs+(0 : Word)=adrs
    exact BitVec.add_zero _
  rw [start] at group
  change wotsStrideGroups π calldata 4 (ends+1088) (ends+48+1024) 16
      (memory.store (ends+1088) seed) (ends+48) offset adrs (digits<<<128) =
    (Contract.wotsChains π calldata adrs digits offset ends (ends+1088) 64
      (memory.store (ends+1088) seed) 0).1 at group
  dsimp only
  rw [group, show 1072=48+16*64 by decide, Memory.read_add,
    read_store_adrs (Memory.read_store_self _ _ _ (by omega)),
    Memory.read_store_of_ge _ _ (by omega), Memory.read_store_of_ge _ _ (by omega),
    wotsChains_read π calldata adrs digits offset ends (ends+1088) seed.head (by omega) 64 _ 0 rfl
      (Memory.read_store_self _ _ _ (by omega)) (by simp [Memory.read]),
    LeanSphincsVerifier.wotsLeaf_eq π calldata seedShape]
  simp [Contract.chains, List.flatMap_map, Word.head]

end LeanSphincsVerifier.V2Cursor
