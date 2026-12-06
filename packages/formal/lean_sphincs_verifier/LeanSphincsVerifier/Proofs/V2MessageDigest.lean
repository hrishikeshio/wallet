import LeanSphincsVerifier.Proofs.Digest

namespace LeanSphincsVerifier.V2MessageDigest

open LeanVM.Semantics (KeccakState)

/-- The shared prefix and zero counter written by the four `MSTORE`s. -/
private def prepare (memory : Memory) (m : Nat) (randomizer key message : Word) : Memory :=
  (((memory.store m randomizer).store (m + 16) key).store (m + 48) message).store (m + 80) 0

/-- `MSTORE8` writes only the low byte at the specified address. -/
private def storeByte (memory : Memory) (address : Nat) (value : UInt8) : Memory :=
  fun i => if i = address then value else memory i

/-- Both `KECCAK256` calls read 84 bytes from the same scratch address. -/
def digest (π : KeccakState → KeccakState) (memory : Memory) (m : Nat)
    (calldata : List UInt8) (offset : Nat) (key message : Word) : Word × Word :=
  let low := prepare memory m (calldataload calldata offset) key message
  let high := storeByte low (m + 83) 1
  (keccak π (low.read m 84), keccak π (high.read m 84))

private theorem readPrefix (memory : Memory) (m : Nat) (r k msg : Word) :
    (prepare memory m r k msg).read m 80 = r.head ++ k.bytes ++ msg.bytes := by
  unfold prepare
  rw [Memory.read_store_of_le _ _ (Nat.le_refl _), show 80 = 48 + 32 by decide,
    Memory.read_add, Memory.read_store_of_le _ _ (Nat.le_refl _), Memory.read_store_word]
  rw [read_store_adrs (seedHead := r.head) (Memory.read_store_self _ _ _ (by decide))]

private theorem firstBytes (calldata : List UInt8) (offset : Nat) :
    (calldataload calldata offset).head = (List.ofFn fun i : Fin 16 => calldata.getD (offset + i.val) 0) := by
  rw [Word.head, calldataload_bytes]
  apply List.ext_getElem (by simp)
  intro i hi hj
  simp only [List.getElem_take, List.getElem_ofFn]

private theorem beforeByte (memory : Memory) (m n : Nat) (v : UInt8) :
    (storeByte memory (m + n) v).read m n = memory.read m n := by
  unfold Memory.read
  congr 1
  funext i
  have h := i.isLt
  simp only [storeByte, ite_eq_right (show m + i.val ≠ m + n by omega)]

private theorem lastByte (memory : Memory) (a : Nat) (v : UInt8) :
    (storeByte memory a v).read a 1 = [v] := by
  simp [Memory.read, List.ofFn_succ, storeByte]

/-- For every scratch address, initial memory and calldata offset, the two
    hashes match the inputs used by `Contract.verifyAt` for counters 0 and 1. -/
theorem digest_eq (π : KeccakState → KeccakState) (memory : Memory) (m : Nat)
    (calldata : List UInt8) (offset : Nat) (key message : Word) :
    let randomizer := List.ofFn fun i : Fin 16 => calldata.getD (offset + i.val) 0
    let input := randomizer ++ key.bytes ++ message.bytes
    digest π memory m calldata offset key message =
      (keccak π (input ++ Sphincs.bigEndianBytes 4 0), keccak π (input ++ Sphincs.bigEndianBytes 4 1)) := by
  let r := calldataload calldata offset
  let mem := prepare memory m r key message
  have bytes (n : Nat) (hn : n ≤ 32) : mem.read (m + 80) n = (0 : Word).bytes.take n :=
    Memory.read_store_self _ _ _ hn
  have start : mem.read m 80 = (List.ofFn fun i : Fin 16 => calldata.getD (offset + i.val) 0) ++ key.bytes ++ message.bytes :=
    (readPrefix memory m r key message).trans (by dsimp only [r]; rw [firstBytes])
  dsimp only
  change (keccak π (mem.read m 84), keccak π ((storeByte mem (m + 83) 1).read m 84)) = _
  apply Prod.ext
  · change keccak π (mem.read m 84) = _
    rw [show 84 = 80 + 4 by decide, Memory.read_add, start, bytes 4 (by decide)]
    rfl
  · change keccak π ((storeByte mem (m + 83) 1).read m 84) = _
    rw [show 84 = 83 + 1 by decide, Memory.read_add, beforeByte, lastByte,
      show 83 = 80 + 3 by decide, Memory.read_add, start, bytes 3 (by decide), List.append_assoc]
    rfl

end LeanSphincsVerifier.V2MessageDigest
