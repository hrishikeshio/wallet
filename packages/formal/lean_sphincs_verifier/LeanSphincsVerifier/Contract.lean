import LeanSphincsVerifier.Evm

/-!
# The contract

`LeanSphincsVerifier.sol` (the wallet contracts' `src/verifiers/`, its runtime bytecode the one
`CONTRACT` names), function by function: each
definition is the function of the same name, its Solidity as solc compiles it and its assembly as the
EVM runs it (`Evm.lean`). Its constants and every shift, mask and offset are the source's.

What this transcription decides, and why it keeps the contract's meaning:

* Calldata offsets are numbers. The contract adds to them without overflow checks, but they stay
  below the calldata's size, far from `2^256`.
* An assembly function writes, from its scratch address, every byte it hashes before it hashes it,
  so its answer depends on neither the memory it finds nor that address (each function's lemma in
  `Proofs/` holds for any); here each is given zero memory and address `0`. The scratch space sits
  above the free memory pointer, which `_list` moved past the lists it allocated, so a list is never
  written in between its `_put`s: `hashList` puts every value, then hashes.
* `_wotsLeaf` writes its list and its scratch space in one loop, so it is given both: zero memory,
  its list at `0` and its scratch space where `_list` leaves the free memory pointer, past the list
  (`wotsLeaf_eq` shows the two stay apart).
* A loop runs over a fuel that its bound covers: a chain's at most three steps, `_wotsLeaf`'s 64
  chains, `_climb`'s `height` levels.
-/

namespace LeanSphincsVerifier.Contract

open LeanVM.Semantics (KeccakState)

def signatureLength : Nat := 7740
def forsTrees : Nat := 24
def forsHeight : Nat := 10
def chains : Nat := 64
def targetSum : Nat := 128

def WOTS_PK : Word := 1 <<< 96
def TREE : Word := 2 <<< 96
def FORS_TREE : Word := 3 <<< 96
def FORS_ROOTS : Word := 4 <<< 96
def WOTS_ENC : Word := 7 <<< 96

def EVEN_DIGITS : Word := 0x33333333333333333333333333333333
def EVEN_NIBBLES : Word := 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f

/-- `IERC7913SignatureVerifier.verify.selector`. -/
def magic : BitVec 32 := 0x024ad318

/-- What `verify` answers to anything it refuses. -/
def refused : BitVec 32 := 0xffffffff

/-- Memory no function has written yet. -/
def blank : Memory := fun _ => 0

variable (π : KeccakState → KeccakState) (calldata : List UInt8)

/-- `_f`: `F` of the 16 bytes at `offset`. -/
def f (seed adrs : Word) (offset : Nat) (memory : Memory) (m : Nat) : Word :=
  let memory := memory.store m seed
  let memory := memory.store (m + 16) adrs
  let memory := memory.store (m + 48) (calldataload calldata offset)
  keccak π (memory.read m 64)

/-- `_wotsLeaf`'s inner loop: a chain's step from position `step` while it is below 3; the memory
it leaves and the chain's value. -/
def chainSteps (adrs : Word) (m : Nat) : Nat → Memory → Word → Word → Memory × Word
  | 0, memory, _, value => (memory, value)
  | fuel + 1, memory, step, value =>
      if step < 3 then
        let memory := memory.store (m + 16) (adrs ||| step)
        let memory := memory.store (m + 48) value
        chainSteps adrs m fuel memory (step + 1) (keccak π (memory.read m 64))
      else (memory, value)

/-- `_wotsLeaf`'s loop: chain `i`, from its digit's position to its end, its end put in the list
at `ends`; the memory it leaves and the chain it stops at. (A pair, as a definition whose value is
a memory compiles to one that runs again at every byte read.) -/
def wotsChains (adrs digits : Word) (offset ends m : Nat) : Nat → Memory → Nat → Memory × Nat
  | 0, memory, i => (memory, i)
  | fuel + 1, memory, i =>
      if i < 64 then
        let ended := chainSteps π (adrs ||| (BitVec.ofNat 256 i <<< 32)) m 3 memory
          ((digits >>> (126 - 2 * i)) &&& 3) (calldataload calldata (offset + 16 * i))
        wotsChains adrs digits offset ends m fuel (ended.1.store (ends + 48 + 16 * i) ended.2)
          (i + 1)
      else (memory, i)

/-- `_climb`'s loop: level `z` while `z ≤ height`. -/
def climbLevels (adrs height : Word) (m : Nat) :
    Nat → Memory → Word → Word → Nat → Word → Word
  | 0, _, _, _, _, root => root
  | fuel + 1, memory, z, index, offset, root =>
      if z ≤ height then
        let right := index &&& 1
        let index := index >>> 1
        let memory := memory.store (m + 16) (adrs ||| ((z <<< 32) ||| index))
        let memory :=
          if right = 0 then
            (memory.store (m + 48) root).store (m + 64) (calldataload calldata offset)
          else
            (memory.store (m + 48) (calldataload calldata offset)).store (m + 64) root
        climbLevels adrs height m fuel memory (z + 1) index (offset + 16)
          (keccak π (memory.read m 80))
      else root

/-- `_climb`: from `node`, number `index` at height 0, up `height` levels of the path at
`offset`. -/
def climb (seed adrs node index height : Word) (offset : Nat) (memory : Memory) (m : Nat) :
    Word :=
  climbLevels π calldata adrs height m height.toNat (memory.store m seed) 1 index offset node

/-- `_encoding`: the 64 two-bit digits a one-time key signs for `message`, the counter at
`offset`. -/
def encoding (seed adrs message : Word) (offset : Nat) (memory : Memory) (m : Nat) : Word :=
  let memory := memory.store m seed
  let memory := memory.store (m + 16) adrs
  let memory := memory.store (m + 48) message
  let memory := memory.store (m + 64) (calldataload calldata offset)
  keccak π (memory.read m 68) >>> 128

/-- `_put` of each value of a list allocated at `list`, in ascending order. -/
def putAll (list : Nat) (memory : Memory) (values : List Word) : Memory :=
  values.zipIdx.foldl (fun memory entry => memory.store (list + 48 + 16 * entry.2) entry.1) memory

/-- `_hashList` of the `count` hashes put in the list at `list`. -/
def hashListAt (seed adrs : Word) (list count : Nat) (memory : Memory) : Word :=
  let memory := memory.store list (seed ||| (adrs >>> 128))
  let memory := memory.store (list + 32) ((adrs <<< 128) ||| (memory.load (list + 48) >>> 128))
  keccak π (memory.read list (48 + 16 * count))

/-- `_hashList`, after a `_put` of each of `values`. -/
def hashList (seed adrs : Word) (list : Nat) (values : List Word) (memory : Memory) : Word :=
  hashListAt π seed adrs list values.length (putAll list memory values)

/-- `_wotsLeaf`: the leaf of a one-time key whose chain values at `offset` sign `digits`. `_list`
allocates its list at `0` and leaves the free memory pointer, its scratch space, `96 + 16 * 64`
bytes on. -/
def wotsLeaf (seed adrs digits : Word) (offset : Nat) : Word :=
  let m := 96 + 16 * chains
  hashListAt π seed (adrs ||| WOTS_PK) 0 chains
    (wotsChains π calldata adrs digits offset 0 m chains (blank.store m seed) 0).1

/-- `_layer`: whether the counter at `offset` encodes `signed`, and the root of the tree the
layer's signature leads to. `treePrefix` holds the layer and the tree. -/
def layer (seed treePrefix leaf height signed : Word) (offset : Nat) : Bool × Word :=
  let adrs := treePrefix ||| (leaf <<< 64)
  let digits := encoding π calldata seed (adrs ||| WOTS_ENC) signed offset blank 0
  let pairs := (digits &&& EVEN_DIGITS) + ((digits >>> 2) &&& EVEN_DIGITS)
  let sums := (pairs + (pairs >>> 4)) &&& EVEN_NIBBLES
  if sums % 255 ≠ BitVec.ofNat 256 targetSum then (false, 0)
  else
    let node := wotsLeaf π calldata seed adrs digits (offset + 4)
    (true, climb π calldata seed (treePrefix ||| TREE) node leaf height
      (offset + 4 + chains * 16) blank 0)

/-- `_forsKey`: `adrs` holds the instance's tree and key pair. -/
def forsKey (seed adrs digest : Word) (offset : Nat) : Word :=
  hashList π seed (adrs ||| FORS_ROOTS) 0
    ((List.range forsTrees).map fun k =>
      let index := (BitVec.ofNat 256 k <<< forsHeight) ||| ((digest >>> (246 - 10 * k)) &&& 0x3ff)
      let node := f π calldata seed (adrs ||| FORS_TREE ||| index) (offset + 176 * k) blank 0
      climb π calldata seed (adrs ||| FORS_TREE) node index (BitVec.ofNat 256 forsHeight)
        (offset + 176 * k + 16) blank 0)
    blank

/-- `_verify`, the signature the calldata's bytes from `offset`. -/
def verifyAt (publicKey message : Word) (offset : Nat) : Bool :=
  let seed := publicKey &&& (BitVec.allOnes 256 <<< 128)
  let randomizer := List.ofFn fun i : Fin 16 => calldata.getD (offset + i.val) 0
  let digestInput (call : BitVec 32) :=
    randomizer ++ publicKey.bytes ++ message.bytes ++ Sphincs.bigEndianBytes 4 call
  let low := keccak π (digestInput 0)
  let high := keccak π (digestInput 1)
  let tree := (((low &&& 0xffff) <<< 8) ||| (high >>> 248)) &&& 0x3ffff
  let leaf : Word := BitVec.ofNat 256 (high.bytes.getD 1 0).toNat
  let signed := forsKey π calldata seed ((tree <<< 128) ||| (leaf <<< 64)) low (offset + 16)
  match layer π calldata seed (tree <<< 128) leaf 8 signed (offset + 4240) with
  | (false, _) => false
  | (true, signed) =>
    match layer π calldata seed ((1 <<< 224) ||| ((tree >>> 8) <<< 128)) (tree &&& 0xff) 8
        signed (offset + 5396) with
    | (false, _) => false
    | (true, signed) =>
      match layer π calldata seed (2 <<< 224) (tree >>> 8) 10 signed (offset + 6552) with
      | (false, _) => false
      | (true, signed) => signed >>> 128 == (publicKey &&& (BitVec.allOnes 256 >>> 128))

/-- `verify(key, hash, signature)`, ERC-7913's answer, the signature the calldata's
`signatureLength` bytes from `signatureOffset`. -/
def verify (key : List UInt8) (hash : Word) (signatureOffset signatureLength : Nat) : BitVec 32 :=
  if key.length = 32 ∧ signatureLength = signatureLength' ∧
      verifyAt π calldata (Word.ofBytes key) hash signatureOffset = true then magic
  else refused
where signatureLength' := Contract.signatureLength

end LeanSphincsVerifier.Contract
