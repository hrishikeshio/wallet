import Lean.Data.Json
import LeanSphincsVerifier.Contract
import LeanSphincsVerifier.Bytes

/-!
# The vectors against the model and the statement

`vectors FILE…` reads each file's cases (`publicKey`, `message`, `signature`, and `valid`, or valid
when absent) and asks both the contract's model, over Keccak-f[1600] compiled, and the statement's
`verifyWithKeccak`, on the bytes read as `Bytes.lean` reads them. The signature sits in calldata
between other bytes, so the model's reads past its end read them. Each case prints `ok` or
`MISMATCH`; the exit code is the number of mismatches.
-/

open LeanSphincsVerifier Lean

def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

partial def hexBytes (s : String) : Option (List UInt8) :=
  let rec go : List Char → Option (List UInt8)
    | [] => some []
    | a :: b :: rest => do
        let hi ← hexDigit a
        let lo ← hexDigit b
        return (UInt8.ofNat (16 * hi + lo)) :: (← go rest)
    | [_] => none
  go (if s.startsWith "0x" then (s.drop 2).toString else s).toList

def field (case : Json) (name : String) : Except String (List UInt8) := do
  let text ← case.getObjValAs? String name
  match hexBytes text with
  | some bytes => pure bytes
  | none => throw s!"{name} is not hex"

/-- Bytes around the signature in calldata, which a read past its end meets. -/
def before : List UInt8 := List.replicate 68 0xab
def after : List UInt8 := List.replicate 36 0xcd

def checkCase (label : String) (case : Json) : Except String Bool := do
  let key ← field case "publicKey"
  let message ← field case "message"
  let signature ← field case "signature"
  let expected := (case.getObjValAs? Bool "valid").toOption.getD true
  let hash := Word.ofBytes message
  let model := Contract.verify LeanVM.Semantics.keccakF1600 (before ++ signature ++ after) key hash
    before.length signature.length == Contract.magic
  let statement := key.length == 32 && signature.length == 7740 &&
    Sphincs.verifyWithKeccak (publicKeyOfBytes key) (messageOfWord hash) (signatureOfBytes signature)
  let ok := model == expected && statement == expected
  if !ok then
    throw s!"MISMATCH {label}: expected {expected}, model {model}, statement {statement}"
  pure ok

def main (files : List String) : IO UInt32 := do
  let mut mismatches : UInt32 := 0
  for file in files do
    let json ← IO.ofExcept (Json.parse (← IO.FS.readFile file))
    let cases ← IO.ofExcept (json.getObjValAs? (Array Json) "cases")
    for h : i in [0:cases.size] do
      let case := cases[i]
      let label := (case.getObjValAs? String "name").toOption.getD s!"{file} #{i}"
      match checkCase label case with
      | .ok _ => IO.println s!"ok {label}"
      | .error message =>
        IO.println message
        mismatches := mismatches + 1
  IO.println s!"{mismatches} mismatches"
  return mismatches
