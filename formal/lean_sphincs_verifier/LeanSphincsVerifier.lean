import LeanSphincsVerifier.Contract
import LeanSphincsVerifier.Bytes
import LeanSphincsVerifier.Proofs.Words
import LeanSphincsVerifier.Proofs.Bytes
import LeanSphincsVerifier.Proofs.Assembly
import LeanSphincsVerifier.Proofs.Numbers
import LeanSphincsVerifier.Proofs.DigitSum
import LeanSphincsVerifier.Proofs.Paths
import LeanSphincsVerifier.Proofs.Digest
import LeanSphincsVerifier.Proofs.V2MessageDigest
import LeanSphincsVerifier.Proofs.Layer
import LeanSphincsVerifier.Proofs.V2
import LeanSphincsVerifier.Proofs.V2Generated
import LeanSphincsVerifier.Proofs.V2MerkleCopy
import LeanSphincsVerifier.Proofs.V2WotsFour
import LeanSphincsVerifier.Proofs.Fors
import LeanSphincsVerifier.Proofs.V2ForsCursor
import LeanSphincsVerifier.Proofs.Statement
import LeanSphincsVerifier.Proofs.Verify

/-!
# lean_sphincs_verifier

`LeanSphincsVerifier.sol` (`CONTRACT`), modelled function by function (`Contract.lean`), is
leanSPHINCS's verification as leanVM's statement defines it:

- `verify_eq_verify`: over any permutation `π`, the contract answers ERC-7913's magic value exactly
  when the key is 32 bytes, the signature 7740 and `Verification.verify` accepts them, read as
  `Bytes.lean` reads them, and refuses everything else;
- `verify_eq_verifyWithKeccak`: the same over Keccak-f[1600];
- `signatureOfBytes_signatureToBytes`, `signatureToBytes_signatureOfBytes`,
  `publicKeyOfBytes_toBytes`, `toBytes_publicKeyOfBytes`, `messageOfWord_injective`: those
  readings are the scheme's byte layout, inverted, so every 7740-byte string is one signature.

Their axioms, pinned: Lean's three standard axioms at most. What the theorems rest on beyond
Lean's logic is `LIMITATIONS.md`.
-/

/--
info: 'LeanSphincsVerifier.verify_eq_verify' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.verify_eq_verify

/--
info: 'LeanSphincsVerifier.verify_eq_verifyWithKeccak' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.verify_eq_verifyWithKeccak

/--
info: 'LeanSphincsVerifier.signatureOfBytes_signatureToBytes' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.signatureOfBytes_signatureToBytes

/--
info: 'LeanSphincsVerifier.signatureToBytes_signatureOfBytes' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.signatureToBytes_signatureOfBytes

/--
info: 'LeanSphincsVerifier.publicKeyOfBytes_toBytes' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.publicKeyOfBytes_toBytes

/--
info: 'LeanSphincsVerifier.toBytes_publicKeyOfBytes' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.toBytes_publicKeyOfBytes

/--
info: 'LeanSphincsVerifier.messageOfWord_injective' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.messageOfWord_injective

/--
info: 'LeanSphincsVerifier.V2.wotsLeaf_eq' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.V2.wotsLeaf_eq

/--
info: 'LeanSphincsVerifier.V2.climb_eq' depends on axioms: [propext, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.V2.climb_eq

/--
info: 'LeanSphincsVerifier.V2Generated.wotsLeaf_eq' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.V2Generated.wotsLeaf_eq

/--
info: 'LeanSphincsVerifier.V2Generated.climb_eq' depends on axioms: [propext, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.V2Generated.climb_eq

/--
info: 'LeanSphincsVerifier.V2Cursor.emittedClimb_eq' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.V2Cursor.emittedClimb_eq

/--
info: 'LeanSphincsVerifier.V2Cursor.wotsFourLeaf_eq' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.V2Cursor.wotsFourLeaf_eq

/--
info: 'LeanSphincsVerifier.ForsCursor.forsKey_digest' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.ForsCursor.forsKey_digest

/--
info: 'LeanSphincsVerifier.V2MessageDigest.digest_eq' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms LeanSphincsVerifier.V2MessageDigest.digest_eq
