# Key Verifiers

Stateless, ownerless ERC-7913 verifiers (`IERC7913SignatureVerifier.verify`, returning `0x024ad318` on valid signatures and `0xffffffff` otherwise) for keys without an Ethereum address. Malformed inputs are refused without reverting.

| Verifier | Key format | Signature format | Reference |
| --- | --- | --- | --- |
| **`P256KeyVerifier`** | `x(32) ‖ y(32)` | 64 B WebCrypto (`r ‖ s`) or WebAuthn passkey with UV | [Contracts README](../../README.md#key-verifiers) |
| **`LeanSphincsVerifier`** | `PK.seed(16) ‖ PK.root(16)` (32 B) | 7,740 B over 32 B hash (~140,000 gas) | [Below](#leansphincsverifier) |
| **`CompositeKeyVerifier`** | `threshold(1) ‖ count(1) ‖ members ‖ salt` | `threshold` indexed member signatures (nestable) | [Contracts README](../../README.md#key-verifiers) |

## `LeanSphincsVerifier`

> [!NOTE]
> Reference verifier for leanSPHINCS's **testnet variant**. leanSPHINCS is not final; once the final scheme lands, a new verifier contract will replace this one.

Stateless, chain-agnostic verifier of leanSPHINCS signatures on any EVM chain. Formally proved equivalent to leanVM's Lean 4 specification (`packages/formal/lean_sphincs_verifier`).

| Property | Value |
| --- | --- |
| **Address** | `0x911A26244ad217f5992b6540c8171560f86c878b` (same on every chain) |
| **Deployment** | `script/DeployLeanSphincsVerifier.s.sol` via canonical CREATE2 (`0x4e59b44847b379578588920cA78FbF26c0B4956C`), salt `keccak256("leansphincs.verifier")` |
| **Build settings** | `foundry.toml`: solc `0.8.36`, optimizer `1,000,000` runs, EVM `osaka`, `bytecode_hash = "none"` |
| **Scheme** | `ethereum/EthLib` `EthLib/Cryptography/Sphincs` at `c4474ed4` (named by EIP-8504 & EIP-8141); spec, signer, and vectors maintained in `leanEthereum/leanVM` (`formal/Statement/LeanSphincs.lean`, `crates/lean_sphincs`) |
| **Parameters** | 32 B public key (`PK.seed(16) ‖ PK.root(16)`), 7,740 B signature over 32 B message, Keccak-256 hash (~140,000 gas/verification) |

Another parameter set requires a separate contract at a new address. Any key length ≠ 32 or signature length ≠ 7,740 returns `0xffffffff`.

### Usage

Via `LeanSphincs.sol` (returns `false` if the verifier is not deployed on the chain):

```solidity
import {LeanSphincs} from "./LeanSphincs.sol";

bool valid = LeanSphincs.verify(publicKey, hash, signature);
```

Directly via ERC-7913 (ERC-7913 accounts encode a key as `verifierAddress(20) ‖ publicKey(32)`):

```solidity
bytes4 answer = IERC7913SignatureVerifier(0x911A26244ad217f5992b6540c8171560f86c878b)
    .verify(abi.encodePacked(publicKey), hash, signature);
bool valid = answer == IERC7913SignatureVerifier.verify.selector;
```

### Opt-in verifier with specialized WOTS and Merkle loops

`LeanSphincsVerifierV2` implements the same leanSPHINCS testnet variant and accepts the same public keys, messages and 7,740-byte signatures through ERC-7913. It writes the 16-byte randomizer, 32-byte public key and 32-byte message once. For the second digest hash it changes only the final byte of the four-byte counter. It reads each of the 24 FORS openings in order, takes the next ten digest bits and writes one root every 16 bytes. It processes four WOTS chains per iteration. At each Merkle level, the path bit selects which 16-byte slot holds the current node. The verifier copies the sibling from calldata into the other slot, then hashes the pair in order. The generated schedules cover heights 8 and 10. From this package, run `python3 script/generate-lean-sphincs-v2.py --check` to verify the checked-in Solidity against its generator.

| Local Osaka measurement (gas, except runtime bytes) | Original | Paired V2 at `fa62164` | Generated V2 |
| --- | ---: | ---: | ---: |
| Runtime bytes | 1,902 | 2,046 | 2,453 |
| Direct deployment transaction | 461,338 | 492,331 | 580,758 |
| Known valid verifier execution | 137,030 | 119,957 | 95,703 |
| Known valid standalone receipt | 333,950 | 333,950 | 333,950 |
| EntryPoint 0.9 receipt, leanSPHINCS-only owner | 381,809 | 364,786 | 341,350 |
| EntryPoint 0.9 receipt, existing passkey and PQ account | 417,914 | 400,937 | 376,643 |
| EntryPoint 0.9 receipt, creation with passkey and PQ | 663,533 | 646,474 | 622,090 |

All 35 valid standalone transactions reached the EIP-7623 calldata floor. The V2 leanSPHINCS-only wallet operation also reached its floor of 341,350 gas. Each EntryPoint comparison used byte-identical `handleOps` calldata and emitted a successful `UserOperationEvent`. The table reports receipt `gasUsed`. The replay also records the event's `actualGasUsed` reimbursement figure. Three operations in any of the measured wallet scenarios recover the extra 119,420 gas to deploy V2 over the original. These measurements use Solidity 0.8.36, Foundry 1.9.0, Osaka and this package's optimizer settings. Direct deployment includes intrinsic transaction gas.

From the repository root, run `git worktree add --detach ../slice-paired fa621642ccef7ed1ac5d7c2d8dffac32c60a3654` to check out the paired baseline, which is an ancestor of this revision. In each worktree's `packages/contracts`, run `forge soldeer install` and `forge build --use 0.8.36`. Then run from this package.

```sh
python3 script/benchmark-lean-sphincs-v2.py \
    --forge "$(command -v forge)" --solc "$(command -v solc)" \
    --anvil "$(command -v anvil)" --cast "$(command -v cast)" \
    --paired /path/to/paired/out/LeanSphincsVerifierV2.sol/LeanSphincsVerifierV2.json \
    --output /tmp/lean-sphincs-v2-receipts.json
```

`DeployLeanSphincsVerifierV2.s.sol` computes the V2 address `0xB8618D2570aD8AD280a8Ed0Aa6b2453B18f15cE2` from its init code, the existing salt and the canonical CREATE2 factory. An ERC-7913 account can register that address followed by its 32-byte public key after confirming deployment on the intended chain. The existing `LeanSphincs` helper and wallet deployment profile select the original verifier.

### Tests

`test/LeanSphincs/LeanSphincsVerifier.t.sol` checks:

- All 24 EthLib verification vectors (`test/fixtures/leanSphincs.json`);
- 32 signatures generated by leanVM's signer (`test/fixtures/leanSphincsRandom.json`);
- Fuzzed single-bit flips anywhere in a signature and every invalid key/signature length.
