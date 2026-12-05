# Verifiers

ERC-7913 verifiers of keys that have no address of their own. The weighted
modules call them through `IERC7913SignatureVerifier.verify`.

- `P256KeyVerifier`: P-256 keys, a passkey's and a browser's alike.
- `LeanSphincsVerifier`: leanSPHINCS keys, for any account or contract.
- `CompositeKeyVerifier`: composite keys, a threshold of member keys that must
  sign together, such as a device's passkey and its leanSPHINCS key. Members
  may be addresses, any ERC-7913 key or other composite keys. Its formats are in
  the package [README](../../README.md#key-verifiers).

## LeanSphincsVerifier

Verifies leanSPHINCS signatures on any EVM chain. It holds no state, has no
owner, reads nothing but its input and answers the same on every chain.

**Address:** `0x911A26244ad217f5992b6540c8171560f86c878b`, the same on every
chain. Where it is missing, anyone can deploy it there, signing with a Foundry
keystore (`cast wallet import <name> --interactive`) whose address is
`<address>`:

```sh
forge script script/DeployLeanSphincsVerifier.s.sol --rpc-url $RPC_URL --broadcast \
  --account <name> --sender <address>
```

The script deploys through the canonical CREATE2 deployer
(`0x4e59b44847b379578588920cA78FbF26c0B4956C`) with the salt
`keccak256("leansphincs.verifier")`. The build settings that make the address
are in `foundry.toml`: solc 0.8.36, the optimizer at 1,000,000 runs, EVM
version `osaka`, no metadata hash.

### The scheme

leanSPHINCS as `ethereum/EthLib`'s `EthLib/Cryptography/Sphincs` specifies it
at `c4474ed4`, the parameter set that EIP-8504 and EIP-8141 name.
`leanEthereum/leanVM` now keeps its specification
(`formal/Statement/LeanSphincs.lean`), its signer (`crates/lean_sphincs`) and
its test vectors.

- A public key is 32 bytes: `PK.seed(16) ‖ PK.root(16)`.
- A signature is 7,740 bytes, of a 32-byte message.
- The hash is Keccak-256.

Another parameter set is another contract, at another address. A key or
signature of another length is refused, not reverted on.

### Usage

From Solidity, through `LeanSphincs.sol`:

```solidity
import {LeanSphincs} from "./LeanSphincs.sol";

bool valid = LeanSphincs.verify(publicKey, hash, signature);
```

`verify` returns false where the verifier isn't deployed. Directly, as ERC-7913:

```solidity
bytes4 answer = IERC7913SignatureVerifier(0x911A26244ad217f5992b6540c8171560f86c878b)
    .verify(abi.encodePacked(publicKey), hash, signature);
bool valid = answer == IERC7913SignatureVerifier.verify.selector;
```

An account that takes ERC-7913 signers names a key as the verifier's address
followed by the 32-byte public key.

A verification costs about 140,000 gas.

### Opt-in verifier with specialized WOTS and Merkle loops

`LeanSphincsVerifierV2` accepts the same public keys, messages and 7,740-byte signatures through ERC-7913. It writes the 16-byte randomizer, 32-byte public key and 32-byte message once. For the second digest hash it changes only the final byte of the four-byte counter. It reads each of the 24 FORS openings in order, takes the next ten digest bits and writes one root every 16 bytes. It processes four WOTS chains per iteration. At each Merkle level, the path bit selects which 16-byte slot holds the current node. The verifier copies the sibling from calldata into the other slot, then hashes the pair in order. The generated schedules cover heights 8 and 10. From this package, run `python3 script/generate-lean-sphincs-v2.py --check` to verify the checked-in Solidity against its generator.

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

`test/LeanSphincs/LeanSphincsVerifier.t.sol` runs:

- EthLib's 24 verification vectors (`test/fixtures/leanSphincs.json`);
- 32 signatures of leanVM's own signer (`test/fixtures/leanSphincsRandom.json`);
- a bit flipped anywhere in a signature, and every other length of key or
  signature.
