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

`LeanSphincsVerifierV2` accepts the same public keys, messages and 7,740-byte signatures through the same ERC-7913 interface. It takes advantage of the fixed four-value WOTS alphabet to run exactly the remaining hash steps of each chain. Its Merkle loop processes two successive levels per iteration at the verifier's fixed heights of 8 and 10.

With Solidity 0.8.36 and this package's compiler settings, the known valid fixture costs **119,957 gas** in the V2 verifier call and **137,030 gas** in the original. Pairing the Merkle levels saves **5,586 gas** per verifier call on each of the 35 valid fixtures relative to the single-level V2 implementation. Across the 32 valid leanVM signer fixtures, V2 saves an average of **16,993 gas** per verifier call relative to the original. V2's runtime is 2,046 bytes. The EIP-7623 calldata floor determines the standalone transaction cost for all 35 valid fixtures. An ERC-4337 bundle has its own calldata and execution costs.

`DeployLeanSphincsVerifierV2.s.sol` computes the V2 address `0x19ed325bA37581455Efdf53108A5b65A2B87522D` from its own init code, the original salt and the canonical CREATE2 factory. An ERC-7913 account can explicitly register that address followed by its 32-byte public key after confirming deployment on the intended chain. The existing `LeanSphincs` helper and wallet deployment profile select the original verifier.

### Tests

`test/LeanSphincs/LeanSphincsVerifier.t.sol` runs:

- EthLib's 24 verification vectors (`test/fixtures/leanSphincs.json`);
- 32 signatures of leanVM's own signer (`test/fixtures/leanSphincsRandom.json`);
- a bit flipped anywhere in a signature, and every other length of key or
  signature.
