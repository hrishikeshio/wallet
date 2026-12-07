# `DelegationVerifier`

Stateless grant-proof verification helper for the verifier-bound ERC-8395 draft (EIP-712 domain `"ERC-8128 Delegation"`, version `"1"`, chain-bound). It verifies grant signatures only—it does not register grants or authorize HTTP requests.

## Entry Points

- **`hashGrant` & `proofMessage`:** Compute the EIP-712 digest and exact 66-byte input `B` (`0x1901 ‖ domainSeparator ‖ hashGrantStruct`) signed by registered HTTP signature algorithms.
- **`verifyEthereumGrant(grant, issuer, signature, eoaOnly)`:** Checks canonical CAIP-10 `eip155:<chainId>:<issuer>` binding and verifies strict 65-byte low-`s` ECDSA, ERC-1271, or ERC-6492.
  - `eoaOnly` comes from the *parent* grant's profile (not `grant.delegateProfile`); root issuers use `false`.
  - ERC-6492 deployment simulation runs inside an always-reverting self-call (`simulateCounterfactual` / `checkCounterfactual`, both rejecting non-self callers via `OnlySelf`), even inside a transaction—a factory cannot persist state or forge `ProofResult`.
- **`verifyP256Grant(grant, x, y, signature)`:** Binds `(x, y)` to the issuer's RFC-9278 JWK thumbprint and verifies `SHA-256(B)` (accepting high-`s` per the registered profile) using the RIP-7212 precompile or Solady's P-256 fallback.
  - On chains lacking both, returns `false`; operators must provision P-256 support or verify off-chain, and callers must report `grant_verification_unavailable` (never `bad_grant_signature`).
  - Ed25519 and other registered algorithms are not implemented here.

## Caller Responsibilities

A valid proof is not an authorization decision. Callers must separately check:

- Field canonicality, grant ancestry, and attenuation;
- Issuer profile selection and validity windows;
- Revocation / epoch state, HTTP signature / replay rules, and service scope policy.

## Deployment & Tests

- **Deploy:** `script/DeployDelegationVerifier.s.sol` (no constructor args, storage, or immutables; identical CREATE2 address across chains, build settings pinned in `foundry.toml`).
- **Pinning:** `test/DelegationVerifier/DelegationVerifier.t.sol` pins the creation hash, runtime hash, and cross-chain CREATE2 address. Any bytecode change requires regenerating SDK domain addresses, runtime pins, local seed checks, descriptors, and grant/signature vectors together.
- **Run tests:** `forge test --match-path test/DelegationVerifier/DelegationVerifier.t.sol`
