# DelegationVerifier

Stateless grant-proof helper for the verifier-bound ERC-8395 draft. It does not
register a grant or authorize an HTTP request. `hashGrant` and `proofMessage`
implement EIP-712; the latter returns the exact 66-byte B input used by registered
HTTP signature algorithms.

Every entry point takes the grant's signing chain ID: the chain its domain names
when the issuer signed on a chain other than its Revocation Account's, or 0 for
this chain. It selects only the domain separator. The issuer key ID, account
checks and ERC-6492 simulation always use `block.chainid`, so callers run the
helper on the Revocation Account's chain. `eip712Domain()` (EIP-5267) reports the
default domain, for `block.chainid`; a grant carrying another signing chain ID is
signed for the same domain with that chain ID.

`verifyEthereumGrant` checks canonical CAIP-10 issuer/chain binding and either
strict 65-byte low-s ECDSA, ERC-1271, or ERC-6492. `eoaOnly` comes from the parent
grant's profile, not the grant's `delegateProfile`; root issuers use universal
verification. ERC-6492 deployment/preparation is performed inside a reverting
self-call, including when invoked by a transaction. A factory cannot forge the
outer proof result. The two simulation entry points reject non-self callers.

`verifyP256Grant` commits the supplied public coordinates to the issuer's RFC-9278
thumbprint and verifies SHA-256(B), accepting the registered profile's high-s
signatures. It uses the chain's RIP-7212 precompile or the canonical Solady P-256
fallback. On a chain with neither, P-256 proofs return false; the deployment
operator must provision that dependency or use offchain verification, and a
caller must report that case as `grant_verification_unavailable`, never as
`bad_grant_signature`. Ed25519
and other registered algorithms are not implemented by this helper.

Every caller must separately validate field canonicality, grant ancestry and
attenuation, issuer profile selection, validity windows, revocation/epoch state,
HTTP signature and replay requirements, and service permission policy. A valid
proof is not a complete authorization decision.

Deployment uses `script/DeployDelegationVerifier.s.sol`. Build settings are pinned
in `foundry.toml`; `test/DelegationVerifier/DelegationVerifier.t.sol` pins the
creation hash, runtime hash and cross-chain CREATE2 address. Changes to executable
code require coordinated regeneration of the SDK domain address, runtime pin,
local seed check, descriptors and all grant/signature vectors, even though the
draft does not require backward compatibility.

From the monorepo root, `bun --conditions=development
scripts/delegation-verifier.integration.ts` runs a real deployment and SDK proof
check on a disposable Anvil node. It does not touch the normal development node.
