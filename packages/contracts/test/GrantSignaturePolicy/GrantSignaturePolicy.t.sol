// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DomainSignaturePolicy} from "../../src/policies/DomainSignaturePolicy.sol";
import {GrantSignaturePolicy, GrantLimits} from "../../src/policies/GrantSignaturePolicy.sol";
import {DelegationVerifier} from "../../src/verification/DelegationVerifier.sol";
import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";

/// @dev GrantSignaturePolicy called directly, with this contract standing in for the account (it
///      answers eip712Domain as Kernel does). The Kernel compositions are in
///      DomainSignaturePolicyKernel.t.sol.
contract GrantSignaturePolicyTest is WeightedOwnersFixture {
    bytes private constant GRANT_TYPE =
        "Delegation(string issuer,string delegate,AudienceScope[] audienceScopes,bytes32 id,uint64 epoch,uint64 validAfter,uint64 validUntil,uint32 maxRequestValiditySeconds,uint32 remainingDelegations,string delegateProfile,string[] requiredComponents,bytes32 parentGrantHash)AudienceScope(string audience,string[] scopes)";
    address private constant VERIFIER = 0x1414dC8A04a403aa24794e515d9b5F25ed83b44e;
    uint256 private constant FAILED = 1;

    GrantSignaturePolicy private policy;
    uint48 private expiry;

    function setUp() public {
        _deployKernelV4();
        _owners();
        vm.warp(1_800_000_000);
        expiry = uint48(block.timestamp + 7 days);
        vm.etch(VERIFIER, address(new DelegationVerifier()).code);
        policy = new GrantSignaturePolicy();
    }

    function eip712Domain()
        external
        view
        returns (bytes1, string memory, string memory, uint256, address, bytes32, uint256[] memory)
    {
        return (0x0f, "Kernel", "0.4.0", block.chainid, address(this), bytes32(0), new uint256[](0));
    }

    function testTypeHashesAndVerifierMatchDelegationVerifier() public view {
        assertEq(DelegationVerifier(VERIFIER).DELEGATION_TYPEHASH(), keccak256(GRANT_TYPE));
        assertEq(
            DelegationVerifier(VERIFIER).AUDIENCE_SCOPE_TYPEHASH(),
            keccak256("AudienceScope(string audience,string[] scopes)")
        );
        assertEq(address(policy.DELEGATION_VERIFIER()), VERIFIER);
    }

    /// @dev The policy accepts exactly the digest built from DelegationVerifier.hashGrantStruct, so its
    ///      rebuilt struct hash equals it; any one changed word, or the other replay mode, fails.
    function testFuzzRebuiltHashEqualsHashGrantStruct(uint256 seed, bool replayable) public {
        bytes32 id = bytes32(bytes4(uint32(seed)));
        policy.onInstall(
            bytes.concat(
                id,
                abi.encode(
                    type(uint48).max,
                    GrantLimits(true, new bytes32[](0), true, new bytes32[](0), 0, type(uint32).max, type(uint32).max)
                )
            )
        );
        DelegationVerifier.Delegation memory grant = _randomGrant(seed);
        (bytes32[11] memory fields, bytes32[] memory entries) = _grantWords(grant);
        (bytes32 nestedType, bytes32 digest) = _digest(DelegationVerifier(VERIFIER).hashGrantStruct(grant), replayable);
        bytes memory slot = abi.encode(nestedType, replayable, fields, entries);
        assertEq(policy.checkSignaturePolicy(id, address(0), digest, slot), uint256(type(uint48).max) << 160);

        assertEq(
            policy.checkSignaturePolicy(id, address(0), digest, abi.encode(nestedType, !replayable, fields, entries)),
            FAILED
        );
        uint256 k = uint256(keccak256(abi.encode(seed, "k"))) % 11;
        fields[k] = bytes32(uint256(fields[k]) ^ 1);
        assertEq(
            policy.checkSignaturePolicy(id, address(0), digest, abi.encode(nestedType, replayable, fields, entries)),
            FAILED
        );
    }

    function testMalformedEntryListsFail() public {
        bytes32 id = bytes32(bytes4(0xb2000000));
        _install(id, GrantLimits(false, _h("https://shop.example"), false, _h("base"), 1 days, 60, 0));
        bytes32[11] memory f = _baseFields();
        bytes32 shop = keccak256("https://shop.example");
        bytes32 base = keccak256("base");

        bytes32[] memory e = new bytes32[](1);
        e[0] = shop;
        assertEq(_check(id, f, e), FAILED); // an audience without a count
        e = new bytes32[](3);
        (e[0], e[1], e[2]) = (shop, bytes32(uint256(2)), base);
        assertEq(_check(id, f, e), FAILED); // a count past the end
        (e[0], e[1], e[2]) = (shop, bytes32(type(uint256).max), base);
        assertEq(_check(id, f, e), FAILED); // a count that would overflow
        e = new bytes32[](4);
        (e[0], e[1], e[2], e[3]) = (shop, bytes32(uint256(1)), base, shop);
        assertEq(_check(id, f, e), FAILED); // a dangling word
        assertEq(_check(id, f, new bytes32[](0)), FAILED); // no audience

        // An allowed audience with no scopes, and one with several allowed scopes, pass.
        e = new bytes32[](2);
        (e[0], e[1]) = (shop, bytes32(0));
        assertEq(_check(id, f, e), uint256(expiry) << 160);
        e = new bytes32[](4);
        (e[0], e[1], e[2], e[3]) = (shop, bytes32(uint256(2)), base, base);
        assertEq(_check(id, f, e), uint256(expiry) << 160);
    }

    /// @dev Each value is held to its EIP-712 type, as grant verifiers decode it, and a grant ends
    ///      after it starts, whatever the session bound.
    function testWordsOutsideTheirTypesFail() public {
        bytes32 id = bytes32(bytes4(0xb3000000));
        _install(id, GrantLimits(true, new bytes32[](0), true, new bytes32[](0), 0, 60, 0));
        bytes32[] memory entries = _entry("https://shop.example", "base");
        assertEq(_check(id, _baseFields(), entries), uint256(expiry) << 160);

        bytes32[11] memory f = _baseFields();
        f[3] = bytes32(uint256(1) << 64); // epoch
        assertEq(_check(id, f, entries), FAILED);
        f = _baseFields();
        f[4] = bytes32(type(uint256).max); // validAfter
        assertEq(_check(id, f, entries), FAILED);
        f = _baseFields();
        f[5] = f[4]; // validUntil == validAfter
        assertEq(_check(id, f, entries), FAILED);
        f = _baseFields();
        f[5] = bytes32(uint256(1) << 64 | uint256(f[5])); // validUntil past the permission
        assertEq(_check(id, f, entries), FAILED);
        f = _baseFields();
        f[6] = bytes32(uint256(1) << 32); // maxRequestValiditySeconds
        assertEq(_check(id, f, entries), FAILED);
        f = _baseFields();
        f[7] = bytes32(uint256(1) << 32); // remainingDelegations
        assertEq(_check(id, f, entries), FAILED);
    }

    /// @dev Grant verifiers refuse a zero request window, so a zero cap is refused at install.
    function testZeroRequestWindowIsRefusedAtInstall() public {
        vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
        _install(bytes32(bytes4(0xb4000000)), GrantLimits(true, new bytes32[](0), true, new bytes32[](0), 0, 0, 0));
    }

    /// @dev A flag and a list never both say which audiences or scopes pass, and a permission names at
    ///      least one audience.
    function testContradictoryOrEmptyLimitsAreRefusedAtInstall() public {
        bytes32 id = bytes32(bytes4(0xb7000000));
        GrantLimits[3] memory refused = [
            GrantLimits(true, _h("https://shop.example"), true, new bytes32[](0), 0, 60, 0),
            GrantLimits(false, new bytes32[](0), true, new bytes32[](0), 0, 60, 0),
            GrantLimits(true, new bytes32[](0), true, _h("base"), 0, 60, 0)
        ];
        for (uint256 i; i < refused.length; i++) {
            vm.expectRevert(DomainSignaturePolicy.InvalidConfiguration.selector);
            _install(id, refused[i]);
        }
    }

    /// @dev Without anyScope, an empty scope list allows no scope: sign-in only, as an empty scope list
    ///      means in a grant.
    function testAnEmptyScopeListMeansSignInOnly() public {
        bytes32 id = bytes32(bytes4(0xb8000000));
        _install(id, GrantLimits(true, new bytes32[](0), false, new bytes32[](0), 0, 60, 0));
        bytes32[] memory signInOnly = new bytes32[](2);
        (signInOnly[0], signInOnly[1]) = (keccak256("https://shop.example"), bytes32(0));
        assertEq(_check(id, _baseFields(), signInOnly), uint256(expiry) << 160);
        assertEq(_check(id, _baseFields(), _entry("https://shop.example", "base")), FAILED);
        assertEq(_check(id, _baseFields(), _entry("https://shop.example", "*")), FAILED);
    }

    /// @dev A slot that isn't the canonical encoding fails like a wrong signature, without reverting.
    function testMalformedSlotsSoftFail() public {
        bytes32 id = bytes32(bytes4(0xb5000000));
        _install(id, GrantLimits(true, new bytes32[](0), true, new bytes32[](0), 0, 60, 0));
        bytes32[] memory entries = _entry("https://shop.example", "base");
        bytes memory good = abi.encode(bytes32(0), false, _baseFields(), entries);
        bytes[6] memory slots;
        slots[0] = "";
        slots[1] = new bytes(128);
        slots[2] = abi.encode(bytes32(0), uint256(2), _baseFields(), entries); // bool word 2
        slots[3] = abi.encodePacked(good, bytes32(0)); // a trailing word
        slots[4] = _withWord(good, 13, bytes32(uint256(480))); // another offset
        slots[5] = _withWord(good, 14, bytes32(uint256(4))); // a length past the end
        for (uint256 i; i < slots.length; i++) {
            assertEq(policy.checkSignaturePolicy(id, address(0), bytes32(0), slots[i]), FAILED, vm.toString(i));
        }
    }

    function testRefusesEveryOperation() public {
        PackedUserOperation memory op;
        assertEq(policy.checkUserOpPolicy(bytes32(bytes4(0xb6000000)), op), FAILED);
    }

    /// @dev Installed at account creation, inside an operation's validation, with long allowlists:
    ///      every write is account-associated.
    function testInstallAtCreationStaysInAssociatedStorage() public {
        bytes32[] memory audiences = new bytes32[](40);
        bytes32[] memory scopes = new bytes32[](40);
        for (uint256 i; i < 40; i++) {
            audiences[i] = keccak256(abi.encode("audience", i));
            scopes[i] = keccak256(abi.encode("scope", i));
        }
        KernelInstall[] memory packages = new KernelInstall[](3);
        packages[0] = _rootInstall(address(validator), _config(BOB, 1));
        packages[1] = _policyInstall(
            PERMISSION, address(policy), abi.encode(expiry, GrantLimits(false, audiences, false, scopes, 1 days, 60, 1))
        );
        packages[2] = _signerInstall(PERMISSION, address(signer), _config(CAROL, 2));
        address fresh = _accountAddress(packages, 9);
        PackedUserOperation memory op = _op(fresh, 0, _initCode(packages, 9), _single(address(0xBEEF), 0, ""));
        op.signature = _rootSignature(op, BOB, 1, _configHash(BOB, 1));
        Vm.DebugStep[] memory steps = _traceValidation(op);
        Erc7562Trace.Report memory report = Erc7562Trace.inspect(steps, fresh, address(policy));
        assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
        assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
        // The configuration, three domain words, the limits, 40 audiences and 40 scopes.
        assertEq(report.writes, 1 + 3 + 1 + 80);
        assertTrue(policy.allowedAudience(audiences[39], ID, fresh));
    }

    function _install(bytes32 id, GrantLimits memory limits) private {
        policy.onInstall(bytes.concat(id, abi.encode(expiry, limits)));
    }

    function _check(bytes32 id, bytes32[11] memory fields, bytes32[] memory entries) private view returns (uint256) {
        (bytes32 nestedType, bytes32 digest) = _digest(_structHash(fields, entries), false);
        return policy.checkSignaturePolicy(id, address(0), digest, abi.encode(nestedType, false, fields, entries));
    }

    /// @dev The EIP-712 struct hash of raw words, reading entries as (audience, count, scopes...).
    function _structHash(bytes32[11] memory fields, bytes32[] memory entries) private pure returns (bytes32) {
        bytes memory entryHashes;
        uint256 i;
        while (i + 1 < entries.length) {
            uint256 count = uint256(entries[i + 1]);
            if (count > entries.length - i - 2) break;
            bytes memory scopes;
            for (uint256 j; j < count; j++) {
                scopes = bytes.concat(scopes, entries[i + 2 + j]);
            }
            entryHashes = bytes.concat(
                entryHashes,
                keccak256(
                    abi.encode(
                        keccak256("AudienceScope(string audience,string[] scopes)"), entries[i], keccak256(scopes)
                    )
                )
            );
            i += 2 + count;
        }
        bytes32[13] memory words;
        words[0] = keccak256(GRANT_TYPE);
        words[1] = fields[0];
        words[2] = fields[1];
        words[3] = keccak256(entryHashes);
        for (uint256 k = 2; k < 11; k++) {
            words[k + 2] = fields[k];
        }
        return keccak256(abi.encode(words));
    }

    function _digest(bytes32 contents, bool replayable) private view returns (bytes32 nestedType, bytes32 digest) {
        nestedType = keccak256(
            abi.encodePacked(
                "TypedDataSign(Delegation",
                replayable
                    ? " contents,string name,string version,address verifyingContract,bytes32 salt)"
                    : " contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)",
                GRANT_TYPE
            )
        );
        bytes32 nested = replayable
            ? keccak256(
                abi.encode(nestedType, contents, keccak256("Kernel"), keccak256("0.4.0"), address(this), bytes32(0))
            )
            : keccak256(
                abi.encode(
                    nestedType,
                    contents,
                    keccak256("Kernel"),
                    keccak256("0.4.0"),
                    block.chainid,
                    address(this),
                    bytes32(0)
                )
            );
        digest = _typedDataHash(DelegationVerifier(VERIFIER).domainSeparator(), nested);
    }

    function _baseFields() private view returns (bytes32[11] memory fields) {
        fields[0] = keccak256("eip155:1:0x0000000000000000000000000000000000000002");
        fields[1] = keccak256("eip155:1:0x0000000000000000000000000000000000000001");
        fields[2] = bytes32(uint256(1));
        fields[4] = bytes32(block.timestamp);
        fields[5] = bytes32(block.timestamp + 1 hours);
        fields[6] = bytes32(uint256(60));
        fields[8] = keccak256("erc8128-p256");
        fields[9] = keccak256("");
    }

    function _entry(string memory audience, string memory scope) private pure returns (bytes32[] memory entries) {
        entries = new bytes32[](3);
        entries[0] = keccak256(bytes(audience));
        entries[1] = bytes32(uint256(1));
        entries[2] = keccak256(bytes(scope));
    }

    function _h(string memory value) private pure returns (bytes32[] memory values) {
        values = new bytes32[](1);
        values[0] = keccak256(bytes(value));
    }

    function _withWord(bytes memory data, uint256 index, bytes32 word) private pure returns (bytes memory out) {
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(add(add(out, 0x20), mul(index, 0x20)), word)
        }
    }

    /// @dev A grant with 1 to 6 audiences of 0 to 8 scopes each, strings of 0 to 70 bytes, required
    ///      components and a parent hash, ending after it starts and within a uint48 expiry.
    function _randomGrant(uint256 seed) private pure returns (DelegationVerifier.Delegation memory grant) {
        uint256 n = 1 + _r(seed, 1) % 6;
        grant.audienceScopes = new DelegationVerifier.AudienceScope[](n);
        for (uint256 i; i < n; i++) {
            uint256 m = _r(seed, 100 + i) % 9;
            string[] memory scopes = new string[](m);
            for (uint256 j; j < m; j++) {
                scopes[j] = _str(_r(seed, 1000 + i * 50 + j));
            }
            grant.audienceScopes[i] = DelegationVerifier.AudienceScope(_str(_r(seed, 200 + i)), scopes);
        }
        grant.issuer = _str(_r(seed, 2));
        grant.delegate = _str(_r(seed, 3));
        grant.id = bytes32(_r(seed, 4));
        grant.epoch = uint64(_r(seed, 5));
        grant.validUntil = uint64(1 + _r(seed, 7) % uint256(type(uint48).max));
        grant.validAfter = uint64(_r(seed, 6) % grant.validUntil);
        grant.maxRequestValiditySeconds = uint32(_r(seed, 8));
        grant.remainingDelegations = uint32(_r(seed, 9));
        grant.delegateProfile = _str(_r(seed, 10));
        uint256 c = _r(seed, 11) % 5;
        grant.requiredComponents = new string[](c);
        for (uint256 i; i < c; i++) {
            grant.requiredComponents[i] = _str(_r(seed, 300 + i));
        }
        grant.parentGrantHash = _r(seed, 12) % 3 == 0 ? bytes32(0) : bytes32(_r(seed, 13));
    }

    function _r(uint256 seed, uint256 salt) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, salt)));
    }

    function _str(uint256 r) private pure returns (string memory) {
        if (r % 4 == 0) return "";
        uint256 length = (r >> 8) % 71;
        bytes memory out = new bytes(length);
        for (uint256 i; i < length; i++) {
            out[i] = bytes1(uint8(uint256(keccak256(abi.encode(r, i)))));
        }
        return string(out);
    }

    /// @dev The grant's EIP-712 words, as the policy slot carries them.
    function _grantWords(DelegationVerifier.Delegation memory grant)
        private
        pure
        returns (bytes32[11] memory fields, bytes32[] memory entries)
    {
        bytes memory components;
        for (uint256 i; i < grant.requiredComponents.length; i++) {
            components = bytes.concat(components, keccak256(bytes(grant.requiredComponents[i])));
        }
        fields = [
            keccak256(bytes(grant.issuer)),
            keccak256(bytes(grant.delegate)),
            grant.id,
            bytes32(uint256(grant.epoch)),
            bytes32(uint256(grant.validAfter)),
            bytes32(uint256(grant.validUntil)),
            bytes32(uint256(grant.maxRequestValiditySeconds)),
            bytes32(uint256(grant.remainingDelegations)),
            keccak256(bytes(grant.delegateProfile)),
            keccak256(components),
            grant.parentGrantHash
        ];
        uint256 length;
        for (uint256 i; i < grant.audienceScopes.length; i++) {
            length += 2 + grant.audienceScopes[i].scopes.length;
        }
        entries = new bytes32[](length);
        uint256 cursor;
        for (uint256 i; i < grant.audienceScopes.length; i++) {
            entries[cursor++] = keccak256(bytes(grant.audienceScopes[i].audience));
            entries[cursor++] = bytes32(grant.audienceScopes[i].scopes.length);
            for (uint256 j; j < grant.audienceScopes[i].scopes.length; j++) {
                entries[cursor++] = keccak256(bytes(grant.audienceScopes[i].scopes[j]));
            }
        }
    }
}
