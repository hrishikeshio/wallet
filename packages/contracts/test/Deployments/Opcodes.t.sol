// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Erc6492BootstrapFactory} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ParentExecutor} from "../../src/executors/ParentExecutor.sol";
import {SlicerRegistryHook} from "../../src/hooks/SlicerRegistryHook.sol";
import {SpendingLimitHook} from "../../src/hooks/SpendingLimitHook.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {DomainSignaturePolicy} from "../../src/policies/DomainSignaturePolicy.sol";
import {GasPolicy} from "../../src/policies/GasPolicy.sol";
import {GrantSignaturePolicy} from "../../src/policies/GrantSignaturePolicy.sol";
import {ScopedCallPolicy} from "../../src/policies/ScopedCallPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {AuthorizationRevocationRegistry} from "../../src/registries/AuthorizationRevocationRegistry.sol";
import {CosignedSessionSigner} from "../../src/signers/CosignedSessionSigner.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {DelegationVerifier} from "../../src/verification/DelegationVerifier.sol";
import {CompositeKeyVerifier} from "../../src/verifiers/CompositeKeyVerifier.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsVerifierV2} from "../../src/verifiers/LeanSphincsVerifierV2.sol";
import {P256KeyVerifier} from "../../src/verifiers/P256KeyVerifier.sol";
import {Staker} from "../../src/Staker.sol";

/// @dev The compiler targets Osaka (foundry.toml), but every supported chain must run what Slice deploys: no
///      contract may use an opcode newer than Cancun. Osaka added CLZ (0x1e); Prague added none.
contract OpcodesTest is Test {
    function testNoContractUsesAnOpcodeNewerThanCancun() public {
        address[20] memory deployed = [
            address(new AuthorizationRevocationRegistry()),
            address(new SlicerRegistryHook()),
            address(new TimelockPolicy()),
            address(new Erc6492BootstrapFactory()),
            address(new DelegationVerifier()),
            address(new DenySignaturePolicy()),
            address(new WeightedValidator()),
            address(new WeightedSigner()),
            address(new DomainSignaturePolicy()),
            address(new SpendingLimitHook()),
            address(new ParentExecutor()),
            address(new ScopedCallPolicy()),
            address(new GasPolicy()),
            address(new CosignedSessionSigner()),
            address(new GrantSignaturePolicy()),
            address(new P256KeyVerifier()),
            address(new LeanSphincsVerifier()),
            address(new LeanSphincsVerifierV2()),
            address(new CompositeKeyVerifier()),
            address(new Staker(address(this)))
        ];
        for (uint256 i; i < deployed.length; i++) {
            assertFalse(_usesClz(deployed[i].code), vm.toString(i));
        }
    }

    /// @dev Constructors run on the chain too.
    function testNoConstructorUsesAnOpcodeNewerThanCancun() public pure {
        bytes[20] memory creations = [
            type(AuthorizationRevocationRegistry).creationCode,
            type(SlicerRegistryHook).creationCode,
            type(TimelockPolicy).creationCode,
            type(Erc6492BootstrapFactory).creationCode,
            type(DelegationVerifier).creationCode,
            type(DenySignaturePolicy).creationCode,
            type(WeightedValidator).creationCode,
            type(WeightedSigner).creationCode,
            type(DomainSignaturePolicy).creationCode,
            type(SpendingLimitHook).creationCode,
            type(ParentExecutor).creationCode,
            type(ScopedCallPolicy).creationCode,
            type(GasPolicy).creationCode,
            type(CosignedSessionSigner).creationCode,
            type(GrantSignaturePolicy).creationCode,
            type(P256KeyVerifier).creationCode,
            type(LeanSphincsVerifier).creationCode,
            type(LeanSphincsVerifierV2).creationCode,
            type(CompositeKeyVerifier).creationCode,
            type(Staker).creationCode
        ];
        for (uint256 i; i < creations.length; i++) {
            assertFalse(_usesClz(creations[i]), vm.toString(i));
        }
    }

    function _usesClz(bytes memory code) private pure returns (bool) {
        for (uint256 i; i < code.length; i++) {
            uint8 op = uint8(code[i]);
            if (op == 0x1e) return true;
            // Skip PUSH1..PUSH32 data.
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        return false;
    }
}
