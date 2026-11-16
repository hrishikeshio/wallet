// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {DeployAuthorizationRevocationRegistryScript} from "../../script/DeployAuthorizationRevocationRegistry.s.sol";
import {DeploySlicerRegistryPolicyScript} from "../../script/DeploySlicerRegistryPolicy.s.sol";
import {DeployTimelockPolicyScript} from "../../script/DeployTimelockPolicy.s.sol";
import {DeployCosignedCheckoutSignerScript} from "../../script/DeployCosignedCheckoutSigner.s.sol";
import {DeployWeightedValidatorScript} from "../../script/DeployWeightedValidator.s.sol";
import {DeployWeightedSignerScript} from "../../script/DeployWeightedSigner.s.sol";
import {DeployDomainSignaturePolicyScript} from "../../script/DeployDomainSignaturePolicy.s.sol";
import {DeployGrantSignaturePolicyScript} from "../../script/DeployGrantSignaturePolicy.s.sol";
import {DeployScopedCallPolicyScript} from "../../script/DeployScopedCallPolicy.s.sol";
import {DeploySpendingLimitHookScript} from "../../script/DeploySpendingLimitHook.s.sol";
import {DeployGasPolicyScript} from "../../script/DeployGasPolicy.s.sol";
import {DeployParentExecutorScript} from "../../script/DeployParentExecutor.s.sol";
import {AuthorizationRevocationRegistry} from "../../src/registries/AuthorizationRevocationRegistry.sol";
import {SlicerRegistryPolicy} from "../../src/policies/SlicerRegistryPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {CosignedCheckoutSigner} from "../../src/signers/CosignedCheckoutSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {DomainSignaturePolicy} from "../../src/policies/DomainSignaturePolicy.sol";
import {GrantSignaturePolicy} from "../../src/policies/GrantSignaturePolicy.sol";
import {ScopedCallPolicy} from "../../src/policies/ScopedCallPolicy.sol";
import {SpendingLimitHook} from "../../src/hooks/SpendingLimitHook.sol";
import {GasPolicy} from "../../src/policies/GasPolicy.sol";
import {ParentExecutor} from "../../src/executors/ParentExecutor.sol";

interface IModuleDeploymentScript {
    function run() external returns (address);
    function computeAddress() external view returns (address);
}

contract CanonicalCreate2ScriptsTest is Test {
    function testModulesUseCanonicalFactoryOnOpMainnetAndAreIdempotent() public {
        vm.chainId(10);
        _assertDeployment(
            address(new DeployAuthorizationRevocationRegistryScript()),
            keccak256("slice.kernel.authorization-revocation-registry.v1"),
            type(AuthorizationRevocationRegistry).creationCode
        );
        _assertDeployment(
            address(new DeploySlicerRegistryPolicyScript()),
            keccak256("slice.kernel.slicer-registry-policy.v1"),
            type(SlicerRegistryPolicy).creationCode
        );
        _assertDeployment(
            address(new DeployTimelockPolicyScript()),
            keccak256("slice.kernel.timelock-policy.v1"),
            type(TimelockPolicy).creationCode
        );
        _assertDeployment(
            address(new DeployCosignedCheckoutSignerScript()),
            keccak256("slice.kernel.cosigned-checkout-signer.v1"),
            type(CosignedCheckoutSigner).creationCode
        );
        _assertDeployment(
            address(new DeployWeightedValidatorScript()),
            keccak256("slice.kernel.weighted-validator.v1"),
            type(WeightedValidator).creationCode
        );
        _assertDeployment(
            address(new DeployWeightedSignerScript()),
            keccak256("slice.kernel.weighted-signer.v1"),
            type(WeightedSigner).creationCode
        );
        _assertDeployment(
            address(new DeployDomainSignaturePolicyScript()),
            keccak256("slice.kernel.domain-signature-policy.v1"),
            type(DomainSignaturePolicy).creationCode
        );
        _assertDeployment(
            address(new DeployGrantSignaturePolicyScript()),
            keccak256("slice.kernel.grant-signature-policy.v1"),
            type(GrantSignaturePolicy).creationCode
        );
        _assertDeployment(
            address(new DeployScopedCallPolicyScript()),
            keccak256("slice.kernel.scoped-call-policy.v1"),
            type(ScopedCallPolicy).creationCode
        );
        _assertDeployment(
            address(new DeploySpendingLimitHookScript()),
            keccak256("slice.kernel.spending-limit-hook.v1"),
            type(SpendingLimitHook).creationCode
        );
        _assertDeployment(
            address(new DeployGasPolicyScript()), keccak256("slice.kernel.gas-policy.v1"), type(GasPolicy).creationCode
        );
        _assertDeployment(
            address(new DeployParentExecutorScript()),
            keccak256("slice.kernel.parent-executor.v1"),
            type(ParentExecutor).creationCode
        );
    }

    function testMissingFactoryDoesNotReportDeploymentSuccess() public {
        vm.chainId(10);
        DeployWeightedValidatorScript script = new DeployWeightedValidatorScript();
        vm.etch(CREATE2_FACTORY, "");
        vm.expectRevert(bytes("WeightedValidator CREATE2 deployment failed"));
        script.run();
        assertEq(script.computeAddress().code.length, 0);
    }

    function testRevertingFactoryDoesNotReportDeploymentSuccess() public {
        vm.chainId(10);
        DeployWeightedValidatorScript script = new DeployWeightedValidatorScript();
        vm.mockCallRevert(CREATE2_FACTORY, bytes(""), bytes("factory failed"));
        vm.expectRevert(bytes("WeightedValidator CREATE2 deployment failed"));
        script.run();
        assertEq(script.computeAddress().code.length, 0);
    }

    function _assertDeployment(address deployer, bytes32 salt, bytes memory initCode) private {
        IModuleDeploymentScript script = IModuleDeploymentScript(deployer);
        address expected = vm.computeCreate2Address(salt, keccak256(initCode), CREATE2_FACTORY);
        assertEq(script.computeAddress(), expected);
        // Both runs together must call the actual factory exactly once, independent of Forge's CREATE2 routing.
        vm.expectCall(CREATE2_FACTORY, bytes.concat(salt, initCode), 1);
        assertEq(script.run(), expected);
        assertGt(expected.code.length, 0);
        bytes32 runtimeHash = expected.codehash;
        assertEq(script.run(), expected);
        assertEq(expected.codehash, runtimeHash);
    }
}
