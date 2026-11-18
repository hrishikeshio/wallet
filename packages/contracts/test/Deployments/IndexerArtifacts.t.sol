// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LibBytes} from "solady/utils/LibBytes.sol";
import {ParentExecutor} from "../../src/executors/ParentExecutor.sol";
import {SpendingLimitHook} from "../../src/hooks/SpendingLimitHook.sol";
import {DevicePolicy} from "../../src/policies/DevicePolicy.sol";
import {DomainSignaturePolicy} from "../../src/policies/DomainSignaturePolicy.sol";
import {GasPolicy} from "../../src/policies/GasPolicy.sol";
import {GrantSignaturePolicy} from "../../src/policies/GrantSignaturePolicy.sol";
import {ScopedCallPolicy} from "../../src/policies/ScopedCallPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {ScopedHookCheckDriver} from "../utils/ScopedHookCheckDriver.sol";
import {TimelockOperationDriver} from "../utils/TimelockOperationDriver.sol";

/// @dev The artifacts the indexer's mapping tests run (`packages/indexer/tests/artifacts`) hold this build's code: its
///      init code, and the runtime code those tests set at each contract's address. A change to one of these contracts
///      fails here until its artifact is refreshed from `out/`.
contract IndexerArtifactsTest is Test {
    function testIndexerArtifactsHoldThisBuildsCode() public view {
        _assertArtifact("DevicePolicy", type(DevicePolicy).creationCode);
        _assertArtifact("DomainSignaturePolicy", type(DomainSignaturePolicy).creationCode);
        _assertArtifact("GasPolicy", type(GasPolicy).creationCode);
        _assertArtifact("GrantSignaturePolicy", type(GrantSignaturePolicy).creationCode);
        _assertArtifact("ParentExecutor", type(ParentExecutor).creationCode);
        _assertArtifact("ScopedCallPolicy", type(ScopedCallPolicy).creationCode);
        _assertArtifact("ScopedHookCheckDriver", type(ScopedHookCheckDriver).creationCode);
        _assertArtifact("SpendingLimitHook", type(SpendingLimitHook).creationCode);
        _assertArtifact("TimelockPolicy", type(TimelockPolicy).creationCode);
        _assertArtifact("TimelockOperationDriver", type(TimelockOperationDriver).creationCode);
        _assertArtifact("WeightedSigner", type(WeightedSigner).creationCode);
        _assertArtifact("WeightedValidator", type(WeightedValidator).creationCode);
    }

    /// @dev The runtime code is compared as the init code's tail, which it is with its immutables unset, as the
    ///      artifact holds it: `type(C).runtimeCode` doesn't exist for a contract with immutables (WeightedValidator's
    ///      EIP712 domain).
    function _assertArtifact(string memory name, bytes memory initCode) private view {
        string memory artifact = vm.readFile(string.concat("../../indexer/tests/artifacts/", name, ".json"));
        assertEq(vm.parseJsonBytes(artifact, ".bytecode.object"), initCode, name);
        bytes memory runtimeCode = vm.parseJsonBytes(artifact, ".deployedBytecode.object");
        assertGt(runtimeCode.length, 0, name);
        assertEq(LibBytes.slice(initCode, initCode.length - runtimeCode.length), runtimeCode, name);
    }
}
