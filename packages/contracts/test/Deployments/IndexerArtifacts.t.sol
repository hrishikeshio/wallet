// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LibBytes} from "solady/utils/LibBytes.sol";
import {DevicePolicy} from "../../src/policies/DevicePolicy.sol";
import {ScopedCallPolicy} from "../../src/policies/ScopedCallPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {TimelockOperationDriver} from "../utils/TimelockOperationDriver.sol";

/// @dev The artifacts the indexer's mapping tests run (`packages/indexer/tests/artifacts`) hold this build's code: its
///      init code, and the runtime code those tests set at each contract's address. A change to one of these contracts
///      fails here until its artifact is refreshed from `out/`.
contract IndexerArtifactsTest is Test {
    function testIndexerArtifactsHoldThisBuildsCode() public view {
        _assertArtifact("DevicePolicy", type(DevicePolicy).creationCode);
        _assertArtifact("ScopedCallPolicy", type(ScopedCallPolicy).creationCode);
        _assertArtifact("TimelockPolicy", type(TimelockPolicy).creationCode);
        _assertArtifact("TimelockOperationDriver", type(TimelockOperationDriver).creationCode);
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
