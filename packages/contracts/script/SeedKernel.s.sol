// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";
import {Erc6492BootstrapFactory} from "../src/factories/Erc6492BootstrapFactory.sol";
import {SlicerRegistryHook} from "../src/hooks/SlicerRegistryHook.sol";
import {TimelockPolicy} from "../src/policies/TimelockPolicy.sol";
import {DenySignaturePolicy} from "../src/policies/DenySignaturePolicy.sol";
import {AuthorizationRevocationRegistry} from "../src/registries/AuthorizationRevocationRegistry.sol";
import {DelegationVerifier} from "../src/verification/DelegationVerifier.sol";
import {WeightedValidator} from "../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../src/signers/WeightedSigner.sol";
import {DomainSignaturePolicy} from "../src/policies/DomainSignaturePolicy.sol";
import {GrantSignaturePolicy} from "../src/policies/GrantSignaturePolicy.sol";
import {SpendingLimitHook} from "../src/hooks/SpendingLimitHook.sol";
import {ParentExecutor} from "../src/executors/ParentExecutor.sol";
import {ScopedCallPolicy} from "../src/policies/ScopedCallPolicy.sol";
import {GasPolicy} from "../src/policies/GasPolicy.sol";
import {CosignedSessionSigner} from "../src/signers/CosignedSessionSigner.sol";
import {P256KeyVerifier} from "../src/verifiers/P256KeyVerifier.sol";
import {CompositeKeyVerifier} from "../src/verifiers/CompositeKeyVerifier.sol";
import {Staker} from "../src/Staker.sol";
import {SliceStakerDeployment} from "./DeploySliceStaker.s.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";

abstract contract SeedHelpers is Script {
    function _setCode(address target, bytes memory bytecode) internal {
        string memory params = string.concat('["', vm.toString(target), '","', vm.toString(bytecode), '"]');
        _rpcWithoutDecodingResult("anvil_setCode", params);
    }

    function _rpcWithoutDecodingResult(string memory method, string memory params) private {
        (bool success,) = address(vm).call(abi.encodeWithSignature("rpc(string,string)", method, params));
        require(success, "Anvil RPC seed operation failed");
    }
}

/// @notice Reproduces the Kernel v4 release Slice pins on local Anvil chains.
/// Core initcode is read from the release manifest that
/// packages/contracts/scripts/build-kernel-release.sh builds from ZeroDev's
/// commit c960b42d2ed4adb0d5328f6e762962debdf8e57a. ZeroDev's modules are
/// deployed from deployments/zerodev-modules.json, the exact init code of
/// ZeroDev's deployments, at their addresses. Every contract Slice builds for
/// wallets (its modules, the authorization revocation registry and the
/// delegation verifier) is deployed from this project's source under the salts
/// its deployment scripts use, so local chains need no other wallet seed.
/// Infrastructure Slice does not build (EntryPoint, its SenderCreator,
/// Multicall3, the CREATE2 deployer and the P-256 verifiers) is copied from
/// Base.
/// Slice's Staker (the vendored src/Staker.sol) is deployed with Anvil's first
/// account as its owner, which approves KernelFactory and stakes, as on a
/// public chain.
contract SeedKernelScript is SeedHelpers, SliceStakerDeployment {
    address private constant ENTRY_POINT_SENDER_CREATOR = 0x0A630a99Df908A81115A3022927Be82f9299987e;
    address private constant MULTICALL3 = 0xcA11bde05977b3631167028862bE2a173976CA11;
    address private constant KERNEL_IMPLEMENTATION = 0x6250926dd0309d9DeAaEb4a2c413dA5F3C4de37a;
    address private constant KERNEL_IMMUTABLE_ECDSA = 0x03E2b3C7aab4080935f1E396337a19E0e5f3389a;
    /// @dev Anvil's first account, the seeding sender.
    address private constant LOCAL_SLICE_STAKER_OWNER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
    address private constant LOCAL_SLICE_STAKER = 0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929;

    address private constant P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;
    address private constant SOLADY_P256_VERIFIER = 0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a;
    address private constant AUTHORIZATION_REVOCATION_REGISTRY = 0xB2A9330825D6AabBf7Cc7004Bc0916291C3322AD;

    function _deployReleaseContract(string memory manifest, string memory path, address expected) private {
        if (expected.code.length != 0) return;
        bytes memory initCode = vm.parseJsonBytes(manifest, path);
        vm.startBroadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), initCode));
        vm.stopBroadcast();
        require(success && expected.code.length != 0, "Pinned CREATE2 deployment failed");
    }

    /// @dev ZeroDev's modules: each manifest init code, sent to the CREATE2 deployer with salt zero, lands where
    ///      ZeroDev deployed it on every public chain.
    function _deployZeroDevModules() private {
        string memory manifest = vm.readFile("deployments/zerodev-modules.json");
        for (uint256 i = 0; vm.keyExistsJson(manifest, string.concat(".contracts[", vm.toString(i), "]")); i++) {
            string memory entry = string.concat(".contracts[", vm.toString(i), "]");
            _deployReleaseContract(
                manifest,
                string.concat(entry, ".init_code"),
                vm.parseJsonAddress(manifest, string.concat(entry, ".expected_address"))
            );
        }
    }

    /// @dev Deploys `initCode` under `keccak256(saltLabel)`, as the deployment scripts do.
    function _deployLocalContract(string memory saltLabel, bytes memory initCode) private returns (address expected) {
        bytes32 salt = keccak256(bytes(saltLabel));
        expected = vm.computeCreate2Address(salt, keccak256(initCode), CREATE2_FACTORY);
        if (expected.code.length != 0) return expected;
        vm.startBroadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(salt, initCode));
        vm.stopBroadcast();
        require(success && expected.code.length != 0, "Slice CREATE2 deployment failed");
    }

    function run() external {
        address[6] memory targets =
            [CREATE2_FACTORY, ENTRY_POINT, ENTRY_POINT_SENDER_CREATOR, MULTICALL3, P256_VERIFIER, SOLADY_P256_VERIFIER];

        bool seedFromActiveFork = vm.envOr("SEED_KERNEL_FROM_ACTIVE_FORK", false);
        uint256 localFork;
        if (!seedFromActiveFork) {
            localFork = vm.activeFork();
            string memory sourceRpc = vm.envOr("SEED_KERNEL_SOURCE_RPC", string(""));
            if (bytes(sourceRpc).length == 0) sourceRpc = vm.rpcUrl("base");
            uint256 sourceBlock = vm.envOr("SEED_KERNEL_SOURCE_BLOCK", uint256(0));
            uint256 baseFork = sourceBlock == 0 ? vm.createFork(sourceRpc) : vm.createFork(sourceRpc, sourceBlock);
            vm.selectFork(baseFork);
        }

        bytes[] memory runtimeCodes = new bytes[](targets.length);
        for (uint256 i = 0; i < targets.length; i++) {
            runtimeCodes[i] = targets[i].code;
            require(runtimeCodes[i].length > 0, "Empty runtime code from Base");
        }
        bytes memory revocationRegistryCode = AUTHORIZATION_REVOCATION_REGISTRY.code;

        if (!seedFromActiveFork) vm.selectFork(localFork);
        for (uint256 i = 0; i < targets.length; i++) {
            _setCode(targets[i], runtimeCodes[i]);
        }
        if (revocationRegistryCode.length != 0) _setCode(AUTHORIZATION_REVOCATION_REGISTRY, revocationRegistryCode);
        // The script reads a copy of the local chain taken before that code was set: mine it into a block and read the
        // chain again, so every later check and broadcast sees it. SEED_KERNEL_LOCAL_RPC is that chain, the script's
        // --rpc-url: no default, since another chain's copy would answer every later check.
        if (!seedFromActiveFork) {
            vm.rpc("evm_mine", "[]");
            vm.createSelectFork(vm.envString("SEED_KERNEL_LOCAL_RPC"));
        }

        _deployLocalContract("slice.kernel.timelock-policy.v1", type(TimelockPolicy).creationCode);
        _deployLocalContract("slice.kernel.slicer-registry-hook.v1", type(SlicerRegistryHook).creationCode);
        _deployLocalContract("slice.kernel.erc6492-bootstrap-factory.v1", type(Erc6492BootstrapFactory).creationCode);
        _deployZeroDevModules();
        _deployLocalContract("slice.kernel.deny-signature-policy.v1", type(DenySignaturePolicy).creationCode);
        _deployLocalContract(
            "slice.kernel.authorization-revocation-registry.v1", type(AuthorizationRevocationRegistry).creationCode
        );
        // As DeployDelegationVerifier does, refuse a verifier at its pinned address that isn't this build
        address verifier = _deployLocalContract("erc8395.delegation-verifier", type(DelegationVerifier).creationCode);
        require(verifier.codehash == keccak256(type(DelegationVerifier).runtimeCode), "Unexpected verifier code");

        // The weighted-owner modules and their keys' verifiers, at the addresses the deployment command gives them.
        _deployLocalContract("leansphincs.verifier", type(LeanSphincsVerifier).creationCode);
        _deployLocalContract("slice.kernel.weighted-validator.v1", type(WeightedValidator).creationCode);
        _deployLocalContract("slice.kernel.weighted-signer.v1", type(WeightedSigner).creationCode);
        _deployLocalContract("slice.kernel.domain-signature-policy.v1", type(DomainSignaturePolicy).creationCode);
        _deployLocalContract("slice.kernel.spending-limit-hook.v1", type(SpendingLimitHook).creationCode);
        _deployLocalContract("slice.kernel.parent-executor.v1", type(ParentExecutor).creationCode);
        _deployLocalContract("slice.kernel.scoped-call-policy.v1", type(ScopedCallPolicy).creationCode);
        _deployLocalContract("slice.kernel.gas-policy.v1", type(GasPolicy).creationCode);
        _deployLocalContract("slice.kernel.cosigned-session-signer.v1", type(CosignedSessionSigner).creationCode);
        _deployLocalContract("slice.kernel.grant-signature-policy.v1", type(GrantSignaturePolicy).creationCode);
        _deployLocalContract("slice.kernel.p256-key-verifier.v1", type(P256KeyVerifier).creationCode);
        _deployLocalContract("slice.kernel.composite-key-verifier.v1", type(CompositeKeyVerifier).creationCode);

        string memory manifest = vm.envString("KERNEL_V4_RELEASE_MANIFEST_JSON");
        _deployReleaseContract(manifest, ".contracts[0].init_code", KERNEL_IMPLEMENTATION);
        _deployReleaseContract(manifest, ".contracts[1].init_code", KERNEL_IMMUTABLE_ECDSA);
        _deployReleaseContract(manifest, ".contracts[2].init_code", KERNEL_FACTORY);

        require(_broadcaster() == LOCAL_SLICE_STAKER_OWNER, "Seed with Anvil's first account as the sender");
        Staker staker = _deploySliceStaker(LOCAL_SLICE_STAKER_OWNER);
        require(address(staker) == LOCAL_SLICE_STAKER, "Local Slice Staker deployed to an unexpected address");
        _provisionSliceStaker(
            staker,
            vm.envOr("SLICE_STAKER_STAKE_WEI", uint256(1 ether)),
            _toUnstakeDelay(vm.envOr("SLICE_STAKER_UNSTAKE_DELAY_SEC", uint256(MINIMUM_UNSTAKE_DELAY)))
        );
    }
}
