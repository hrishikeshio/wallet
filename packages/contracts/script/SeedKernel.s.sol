// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";
import {Erc6492BootstrapFactory} from "../src/factories/Erc6492BootstrapFactory.sol";
import {SlicerRegistryPolicy} from "../src/policies/SlicerRegistryPolicy.sol";
import {TimelockPolicy} from "../src/policies/TimelockPolicy.sol";
import {WeightedP256Signer} from "../src/signers/WeightedP256Signer.sol";
import {WeightedECDSASigner} from "../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {Staker} from "../src/Staker.sol";
import {SliceStakerDeployment} from "./DeploySliceStaker.s.sol";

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
/// commit c960b42d2ed4adb0d5328f6e762962debdf8e57a. Existing Slice modules are
/// copied from Base and Slice-owned modules are seeded from local bytecode.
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

    address private constant KERNEL_WEBAUTHN_VALIDATOR = 0x7ab16Ff354AcB328452F1D445b3Ddee9a91e9e69;
    address private constant KERNEL_WEBAUTHN_SIGNER = 0x65DEeC8fEe717dc044D0CFD63cCf55F02cCaC2b3;
    address private constant KERNEL_SUDO_POLICY = 0x67b436caD8a6D025DF6C82C5BB43fbF11fC5B9B7;
    address private constant P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;
    address private constant SOLADY_P256_VERIFIER = 0x000000000000D01eA45F9eFD5c54f037Fa57Ea1a;
    address private constant KERNEL_ECDSA_SIGNER = 0x6A6F069E2a08c2468e7724Ab3250CdBFBA14D4FF;
    address private constant KERNEL_CALL_POLICY_V5 = 0x85770b902D1e503D5f5141d9eaC16d0d08eEaDd2;
    address private constant KERNEL_TIMESTAMP_POLICY = 0xB9f8f524bE6EcD8C945b1b87f9ae5C192FdCE20F;
    address private constant KERNEL_RATE_LIMIT_POLICY = 0xf63d4139B25c836334edD76641356c6b74C86873;
    address private constant AUTHORIZATION_REVOCATION_REGISTRY = 0xB2A9330825D6AabBf7Cc7004Bc0916291C3322AD;

    bytes32 private constant SLICE_WEIGHTED_P256_SIGNER_SALT = keccak256("slice.kernel.weighted-p256-signer.v1");
    bytes32 private constant SLICE_TIMELOCK_POLICY_SALT = keccak256("slice.kernel.timelock-policy.v1");
    bytes32 private constant SLICE_SLICER_REGISTRY_POLICY_SALT = keccak256("slice.kernel.slicer-registry-policy.v1");
    bytes32 private constant SLICE_ERC6492_BOOTSTRAP_FACTORY_SALT =
        keccak256("slice.kernel.erc6492-bootstrap-factory.v1");
    bytes32 private constant WEIGHTED_ECDSA_SIGNER_SALT = keccak256("slice.kernel.weighted-ecdsa-signer.v1");

    function _deployReleaseContract(string memory manifest, string memory path, address expected) private {
        if (expected.code.length != 0) return;
        bytes memory initCode = vm.parseJsonBytes(manifest, path);
        vm.startBroadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), initCode));
        vm.stopBroadcast();
        require(success && expected.code.length != 0, "Kernel v4 CREATE2 deployment failed");
    }

    function _deployLocalContract(bytes32 salt, bytes memory initCode, address expected) private {
        if (expected.code.length != 0) return;
        vm.startBroadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(salt, initCode));
        vm.stopBroadcast();
        require(success && expected.code.length != 0, "Slice module CREATE2 deployment failed");
    }

    function run() external {
        address sliceWeightedP256Signer =
            vm.computeCreate2Address(SLICE_WEIGHTED_P256_SIGNER_SALT, keccak256(type(WeightedP256Signer).creationCode));
        address sliceTimelockPolicy =
            vm.computeCreate2Address(SLICE_TIMELOCK_POLICY_SALT, keccak256(type(TimelockPolicy).creationCode));
        address sliceSlicerRegistryPolicy = vm.computeCreate2Address(
            SLICE_SLICER_REGISTRY_POLICY_SALT, keccak256(type(SlicerRegistryPolicy).creationCode)
        );
        address sliceErc6492BootstrapFactory = vm.computeCreate2Address(
            SLICE_ERC6492_BOOTSTRAP_FACTORY_SALT, keccak256(type(Erc6492BootstrapFactory).creationCode)
        );
        address weightedEcdsaSigner =
            vm.computeCreate2Address(WEIGHTED_ECDSA_SIGNER_SALT, keccak256(type(WeightedECDSASigner).creationCode));
        address[13] memory targets = [
            CREATE2_FACTORY,
            ENTRY_POINT,
            ENTRY_POINT_SENDER_CREATOR,
            MULTICALL3,
            KERNEL_WEBAUTHN_VALIDATOR,
            KERNEL_WEBAUTHN_SIGNER,
            KERNEL_SUDO_POLICY,
            P256_VERIFIER,
            SOLADY_P256_VERIFIER,
            KERNEL_ECDSA_SIGNER,
            KERNEL_CALL_POLICY_V5,
            KERNEL_TIMESTAMP_POLICY,
            KERNEL_RATE_LIMIT_POLICY
        ];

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
        _deployLocalContract(
            SLICE_WEIGHTED_P256_SIGNER_SALT, type(WeightedP256Signer).creationCode, sliceWeightedP256Signer
        );
        _deployLocalContract(SLICE_TIMELOCK_POLICY_SALT, type(TimelockPolicy).creationCode, sliceTimelockPolicy);
        _deployLocalContract(
            SLICE_SLICER_REGISTRY_POLICY_SALT, type(SlicerRegistryPolicy).creationCode, sliceSlicerRegistryPolicy
        );
        _deployLocalContract(
            SLICE_ERC6492_BOOTSTRAP_FACTORY_SALT,
            type(Erc6492BootstrapFactory).creationCode,
            sliceErc6492BootstrapFactory
        );
        _deployLocalContract(WEIGHTED_ECDSA_SIGNER_SALT, type(WeightedECDSASigner).creationCode, weightedEcdsaSigner);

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
