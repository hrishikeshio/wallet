// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {DeploySliceWalletContractsScript} from "../../script/DeploySliceWalletContracts.s.sol";

/// @dev DeploySliceWalletContracts, the script deploy-wallet-contracts.sh broadcasts: bit i of its mask
///      deploys exactly the contract at index i of the shell's `contract_keys`, at that contract's
///      address in `deployments/addresses.json`, and a full run over deployed contracts sends nothing.
contract DeploySliceWalletContractsTest is Test {
    function testEachMaskBitDeploysItsManifestContract() public {
        string memory deployments = vm.readFile("deployments/addresses.json");
        // deploy-wallet-contracts.sh's `contract_keys`, in its order (checked against the shell below).
        string[16] memory keys = [
            "authorizationRevocationRegistry",
            "slicerRegistryPolicy",
            "timelockPolicy",
            "erc6492BootstrapFactory",
            "delegationVerifier",
            "denySignaturePolicy",
            "weightedValidator",
            "weightedSigner",
            "domainSignaturePolicy",
            "spendingLimitHook",
            "parentExecutor",
            "scopedCallPolicy",
            "gasPolicy",
            "cosignedCheckoutSigner",
            "grantSignaturePolicy",
            "devicePolicy"
        ];
        string memory shellKeys = "contract_keys=(\n";
        for (uint256 i; i < keys.length; i++) {
            shellKeys = string.concat(shellKeys, "  ", keys[i], "\n");
        }
        assertTrue(
            vm.contains(vm.readFile("../../../scripts/deploy-wallet-contracts.sh"), string.concat(shellKeys, ")\n")),
            "deploy-wallet-contracts.sh's contract_keys"
        );
        address[16] memory expected;
        for (uint256 i; i < keys.length; i++) {
            expected[i] = vm.parseJsonAddress(deployments, string.concat(".contracts.", keys[i], ".address"));
            vm.setEnv("SLICE_WALLET_DEPLOYMENT_MASK", vm.toString(uint256(1) << i));
            address[16] memory deployed = new DeploySliceWalletContractsScript().run();
            for (uint256 j; j < keys.length; j++) {
                assertEq(
                    deployed[j], i == j ? expected[i] : address(0), string.concat(keys[i], ": slot ", vm.toString(j))
                );
            }
            assertGt(expected[i].code.length, 0, keys[i]);
        }

        vm.setEnv("SLICE_WALLET_DEPLOYMENT_MASK", vm.toString((uint256(1) << keys.length) - 1));
        vm.expectCall(CREATE2_FACTORY, "", 0);
        address[16] memory again = new DeploySliceWalletContractsScript().run();
        for (uint256 i; i < keys.length; i++) {
            assertEq(again[i], expected[i], keys[i]);
        }
    }
}
