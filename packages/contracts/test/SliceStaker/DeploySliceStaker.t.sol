// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IStakeManager} from "account-abstraction/interfaces/IStakeManager.sol";
import {DeploySliceStakerScript} from "../../script/DeploySliceStaker.s.sol";
import {Staker} from "../../src/Staker.sol";
import {DETERMINISTIC_DEPLOYER, ENTRY_POINT_V09, EntryPointV09} from "../utils/EntryPointV09.sol";

contract MultisigDouble {}

/// @dev Runs the deployment script's steps. Broadcasts come from the test's
/// default sender, which stands for the owner when it provisions.
contract DeploySliceStakerTest is Test {
    address private constant KERNEL_FACTORY = 0x0b114d517D58D47085D74F78B7F47c862a06D53b;

    DeploySliceStakerScript private script;

    function setUp() public {
        string memory manifest = vm.readFile("deployments/kernel-v0.4.0.json");
        EntryPointV09.deploy();
        string[3] memory kernelPaths = [".contracts[0]", ".contracts[1]", ".contracts[2]"];
        for (uint256 i = 0; i < kernelPaths.length; i++) {
            (bool success,) = DETERMINISTIC_DEPLOYER.call(
                bytes.concat(bytes32(0), vm.parseJsonBytes(manifest, string.concat(kernelPaths[i], ".init_code")))
            );
            assertTrue(success);
        }
        script = new DeploySliceStakerScript();
    }

    function _run(address owner, uint256 stakeWei) private returns (Staker) {
        return script.deploy(owner, stakeWei, 1 days);
    }

    function _stake(Staker staker) private view returns (IStakeManager.DepositInfo memory) {
        return IEntryPoint(ENTRY_POINT_V09).getDepositInfo(address(staker));
    }

    function testOwnerDeploysApprovesAndTopsUpTheStake() public {
        vm.deal(tx.origin, 3 ether);
        Staker staker = _run(tx.origin, 1 ether);

        assertEq(address(staker).code, vm.getDeployedCode("Staker.sol:Staker"));
        assertEq(staker.owner(), tx.origin);
        assertTrue(staker.approved(KERNEL_FACTORY));
        assertEq(_stake(staker).stake, 1 ether);
        assertEq(_stake(staker).unstakeDelaySec, 1 days);

        // Running again changes nothing; a larger target tops up the difference.
        assertEq(address(_run(tx.origin, 1 ether)), address(staker));
        assertEq(_stake(staker).stake, 1 ether);
        _run(tx.origin, 2 ether);
        assertEq(_stake(staker).stake, 2 ether);
        assertTrue(_stake(staker).staked);
    }

    function testAMultisigOwnerProvisionsItself() public {
        address multisig = address(new MultisigDouble());
        Staker staker = _run(multisig, 1 ether);

        assertEq(address(staker).code, vm.getDeployedCode("Staker.sol:Staker"));
        assertEq(staker.owner(), multisig);
        assertFalse(staker.approved(KERNEL_FACTORY));
        assertFalse(_stake(staker).staked);
    }

    function testRefusesAnOwnerNotYetDeployed() public {
        address multisig = makeAddr("undeployed multisig");
        vm.expectRevert(bytes("Deploy Slice's multisig on this chain before its Staker"));
        script.deploy(multisig, 1 ether, 1 days);
    }

    function testRefusesAnUnstakeDelayBelowOneDay() public {
        vm.expectRevert(bytes("Slice Staker unstake delay is below one day"));
        script.deploy(tx.origin, 1 ether, 1 days - 1);
    }
}
