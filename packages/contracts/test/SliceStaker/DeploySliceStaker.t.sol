// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {DeploySliceStakerScript, ISliceStaker} from "../../script/DeploySliceStaker.s.sol";
import {DETERMINISTIC_DEPLOYER, ENTRY_POINT_V09, EntryPointV09} from "../utils/EntryPointV09.sol";

interface IEntryPointDepositInfo {
    struct DepositInfo {
        uint256 deposit;
        bool staked;
        uint112 stake;
        uint32 unstakeDelaySec;
        uint48 withdrawTime;
    }

    function getDepositInfo(address account) external view returns (DepositInfo memory info);
}

contract MultisigDouble {}

/// @dev Runs the deployment script's steps. Broadcasts come from the test's
/// default sender, which stands for the owner when it provisions.
contract DeploySliceStakerTest is Test {
    address private constant KERNEL_FACTORY = 0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d;

    bytes private creationCode;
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
        creationCode = vm.parseJsonBytes(manifest, ".staker.bytecode");
        script = new DeploySliceStakerScript();
    }

    function _run(address owner, uint256 stakeWei) private returns (address) {
        return script.deploy(creationCode, owner, stakeWei, 1 days);
    }

    function _stake(address staker) private view returns (IEntryPointDepositInfo.DepositInfo memory) {
        return IEntryPointDepositInfo(ENTRY_POINT_V09).getDepositInfo(staker);
    }

    function testOwnerDeploysApprovesAndTopsUpTheStake() public {
        vm.deal(tx.origin, 3 ether);
        address staker = _run(tx.origin, 1 ether);

        assertEq(ISliceStaker(staker).owner(), tx.origin);
        assertTrue(ISliceStaker(staker).approved(KERNEL_FACTORY));
        assertEq(_stake(staker).stake, 1 ether);
        assertEq(_stake(staker).unstakeDelaySec, 1 days);

        // Running again changes nothing; a larger target tops up the difference.
        assertEq(_run(tx.origin, 1 ether), staker);
        assertEq(_stake(staker).stake, 1 ether);
        _run(tx.origin, 2 ether);
        assertEq(_stake(staker).stake, 2 ether);
        assertTrue(_stake(staker).staked);
    }

    function testAMultisigOwnerProvisionsItself() public {
        address multisig = address(new MultisigDouble());
        address staker = _run(multisig, 1 ether);

        assertEq(ISliceStaker(staker).owner(), multisig);
        assertFalse(ISliceStaker(staker).approved(KERNEL_FACTORY));
        assertFalse(_stake(staker).staked);
    }

    function testRefusesAnOwnerNotYetDeployed() public {
        address multisig = makeAddr("undeployed multisig");
        vm.expectRevert(bytes("Deploy Slice's multisig on this chain before its Staker"));
        script.deploy(creationCode, multisig, 1 ether, 1 days);
    }

    function testRefusesAnUnstakeDelayBelowOneDay() public {
        vm.expectRevert(bytes("Slice Staker unstake delay is below one day"));
        script.deploy(creationCode, tx.origin, 1 ether, 1 days - 1);
    }
}
