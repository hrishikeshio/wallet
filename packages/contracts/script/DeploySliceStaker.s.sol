// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IStakeManager} from "account-abstraction/interfaces/IStakeManager.sol";
import {Staker} from "../src/Staker.sol";

/// @notice Deploys and provisions Slice's Kernel Staker: upstream Kernel's
/// Staker, vendored unchanged in src/Staker.sol and compiled with this
/// project's settings, constructed with Slice's owner (its multisig, at the
/// same address on every chain) and created through the canonical CREATE2
/// deployer with a fixed salt, so the Staker has the same address on every
/// chain too. Accounts deploy through it because ERC-7562 (STO-021) only lets a
/// first UserOperation touch the root validator's storage for the new account
/// when its factory is staked, and KernelFactory cannot stake itself.
abstract contract SliceStakerDeployment is Script {
    address internal constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    address internal constant KERNEL_FACTORY = 0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d;
    bytes32 internal constant SLICE_STAKER_SALT = keccak256("slice.kernel.staker.v1");
    /// @dev ERC-7562's MIN_UNSTAKE_DELAY.
    uint32 internal constant MINIMUM_UNSTAKE_DELAY = 1 days;

    function _sliceStakerInitCode(address owner) internal view returns (bytes memory) {
        return bytes.concat(type(Staker).creationCode, abi.encode(owner));
    }

    function _sliceStakerAddress(address owner) internal view returns (address) {
        return vm.computeCreate2Address(SLICE_STAKER_SALT, keccak256(_sliceStakerInitCode(owner)), CREATE2_FACTORY);
    }

    /// @dev Idempotent: an existing deployment at the derived address is kept.
    function _deploySliceStaker(address owner) internal returns (Staker staker) {
        require(owner != address(0), "Slice Staker owner is required");
        staker = Staker(_sliceStakerAddress(owner));
        if (address(staker).code.length != 0) return staker;
        vm.broadcast();
        (bool success,) = CREATE2_FACTORY.call(bytes.concat(SLICE_STAKER_SALT, _sliceStakerInitCode(owner)));
        require(success && address(staker).code.length != 0, "Slice Staker CREATE2 deployment failed");
    }

    /// @dev Approves KernelFactory and locks at least `stakeWei` on EntryPoint
    /// v0.9 for at least `unstakeDelay`, topping up only what is missing. The
    /// broadcaster must be the Staker's owner.
    function _provisionSliceStaker(Staker staker, uint256 stakeWei, uint32 unstakeDelay) internal {
        require(unstakeDelay >= MINIMUM_UNSTAKE_DELAY, "Slice Staker unstake delay is below one day");
        require(stakeWei > 0, "Slice Staker stake is required");
        require(KERNEL_FACTORY.code.length != 0, "KernelFactory is not deployed");
        require(ENTRY_POINT.code.length != 0, "EntryPoint v0.9 is not deployed");
        if (!staker.approved(KERNEL_FACTORY)) {
            vm.broadcast();
            staker.approveFactory(KERNEL_FACTORY, true);
        }
        IStakeManager.DepositInfo memory info = IEntryPoint(ENTRY_POINT).getDepositInfo(address(staker));
        if (info.staked && info.stake >= stakeWei && info.unstakeDelaySec >= unstakeDelay) return;
        // EntryPoint never shortens a delay, and addStake relocks unlocked stake.
        uint32 delay = info.unstakeDelaySec > unstakeDelay ? info.unstakeDelaySec : unstakeDelay;
        uint256 topUp = info.stake >= stakeWei ? 0 : stakeWei - info.stake;
        vm.broadcast();
        staker.stake{value: topUp}(IEntryPoint(ENTRY_POINT), delay);
    }

    function _broadcaster() internal returns (address sender) {
        (, sender,) = vm.readCallers();
    }

    function _toUnstakeDelay(uint256 delay) internal pure returns (uint32) {
        require(delay <= type(uint32).max, "Slice Staker unstake delay is too long");
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint32(delay);
    }
}

/// @notice Deploys Slice's Staker on one chain. When the broadcaster is its
/// owner, it also approves KernelFactory and stakes; otherwise it prints the
/// two calls the owner (Slice's multisig) must make.
///
/// Inputs (environment):
/// - SLICE_STAKER_OWNER: the owner, Slice's multisig. It must already exist on
///   the chain; with the code and salt it fixes the Staker's address.
/// - SLICE_STAKER_STAKE_WEI and SLICE_STAKER_UNSTAKE_DELAY_SEC (at least one day).
contract DeploySliceStakerScript is SliceStakerDeployment {
    function run() external returns (Staker) {
        return deploy(
            vm.envAddress("SLICE_STAKER_OWNER"),
            vm.envUint("SLICE_STAKER_STAKE_WEI"),
            _toUnstakeDelay(vm.envUint("SLICE_STAKER_UNSTAKE_DELAY_SEC"))
        );
    }

    function deploy(address owner, uint256 stakeWei, uint32 unstakeDelay) public returns (Staker staker) {
        require(unstakeDelay >= MINIMUM_UNSTAKE_DELAY, "Slice Staker unstake delay is below one day");
        require(stakeWei > 0, "Slice Staker stake is required");
        require(KERNEL_FACTORY.code.length != 0, "Deploy the Kernel release contracts before the Slice Staker");

        if (owner == _broadcaster()) {
            staker = _deploySliceStaker(owner);
            _provisionSliceStaker(staker, stakeWei, unstakeDelay);
            return staker;
        }
        require(owner.code.length != 0, "Deploy Slice's multisig on this chain before its Staker");
        staker = _deploySliceStaker(owner);
        console.log("Slice Staker deployed at", address(staker));
        console.log("Slice's multisig must send to it, if not done yet:");
        console.log("  approveFactory(KernelFactory, true):");
        console.logBytes(abi.encodeCall(Staker.approveFactory, (KERNEL_FACTORY, true)));
        console.log("  stake(EntryPoint v0.9, unstake delay) with value (wei):", stakeWei);
        console.logBytes(abi.encodeCall(Staker.stake, (IEntryPoint(ENTRY_POINT), unstakeDelay)));
    }
}
