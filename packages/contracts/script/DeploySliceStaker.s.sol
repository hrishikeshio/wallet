// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";

/// @dev The functions Slice calls on upstream's Staker (Kernel c960b42,
/// src/Staker.sol) and its Solady Ownable base.
interface ISliceStaker {
    function owner() external view returns (address);
    function approved(address factory) external view returns (bool);
    function approveFactory(address factory, bool approval) external payable;
    function stake(address entryPoint, uint32 unstakeDelay) external payable;
}

/// @dev EntryPoint v0.9's stake reads (IStakeManager).
interface IEntryPointStakeInfo {
    struct DepositInfo {
        uint256 deposit;
        bool staked;
        uint112 stake;
        uint32 unstakeDelaySec;
        uint48 withdrawTime;
    }

    function getDepositInfo(address account) external view returns (DepositInfo memory info);
}

/// @notice Deploys and provisions Slice's Kernel Staker: upstream's Staker
/// creation code from the Kernel release manifest, constructed with Slice's
/// owner (its multisig, at the same address on every chain) and created
/// through the canonical CREATE2 deployer with a fixed salt, so the Staker has
/// the same address on every chain too. Accounts deploy through it because
/// ERC-7562 (STO-021) only lets a first UserOperation touch the root
/// validator's storage for the new account when its factory is staked, and
/// KernelFactory cannot stake itself.
abstract contract SliceStakerDeployment is Script {
    address internal constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    address internal constant KERNEL_FACTORY = 0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d;
    bytes32 internal constant SLICE_STAKER_SALT = keccak256("slice.kernel.staker.v1");
    /// @dev ERC-7562's MIN_UNSTAKE_DELAY.
    uint32 internal constant MINIMUM_UNSTAKE_DELAY = 1 days;

    function _sliceStakerInitCode(bytes memory creationCode, address owner) internal pure returns (bytes memory) {
        return bytes.concat(creationCode, abi.encode(owner));
    }

    function _sliceStakerAddress(bytes memory creationCode, address owner) internal pure returns (address) {
        return vm.computeCreate2Address(SLICE_STAKER_SALT, keccak256(_sliceStakerInitCode(creationCode, owner)));
    }

    /// @dev Idempotent: an existing deployment at the derived address is kept.
    function _deploySliceStaker(bytes memory creationCode, address owner) internal returns (address staker) {
        require(owner != address(0), "Slice Staker owner is required");
        staker = _sliceStakerAddress(creationCode, owner);
        if (staker.code.length != 0) return staker;
        vm.broadcast();
        (bool success,) =
            CREATE2_FACTORY.call(bytes.concat(SLICE_STAKER_SALT, _sliceStakerInitCode(creationCode, owner)));
        require(success && staker.code.length != 0, "Slice Staker CREATE2 deployment failed");
    }

    /// @dev Approves KernelFactory and locks at least `stakeWei` on EntryPoint
    /// v0.9 for at least `unstakeDelay`, topping up only what is missing. The
    /// broadcaster must be the Staker's owner.
    function _provisionSliceStaker(address staker, uint256 stakeWei, uint32 unstakeDelay) internal {
        require(unstakeDelay >= MINIMUM_UNSTAKE_DELAY, "Slice Staker unstake delay is below one day");
        require(stakeWei > 0, "Slice Staker stake is required");
        require(KERNEL_FACTORY.code.length != 0, "KernelFactory is not deployed");
        require(ENTRY_POINT.code.length != 0, "EntryPoint v0.9 is not deployed");
        if (!ISliceStaker(staker).approved(KERNEL_FACTORY)) {
            vm.broadcast();
            ISliceStaker(staker).approveFactory(KERNEL_FACTORY, true);
        }
        IEntryPointStakeInfo.DepositInfo memory info = IEntryPointStakeInfo(ENTRY_POINT).getDepositInfo(staker);
        if (info.staked && info.stake >= stakeWei && info.unstakeDelaySec >= unstakeDelay) return;
        // EntryPoint never shortens a delay, and addStake relocks unlocked stake.
        uint32 delay = info.unstakeDelaySec > unstakeDelay ? info.unstakeDelaySec : unstakeDelay;
        uint256 topUp = info.stake >= stakeWei ? 0 : stakeWei - info.stake;
        vm.broadcast();
        ISliceStaker(staker).stake{value: topUp}(ENTRY_POINT, delay);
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
/// - KERNEL_V4_RELEASE_MANIFEST_JSON: scripts/kernel-release-manifest.sh output.
/// - SLICE_STAKER_OWNER: the owner, Slice's multisig. It must already exist on
///   the chain; with the code and salt it fixes the Staker's address.
/// - SLICE_STAKER_STAKE_WEI and SLICE_STAKER_UNSTAKE_DELAY_SEC (at least one day).
contract DeploySliceStakerScript is SliceStakerDeployment {
    function run() external returns (address) {
        return deploy(
            vm.parseJsonBytes(vm.envString("KERNEL_V4_RELEASE_MANIFEST_JSON"), ".staker.bytecode"),
            vm.envAddress("SLICE_STAKER_OWNER"),
            vm.envUint("SLICE_STAKER_STAKE_WEI"),
            _toUnstakeDelay(vm.envUint("SLICE_STAKER_UNSTAKE_DELAY_SEC"))
        );
    }

    function deploy(bytes memory creationCode, address owner, uint256 stakeWei, uint32 unstakeDelay)
        public
        returns (address staker)
    {
        require(unstakeDelay >= MINIMUM_UNSTAKE_DELAY, "Slice Staker unstake delay is below one day");
        require(stakeWei > 0, "Slice Staker stake is required");
        require(KERNEL_FACTORY.code.length != 0, "Deploy the Kernel release contracts before the Slice Staker");

        if (owner == _broadcaster()) {
            staker = _deploySliceStaker(creationCode, owner);
            _provisionSliceStaker(staker, stakeWei, unstakeDelay);
            return staker;
        }
        require(owner.code.length != 0, "Deploy Slice's multisig on this chain before its Staker");
        staker = _deploySliceStaker(creationCode, owner);
        console.log("Slice Staker deployed at", staker);
        console.log("Slice's multisig must send to it, if not done yet:");
        console.log("  approveFactory(KernelFactory, true):");
        console.logBytes(abi.encodeCall(ISliceStaker.approveFactory, (KERNEL_FACTORY, true)));
        console.log("  stake(EntryPoint v0.9, unstake delay) with value (wei):", stakeWei);
        console.logBytes(abi.encodeCall(ISliceStaker.stake, (ENTRY_POINT, unstakeDelay)));
    }
}
