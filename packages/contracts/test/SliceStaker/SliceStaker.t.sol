// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DETERMINISTIC_DEPLOYER, ENTRY_POINT_V09, EntryPointV09} from "../utils/EntryPointV09.sol";

interface IStaker {
    function owner() external view returns (address);
    function approved(address factory) external view returns (bool);
    function approveFactory(address factory, bool approval) external payable;
    function deployWithFactory(address factory, bytes calldata createData) external payable returns (address);
    function stake(address entryPoint, uint32 unstakeDelay) external payable;
    function unlockStake(address entryPoint) external payable;
    function withdrawStake(address entryPoint, address payable recipient) external payable;
}

interface IKernelFactory {
    function deploy(KernelInstall[] calldata packages, uint256 nonce) external payable returns (address);
    function getAddress(KernelInstall[] calldata packages, uint256 nonce) external view returns (address);
}

interface IEntryPointV09 {
    struct DepositInfo {
        uint256 deposit;
        bool staked;
        uint112 stake;
        uint32 unstakeDelaySec;
        uint48 withdrawTime;
    }

    error SenderAddressResult(address sender);

    function getDepositInfo(address account) external view returns (DepositInfo memory info);
    function getSenderAddress(bytes calldata initCode) external;
}

/// @dev Accepts installation as a Kernel root validator.
contract RootValidatorDouble {
    function onInstall(bytes calldata) external payable {}
}

/// @dev Upstream's Staker is exercised from the creation code in the Kernel
/// release manifest, constructed and deployed exactly as Slice deploys it.
contract SliceStakerTest is Test {
    bytes32 private constant SALT = keccak256("slice.kernel.staker.v1");
    address private constant KERNEL_FACTORY = 0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d;
    address private constant LOCAL_OWNER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
    address private constant LOCAL_STAKER = 0x6433F0802584923d0220d28f421a7D349951dE3f;
    bytes4 private constant UNAUTHORIZED = 0x82b42900; // Solady Ownable Unauthorized()
    bytes4 private constant NOT_APPROVED_FACTORY = bytes4(keccak256("NotApprovedFactory()"));

    string private manifest;
    address private owner = makeAddr("Slice multisig");
    IStaker private staker;
    KernelInstall[] private packages;

    function setUp() public {
        manifest = vm.readFile("deployments/kernel-v0.4.0.json");
        EntryPointV09.deploy();
        string[3] memory kernelPaths = [".contracts[0]", ".contracts[1]", ".contracts[2]"];
        for (uint256 i = 0; i < kernelPaths.length; i++) {
            (bool success,) = DETERMINISTIC_DEPLOYER.call(
                bytes.concat(bytes32(0), vm.parseJsonBytes(manifest, string.concat(kernelPaths[i], ".init_code")))
            );
            address expected = vm.parseJsonAddress(manifest, string.concat(kernelPaths[i], ".expected_address"));
            assertTrue(success && expected.code.length != 0);
        }
        staker = IStaker(_deployStaker(owner));
        packages.push(
            KernelInstall({
                moduleType: 1, module: address(new RootValidatorDouble()), moduleData: hex"1234", internalData: hex""
            })
        );
    }

    function _stakerInitCode(address stakerOwner) private view returns (bytes memory) {
        return bytes.concat(vm.parseJsonBytes(manifest, ".staker.bytecode"), abi.encode(stakerOwner));
    }

    function _deployStaker(address stakerOwner) private returns (address deployed) {
        bytes memory initCode = _stakerInitCode(stakerOwner);
        deployed = vm.computeCreate2Address(SALT, keccak256(initCode));
        (bool success,) = DETERMINISTIC_DEPLOYER.call(bytes.concat(SALT, initCode));
        assertTrue(success && deployed.code.length != 0);
    }

    function _kernelDeployment(uint256 nonce) private view returns (bytes memory) {
        return abi.encodeCall(IKernelFactory.deploy, (packages, nonce));
    }

    function testOwnerSaltAndCodeFixTheAddress() public {
        assertEq(staker.owner(), owner);
        assertEq(address(staker), vm.computeCreate2Address(SALT, keccak256(_stakerInitCode(owner))));
        // Another owner is another Staker.
        assertTrue(_deployStaker(makeAddr("another owner")) != address(staker));

        string memory deployments = vm.readFile("deployments/addresses.json");
        assertEq(vm.parseJsonBytes32(deployments, ".contracts.sliceStaker.salt"), SALT);
        assertEq(vm.parseJsonAddress(deployments, ".development.sliceStaker.owner"), LOCAL_OWNER);
        assertEq(vm.parseJsonAddress(deployments, ".development.sliceStaker.address"), LOCAL_STAKER);
        assertEq(
            vm.parseJsonBytes32(deployments, ".development.sliceStaker.initCodeHash"),
            keccak256(_stakerInitCode(LOCAL_OWNER))
        );
        assertEq(_deployStaker(LOCAL_OWNER), LOCAL_STAKER);
    }

    function testOnlyTheOwnerApprovesFactories() public {
        vm.expectRevert(UNAUTHORIZED);
        staker.approveFactory(KERNEL_FACTORY, true);

        vm.prank(owner);
        staker.approveFactory(KERNEL_FACTORY, true);
        assertTrue(staker.approved(KERNEL_FACTORY));
    }

    function testDeploysTheKernelFactoryAccount() public {
        vm.prank(owner);
        staker.approveFactory(KERNEL_FACTORY, true);
        address expected = IKernelFactory(KERNEL_FACTORY).getAddress(packages, 7);

        address account = staker.deployWithFactory(KERNEL_FACTORY, _kernelDeployment(7));

        assertEq(account, expected);
        assertGt(account.code.length, 0);
        // Deploying again returns the existing account.
        assertEq(staker.deployWithFactory(KERNEL_FACTORY, _kernelDeployment(7)), expected);
    }

    function testEntryPointCreatesTheCounterfactualAccountThroughTheStaker() public {
        vm.prank(owner);
        staker.approveFactory(KERNEL_FACTORY, true);
        address expected = IKernelFactory(KERNEL_FACTORY).getAddress(packages, 3);
        bytes memory initCode = abi.encodePacked(
            address(staker), abi.encodeCall(IStaker.deployWithFactory, (KERNEL_FACTORY, _kernelDeployment(3)))
        );

        vm.expectRevert(abi.encodeWithSelector(IEntryPointV09.SenderAddressResult.selector, expected));
        IEntryPointV09(ENTRY_POINT_V09).getSenderAddress(initCode);
    }

    function testRefusesFactoriesItHasNotApproved() public {
        vm.expectRevert(NOT_APPROVED_FACTORY);
        staker.deployWithFactory(KERNEL_FACTORY, _kernelDeployment(0));

        vm.startPrank(owner);
        staker.approveFactory(KERNEL_FACTORY, true);
        staker.approveFactory(KERNEL_FACTORY, false);
        vm.stopPrank();
        vm.expectRevert(NOT_APPROVED_FACTORY);
        staker.deployWithFactory(KERNEL_FACTORY, _kernelDeployment(0));

        address account = IKernelFactory(KERNEL_FACTORY).getAddress(packages, 0);
        assertEq(account.code.length, 0);
    }

    function testOwnerStakesOnEntryPoint() public {
        vm.deal(address(this), 1 ether);
        vm.expectRevert(UNAUTHORIZED);
        staker.stake{value: 1 ether}(ENTRY_POINT_V09, 1 days);

        vm.deal(owner, 1 ether);
        vm.prank(owner);
        staker.stake{value: 1 ether}(ENTRY_POINT_V09, 1 days);
        IEntryPointV09.DepositInfo memory info = IEntryPointV09(ENTRY_POINT_V09).getDepositInfo(address(staker));
        assertTrue(info.staked);
        assertEq(info.stake, 1 ether);
        assertEq(info.unstakeDelaySec, 1 days);

        vm.expectRevert(UNAUTHORIZED);
        staker.unlockStake(ENTRY_POINT_V09);
        address payable recipient = payable(makeAddr("recipient"));
        vm.startPrank(owner);
        staker.unlockStake(ENTRY_POINT_V09);
        vm.warp(block.timestamp + 1 days);
        staker.withdrawStake(ENTRY_POINT_V09, recipient);
        vm.stopPrank();
        assertEq(recipient.balance, 1 ether);
        assertEq(IEntryPointV09(ENTRY_POINT_V09).getDepositInfo(address(staker)).stake, 0);
    }
}
