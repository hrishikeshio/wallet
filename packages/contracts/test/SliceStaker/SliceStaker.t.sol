// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "solady/auth/Ownable.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IStakeManager} from "account-abstraction/interfaces/IStakeManager.sol";
import {SliceStakerDeployment} from "../../script/DeploySliceStaker.s.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {Staker} from "../../src/Staker.sol";
import {NotApprovedFactory} from "../../src/types/Error.sol";
import {DETERMINISTIC_DEPLOYER, ENTRY_POINT_V09, EntryPointV09} from "../utils/EntryPointV09.sol";

interface IKernelFactory {
    function deploy(KernelInstall[] calldata packages, uint256 nonce) external payable returns (address);
    function getAddress(KernelInstall[] calldata packages, uint256 nonce) external view returns (address);
}

/// @dev Accepts installation as a Kernel root validator.
contract RootValidatorDouble {
    function onInstall(bytes calldata) external payable {}
}

/// @dev The init code the deployment scripts send to the CREATE2 deployer.
contract SliceStakerInitCode is SliceStakerDeployment {
    function forOwner(address owner) external view returns (bytes memory) {
        return _sliceStakerInitCode(owner);
    }
}

/// @dev The vendored Staker, deployed from the init code the deployment
/// scripts use.
contract SliceStakerTest is Test {
    bytes32 private constant SALT = keccak256("slice.kernel.staker.v1");
    address private constant KERNEL_FACTORY = 0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d;
    address private constant LOCAL_OWNER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
    address private constant LOCAL_STAKER = 0x9D5Bf6104639B9B7Ea2a36e244b64C2C2b92a929;
    IEntryPoint private constant ENTRY_POINT = IEntryPoint(ENTRY_POINT_V09);

    SliceStakerInitCode private initCode;
    address private owner = makeAddr("Slice multisig");
    Staker private staker;
    KernelInstall[] private packages;

    function setUp() public {
        string memory manifest = vm.readFile("deployments/kernel-v0.4.0.json");
        EntryPointV09.deploy();
        string[3] memory kernelPaths = [".contracts[0]", ".contracts[1]", ".contracts[2]"];
        for (uint256 i = 0; i < kernelPaths.length; i++) {
            (bool success,) = DETERMINISTIC_DEPLOYER.call(
                bytes.concat(bytes32(0), vm.parseJsonBytes(manifest, string.concat(kernelPaths[i], ".init_code")))
            );
            address expected = vm.parseJsonAddress(manifest, string.concat(kernelPaths[i], ".expected_address"));
            assertTrue(success && expected.code.length != 0);
        }
        initCode = new SliceStakerInitCode();
        staker = Staker(_deployStaker(owner));
        packages.push(
            KernelInstall({
                moduleType: 1, module: address(new RootValidatorDouble()), moduleData: hex"1234", internalData: hex""
            })
        );
    }

    function _deployStaker(address stakerOwner) private returns (address deployed) {
        bytes memory code = initCode.forOwner(stakerOwner);
        deployed = vm.computeCreate2Address(SALT, keccak256(code));
        (bool success,) = DETERMINISTIC_DEPLOYER.call(bytes.concat(SALT, code));
        assertTrue(success && deployed.code.length != 0);
    }

    function _kernelDeployment(uint256 nonce) private view returns (bytes memory) {
        return abi.encodeCall(IKernelFactory.deploy, (packages, nonce));
    }

    function testInitCodeIsTheVendoredStakerAndItsOwner() public view {
        assertEq(initCode.forOwner(owner), bytes.concat(vm.getCode("Staker.sol:Staker"), abi.encode(owner)));
    }

    function testInitCodeCreatesTheVendoredRuntime() public {
        bytes memory runtime = vm.getDeployedCode("Staker.sol:Staker");
        assertEq(address(staker).code, runtime);
        // The runtime reads no immutable, so it is the same for every owner
        // and on every chain.
        assertEq(_deployStaker(makeAddr("another owner")).code, runtime);
        vm.chainId(8453);
        assertEq(_deployStaker(makeAddr("a Base owner")).code, runtime);
    }

    function testOwnerSaltAndCodeFixTheAddress() public {
        assertEq(staker.owner(), owner);
        assertEq(address(staker), vm.computeCreate2Address(SALT, keccak256(initCode.forOwner(owner))));
        // Another owner is another Staker.
        assertTrue(_deployStaker(makeAddr("another owner")) != address(staker));
        assertEq(_deployStaker(LOCAL_OWNER), LOCAL_STAKER);
    }

    function testDeploymentFactsRecordTheVendoredStaker() public view {
        string memory deployments = vm.readFile("deployments/addresses.json");
        assertEq(vm.parseJsonBytes32(deployments, ".contracts.sliceStaker.salt"), SALT);
        assertEq(vm.parseJsonAddress(deployments, ".development.sliceStaker.owner"), LOCAL_OWNER);
        assertEq(vm.parseJsonAddress(deployments, ".development.sliceStaker.address"), LOCAL_STAKER);
        assertEq(
            vm.parseJsonBytes32(deployments, ".development.sliceStaker.initCodeHash"),
            keccak256(initCode.forOwner(LOCAL_OWNER))
        );

        // Slice's multisig, the production owner, does not exist yet; once it is
        // recorded, its Staker's facts derive from the same init code.
        if (_isNull(deployments, ".contracts.sliceStaker.owner")) {
            assertTrue(_isNull(deployments, ".contracts.sliceStaker.address"));
            assertTrue(_isNull(deployments, ".contracts.sliceStaker.initCodeHash"));
        } else {
            bytes32 initCodeHash =
                keccak256(initCode.forOwner(vm.parseJsonAddress(deployments, ".contracts.sliceStaker.owner")));
            assertEq(vm.parseJsonBytes32(deployments, ".contracts.sliceStaker.initCodeHash"), initCodeHash);
            assertEq(
                vm.parseJsonAddress(deployments, ".contracts.sliceStaker.address"),
                vm.computeCreate2Address(SALT, initCodeHash)
            );
        }

        // Every chain's observed runtime is the vendored Staker's.
        bytes32 runtimeHash = keccak256(vm.getDeployedCode("Staker.sol:Staker"));
        uint256[] memory chainIds = vm.parseJsonUintArray(deployments, ".supportedChainIds");
        for (uint256 i = 0; i < chainIds.length; i++) {
            string memory key = string.concat(".chains.", vm.toString(chainIds[i]), ".runtimeCodeHashes.sliceStaker");
            if (!_isNull(deployments, key)) assertEq(vm.parseJsonBytes32(deployments, key), runtimeHash);
        }
    }

    function _isNull(string memory json, string memory key) private pure returns (bool) {
        return keccak256(bytes(vm.parseJsonString(json, key))) == keccak256("null");
    }

    function testOnlyTheOwnerApprovesFactories() public {
        vm.expectRevert(Ownable.Unauthorized.selector);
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
        bytes memory accountInitCode = abi.encodePacked(
            address(staker), abi.encodeCall(Staker.deployWithFactory, (KERNEL_FACTORY, _kernelDeployment(3)))
        );

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.SenderAddressResult.selector, expected));
        ENTRY_POINT.getSenderAddress(accountInitCode);
    }

    function testRefusesFactoriesItHasNotApproved() public {
        vm.expectRevert(NotApprovedFactory.selector);
        staker.deployWithFactory(KERNEL_FACTORY, _kernelDeployment(0));

        vm.startPrank(owner);
        staker.approveFactory(KERNEL_FACTORY, true);
        staker.approveFactory(KERNEL_FACTORY, false);
        vm.stopPrank();
        vm.expectRevert(NotApprovedFactory.selector);
        staker.deployWithFactory(KERNEL_FACTORY, _kernelDeployment(0));

        address account = IKernelFactory(KERNEL_FACTORY).getAddress(packages, 0);
        assertEq(account.code.length, 0);
    }

    function testOwnerStakesOnEntryPoint() public {
        vm.deal(address(this), 1 ether);
        vm.expectRevert(Ownable.Unauthorized.selector);
        staker.stake{value: 1 ether}(ENTRY_POINT, 1 days);

        vm.deal(owner, 1 ether);
        vm.prank(owner);
        staker.stake{value: 1 ether}(ENTRY_POINT, 1 days);
        IStakeManager.DepositInfo memory info = ENTRY_POINT.getDepositInfo(address(staker));
        assertTrue(info.staked);
        assertEq(info.stake, 1 ether);
        assertEq(info.unstakeDelaySec, 1 days);

        vm.expectRevert(Ownable.Unauthorized.selector);
        staker.unlockStake(ENTRY_POINT);
        address payable recipient = payable(makeAddr("recipient"));
        vm.startPrank(owner);
        staker.unlockStake(ENTRY_POINT);
        vm.warp(block.timestamp + 1 days);
        staker.withdrawStake(ENTRY_POINT, recipient);
        vm.stopPrank();
        assertEq(recipient.balance, 1 ether);
        assertEq(ENTRY_POINT.getDepositInfo(address(staker)).stake, 0);
    }
}
