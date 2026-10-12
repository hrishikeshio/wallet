// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LibZip} from "solady/utils/LibZip.sol";
import {Erc6492BootstrapFactory, KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";

contract KernelFactoryMock {
    address internal constant EXPECTED_ACCOUNT = 0x1111111111111111111111111111111111111111;

    function deploy(KernelInstall[] calldata, uint256) external payable returns (address account) {
        return EXPECTED_ACCOUNT;
    }
}

/// @dev Stands where the mocked factory says the account is: it records who called it with
///      what, and refuses one call with an error of its own.
contract AccountMock {
    error Refused(uint256 code);

    address public caller;
    bytes public received;
    uint256 public value;

    function take(bytes calldata data) external payable {
        (caller, received, value) = (msg.sender, data, msg.value);
    }

    function refuse() external pure {
        revert Refused(7);
    }
}

contract Erc6492BootstrapFactoryTest is Test {
    address internal constant EXPECTED_ACCOUNT = 0x1111111111111111111111111111111111111111;

    Erc6492BootstrapFactory internal bootstrap;

    function setUp() public {
        bootstrap = new Erc6492BootstrapFactory();
        vm.etch(bootstrap.KERNEL_FACTORY(), type(KernelFactoryMock).runtimeCode);
        vm.etch(EXPECTED_ACCOUNT, type(AccountMock).runtimeCode);
    }

    /// @dev The whole preparation arrives compressed: the account's creation, then one call to
    ///      the account the factory answered. The call is the helper's own, with no value.
    function testCreatesTheAccountThenCallsItFromCompressedInput() public {
        KernelInstall[] memory packages = new KernelInstall[](1);
        packages[0] =
            KernelInstall({moduleType: 1, module: address(0x1234), moduleData: new bytes(2_000), internalData: hex""});
        bytes memory call = abi.encodeCall(AccountMock.take, (hex"a11ce0"));
        bytes memory preparation = abi.encodeCall(bootstrap.deployAndCall, (packages, 7, call));
        bytes memory compressed = LibZip.cdCompress(preparation);
        assertLt(compressed.length, preparation.length / 10);

        vm.prank(address(0xcafe));
        (bool success, bytes memory result) = address(bootstrap).call(compressed);

        assertTrue(success);
        assertEq(abi.decode(result, (address)), EXPECTED_ACCOUNT);
        assertEq(AccountMock(EXPECTED_ACCOUNT).caller(), address(bootstrap));
        assertEq(AccountMock(EXPECTED_ACCOUNT).received(), hex"a11ce0");
        assertEq(AccountMock(EXPECTED_ACCOUNT).value(), 0);
        // Uncompressed, the same.
        (success,) = address(bootstrap).call(preparation);
        assertTrue(success);
    }

    /// @dev A call the account refuses fails the preparation with the account's own error, as
    ///      the plain call would: a verifier's simulation sees the same failure.
    function testACallTheAccountRefusesFailsWithTheAccountsError() public {
        KernelInstall[] memory packages = new KernelInstall[](0);
        bytes memory preparation =
            abi.encodeCall(bootstrap.deployAndCall, (packages, 0, abi.encodeCall(AccountMock.refuse, ())));
        for (uint256 compressed = 0; compressed < 2; compressed++) {
            (bool success, bytes memory result) =
                address(bootstrap).call(compressed == 1 ? LibZip.cdCompress(preparation) : preparation);
            assertFalse(success);
            assertEq(result, abi.encodeWithSelector(AccountMock.Refused.selector, 7));
        }
    }

    /// @dev It keeps nothing and takes no value for the call: no storage is written, and a
    ///      preparation sent with value is refused.
    function testItIsStatelessAndTakesNoValueForTheCall() public {
        KernelInstall[] memory packages = new KernelInstall[](0);
        bytes memory preparation =
            abi.encodeCall(bootstrap.deployAndCall, (packages, 0, abi.encodeCall(AccountMock.take, (hex""))));
        vm.record();
        (bool success,) = address(bootstrap).call(LibZip.cdCompress(preparation));
        assertTrue(success);
        (, bytes32[] memory writes) = vm.accesses(address(bootstrap));
        assertEq(writes.length, 0);

        vm.deal(address(this), 1 ether);
        (success,) = address(bootstrap).call{value: 1}(preparation);
        assertFalse(success);
    }

    function testForwardsCompressedCanonicalKernelV4Deployment() public {
        KernelInstall[] memory packages = new KernelInstall[](1);
        packages[0] =
            KernelInstall({moduleType: 1, module: address(0x1234), moduleData: new bytes(2_000), internalData: hex""});
        bytes memory factoryData = abi.encodeCall(bootstrap.deploy, (packages, 7));
        bytes memory compressed = LibZip.cdCompress(factoryData);

        assertLt(compressed.length, factoryData.length / 10);
        (bool success, bytes memory result) = address(bootstrap).call(compressed);

        assertTrue(success);
        assertEq(abi.decode(result, (address)), 0x1111111111111111111111111111111111111111);
    }

    function testPinsCanonicalDeploymentAddress() public view {
        bytes32 salt = keccak256("slice.kernel.erc6492-bootstrap-factory.v1");
        assertEq(
            vm.computeCreate2Address(salt, keccak256(type(Erc6492BootstrapFactory).creationCode)),
            0x2A0937A0b159B78E0c28944d98a96685882E9c40
        );
    }

    function testTargetsPinnedKernelFactory() public view {
        assertEq(bootstrap.KERNEL_FACTORY(), 0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d);
    }
}
