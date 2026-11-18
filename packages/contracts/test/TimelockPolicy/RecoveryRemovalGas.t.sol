// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IRecoverySignerRemoval {
    function uninstallModule(uint256 moduleType, address module, bytes calldata data) external payable;
    function isModuleInstalled(uint256 moduleType, address module, bytes calldata data) external view returns (bool);
    function installModule(KernelInstall[] calldata installs) external payable;
    function onUninstall(bytes calldata data) external payable;
}

contract RecoveryRemovalGasTest is KernelV4Harness {
    bytes4 private constant PERMISSION_ID = 0x7ec0ae42;
    bytes32 private constant ID = bytes32(PERMISSION_ID);
    uint256 private constant ROOT_KEY = 0xA11CE;
    WeightedSigner private signer;
    WeightedValidator private root;
    address private account;
    KernelInstall private signerInstall;
    bytes private guardianData;

    function setUp() public {
        _deployKernelV4();
        signer = new WeightedSigner();
        root = new WeightedValidator();
        // The SDK admits up to sixteen guardians. These are committed in
        // setup, so deletion costs use clean storage, as in a later transaction.
        address[] memory guardians = new address[](16);
        uint24[] memory weights = new uint24[](16);
        for (uint256 i; i < guardians.length; i++) {
            guardians[i] = address(uint160(0x100 + i));
            weights[i] = 1;
        }
        KernelInstall[] memory installs = new KernelInstall[](2);
        installs[0] = _rootInstall(address(root), _passkeyRootData(ROOT_KEY));
        guardianData = abi.encode(guardians, weights, uint24(1), bytes32(0));
        installs[1] = _signerInstall(PERMISSION_ID, address(signer), guardianData);
        signerInstall = installs[1];
        account = kernelFactory.deploy(installs, 0);
    }

    function testSuccessfulOwnerRemovalCanLeaveGuardianConfigAtInsufficientGas() public {
        bytes memory removal = abi.encodeCall(
            IRecoverySignerRemoval.uninstallModule,
            (
                signerInstall.moduleType,
                signerInstall.module,
                abi.encode(signerInstall.moduleData, signerInstall.internalData)
            )
        );
        PackedUserOperation memory op = _op(account, _rootNonce(0, false), "", _single(account, 0, removal));
        op.accountGasLimits = bytes32(uint256(3_000_000) << 128 | 143_000);
        op.signature = _passkeyRootSignature(address(root), op, ROOT_KEY);
        _submit(op);
        assertFalse(
            IRecoverySignerRemoval(account).isModuleInstalled(6, address(signer), abi.encodePacked(PERMISSION_ID))
        );
        (uint24 totalWeight,,) = signer.weightedStorage(ID, account);
        assertEq(totalWeight, 16);

        KernelInstall[] memory reinstall = new KernelInstall[](1);
        reinstall[0] = signerInstall;
        address[] memory targets = new address[](2);
        targets[0] = address(signer);
        targets[1] = account;
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(IRecoverySignerRemoval.onUninstall, (bytes.concat(ID)));
        calls[1] = abi.encodeCall(IRecoverySignerRemoval.installModule, (reinstall));
        op = _op(account, _rootNonce(1, false), "", _batch(targets, calls));
        op.signature = _passkeyRootSignature(address(root), op, ROOT_KEY);
        _submit(op);
        assertTrue(
            IRecoverySignerRemoval(account).isModuleInstalled(6, address(signer), abi.encodePacked(PERMISSION_ID))
        );
        assertEq(signer.configurationHash(ID, account), keccak256(guardianData));
    }
}
