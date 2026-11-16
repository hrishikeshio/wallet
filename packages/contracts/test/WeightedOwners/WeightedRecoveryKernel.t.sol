// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {WeightedECDSASigner} from "../../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {ScopedCallPolicy, Permission, ParamRule, CallType} from "../../src/policies/ScopedCallPolicy.sol";
import {GuardianSignatures} from "../WeightedECDSASigner/GuardianSignatures.sol";
import {WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";

contract WeightedRecoveryKernelTest is WeightedOwnersFixture {
    TimelockPolicy private timelock;
    WeightedECDSASigner private guardians;
    ScopedCallPolicy private calls;
    KernelInstall[] private packages;
    address private account;

    function setUp() public {
        _deployKernelV4();
        _owners();
        timelock = new TimelockPolicy();
        guardians = new WeightedECDSASigner();
        calls = new ScopedCallPolicy();
        packages.push(_rootInstall(address(validator), _config(BOB, 1)));
        Permission[] memory rules = new Permission[](3);
        rules[0] = _allow(address(timelock), TimelockPolicy.createProposal.selector);
        rules[1] = _allow(address(validator), WeightedValidator.onUninstall.selector);
        rules[2] = _allow(address(validator), WeightedValidator.onInstall.selector);
        packages.push(_policyInstall(PERMISSION, address(calls), abi.encode(rules)));
        packages.push(
            _policyInstall(PERMISSION, address(timelock), abi.encode(uint48(3 days), uint48(30 days), address(0)))
        );
        packages.push(_signerInstall(PERMISSION, address(guardians), _guardianConfig(ALICE, 0)));
        account = _accountAddress(packages, 0);
    }

    function testExistingGuardiansRecoverWeightedRootAfterDelayOnTwoChains() public {
        PackedUserOperation memory execute = _op(account, _permissionNonce(PERMISSION, 1, true), "", _rotation());
        PackedUserOperation memory propose = _op(
            account,
            _permissionNonce(PERMISSION, 0, true),
            _initCode(packages, 0),
            _single(
                address(timelock),
                0,
                abi.encodeCall(TimelockPolicy.createProposal, (ID, execute.callData, execute.nonce))
            )
        );
        _sign(execute);
        _sign(propose);
        uint256 snapshot = vm.snapshotState();
        uint256[2] memory chains = [uint256(1), uint256(8453)];
        for (uint256 i; i < chains.length; i++) {
            vm.revertToState(snapshot);
            vm.chainId(chains[i]);
            _submit(propose);
            (TimelockPolicy.ProposalStatus status, uint256 afterTime,) =
                timelock.getProposal(account, execute.callData, execute.nonce, ID, account);
            assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Pending));
            assertEq(afterTime, block.timestamp + 3 days);
            vm.expectRevert();
            _submit(execute);
            vm.warp(afterTime + 1);
            _submit(execute);
            assertEq(validator.configurationHash(account), _configHash(CAROL, 1));
            (uint24 oldWeight,) = validator.guardian(_owner(BOB, 1), account);
            (uint24 newWeight,) = validator.guardian(_owner(CAROL, 1), account);
            assertEq(oldWeight, 0);
            assertEq(newWeight, 1);
            PackedUserOperation memory op = _op(account, 0, "", _single(address(0xBEEF), 0, ""));
            op.signature = _rootSignature(op, BOB, 1, _configHash(CAROL, 1));
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _submit(op);
            op.signature = _rootSignature(op, CAROL, 1, _configHash(CAROL, 1));
            _submit(op);
        }
    }

    /// @dev A root left empty (here by a lone `onUninstall` of its own) still recovers with one
    ///      proposal: the rotation's `onUninstall` of the empty configuration is a no-op.
    function testRecoveryRestoresARootLeftEmpty() public {
        kernelFactory.deploy(packages, 0);
        PackedUserOperation memory empty =
            _op(account, 0, "", _single(address(validator), 0, abi.encodeCall(WeightedValidator.onUninstall, (""))));
        empty.signature = _rootSignature(empty, BOB, 1, _configHash(BOB, 1));
        _submit(empty);
        assertFalse(validator.isInitialized(account));

        PackedUserOperation memory execute = _op(account, _permissionNonce(PERMISSION, 1, true), "", _rotation());
        PackedUserOperation memory propose = _op(
            account,
            _permissionNonce(PERMISSION, 0, true),
            "",
            _single(
                address(timelock),
                0,
                abi.encodeCall(TimelockPolicy.createProposal, (ID, execute.callData, execute.nonce))
            )
        );
        _sign(execute);
        _sign(propose);
        _submit(propose);
        vm.warp(block.timestamp + 3 days + 1);
        _submit(execute);

        assertEq(validator.configurationHash(account), _configHash(CAROL, 1));
        (uint24 weight,) = validator.guardian(_owner(CAROL, 1), account);
        assertEq(weight, 1);
        PackedUserOperation memory op = _op(account, _rootNonce(1, false), "", _single(address(0xBEEF), 0, ""));
        op.signature = _rootSignature(op, CAROL, 1, _configHash(CAROL, 1));
        _submit(op);
    }

    function _allow(address target, bytes4 selector) private pure returns (Permission memory) {
        return Permission(CallType.wrap(0), target, selector, 0, new ParamRule[](0));
    }

    function _rotation() private view returns (bytes memory) {
        address[] memory targets = new address[](2);
        targets[0] = address(validator);
        targets[1] = address(validator);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(WeightedValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WeightedValidator.onInstall, (_config(CAROL, 1)));
        return _batch(targets, data);
    }

    function _sign(PackedUserOperation memory op) private view {
        op.signature = _permissionSignature(
            2,
            GuardianSignatures.sign(
                ALICE, GuardianSignatures.finalDigest(address(guardians), _signingHash(op), 1, true)
            )
        );
    }
}
