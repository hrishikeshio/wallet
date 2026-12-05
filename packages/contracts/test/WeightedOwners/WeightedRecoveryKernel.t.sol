// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {WeightedSigner} from "../../src/signers/WeightedSigner.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {ScopedCallPolicy} from "../../src/policies/ScopedCallPolicy.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsTestSigner} from "../utils/LeanSphincsTestSigner.sol";
import {GuardianSignatures} from "./GuardianSignatures.sol";
import {WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";

/// @dev Slice ID's recovery permission on Kernel v4: ScopedCallPolicy admitting the proposal and
///      the root's rotation, TimelockPolicy, and WeightedSigner holding the guardians, Ethereum
///      keys, under the salt of the setup's generation (zero for the first).
contract WeightedRecoveryKernelTest is WeightedOwnersFixture {
    uint256 private constant GUARDIAN_A = 0x6a01;
    uint256 private constant GUARDIAN_B = 0x6a02;
    uint256 private constant GUARDIAN_C = 0x6a03;

    TimelockPolicy private timelock;
    ScopedCallPolicy private calls;
    KernelInstall[] private packages;
    address private account;
    LeanSphincsVerifier private leanVerifier;
    LeanSphincsTestSigner private lean;
    /// @dev The key pair guardian's composite key.
    bytes private keyPair;

    function setUp() public {
        _deployKernelV4();
        _owners();
        timelock = new TimelockPolicy();
        calls = new ScopedCallPolicy();
        _create(_config(ALICE, 0));
    }

    function testExistingGuardiansRecoverWeightedRootAfterDelayOnTwoChains() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(true);
        _finalize(propose, ALICE, _configHash(ALICE, 0));
        _finalize(execute, ALICE, _configHash(ALICE, 0));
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
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
            _submit(execute);
            vm.warp(afterTime + 1);
            _submit(execute);
            assertEq(validator.configurationHash(account), _configHash(CAROL, 1));
            (uint24 oldWeight,,) = validator.owners(_owner(BOB, 1), account);
            (uint24 newWeight,,) = validator.owners(_owner(CAROL, 1), account);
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

        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(false);
        _finalize(propose, ALICE, _configHash(ALICE, 0));
        _finalize(execute, ALICE, _configHash(ALICE, 0));
        _submit(propose);
        vm.warp(block.timestamp + 3 days + 1);
        _submit(execute);

        assertEq(validator.configurationHash(account), _configHash(CAROL, 1));
        (uint24 weight,,) = validator.owners(_owner(CAROL, 1), account);
        assertEq(weight, 1);
        PackedUserOperation memory op = _op(account, _rootNonce(1, false), "", _single(address(0xBEEF), 0, ""));
        op.signature = _rootSignature(op, CAROL, 1, _configHash(CAROL, 1));
        _submit(op);
    }

    /// @dev Two of three guardians recover a counterfactual account on every chain: one approves
    ///      each operation's proposal, the other signs it last, binding its hash, and the same two
    ///      replayable operations run on both chains.
    function testTwoOfThreeGuardiansRecoverOnTwoChains() public {
        bytes memory guardians = _threeGuardians(2, bytes32(0));
        _create(guardians);
        bytes32 configuration = keccak256(guardians);
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(true);
        _approveAndFinalize(propose, GUARDIAN_A, GUARDIAN_C, configuration);
        _approveAndFinalize(execute, GUARDIAN_A, GUARDIAN_C, configuration);

        uint256 snapshot = vm.snapshotState();
        uint256[2] memory chains = [uint256(1), uint256(8453)];
        for (uint256 i; i < chains.length; i++) {
            vm.revertToState(snapshot);
            vm.chainId(chains[i]);
            _submit(propose);
            assertEq(signer.configurationHash(ID, account), configuration);
            vm.warp(block.timestamp + 3 days + 1);
            _submit(execute);
            assertEq(validator.configurationHash(account), _configHash(CAROL, 1));
        }
    }

    /// @dev One guardian's weight below the threshold proposes nothing, alone or approving twice
    ///      under the final signature: the final signer counts once.
    function testOneGuardianBelowTheThresholdCannotPropose() public {
        bytes memory guardians = _threeGuardians(2, bytes32(0));
        _create(guardians);
        bytes32 configuration = keccak256(guardians);
        (PackedUserOperation memory propose,) = _recovery(true);

        _finalize(propose, GUARDIAN_B, configuration);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(propose);

        _approveAndFinalize(propose, GUARDIAN_B, GUARDIAN_B, configuration);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(propose);
    }

    /// @dev A guardian that is a key pair, as Slice ID sets one up from a recovery code: one composite key, 2 of 2, of
    ///      the code's secp256k1 key (an address member) and its leanSPHINCS key, at weight 1 under the threshold 1.
    ///      Both keys sign each operation's final hash in its one approval, and it recovers; neither key alone does,
    ///      as a guardian of its own or within the key pair's approval.
    function testAKeyPairGuardianRecoversWithBothKeysAndNotWithOne() public {
        bytes32 configuration = _createWithKeyPair();
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(true);
        (bytes memory ecdsa, bytes memory leanSphincs) = _keyPairEntries(propose, configuration);
        bytes32 finalHash = GuardianSignatures.finalDigest(address(signer), _signingHash(propose), configuration, true);
        bytes[4] memory alone = [
            GuardianSignatures.sign(GUARDIAN_A, finalHash),
            _keyApproval(
                address(leanVerifier), abi.encodePacked(lean.publicKey()), _leanSphincsSignature(lean, finalHash)
            ),
            _keyApproval(COMPOSITE_KEY_VERIFIER, keyPair, ecdsa),
            _keyApproval(COMPOSITE_KEY_VERIFIER, keyPair, leanSphincs)
        ];
        for (uint256 i; i < alone.length; i++) {
            propose.signature = _permissionSignature(2, alone[i]);
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
            _submit(propose);
        }

        propose.signature =
            _permissionSignature(2, _keyApproval(COMPOSITE_KEY_VERIFIER, keyPair, bytes.concat(ecdsa, leanSphincs)));
        _submit(propose);
        (ecdsa, leanSphincs) = _keyPairEntries(execute, configuration);
        execute.signature =
            _permissionSignature(2, _keyApproval(COMPOSITE_KEY_VERIFIER, keyPair, bytes.concat(ecdsa, leanSphincs)));
        vm.warp(block.timestamp + 3 days + 1);
        _submit(execute);
        assertEq(validator.configurationHash(account), _configHash(CAROL, 1));
    }

    /// @dev Creates the account with the key pair guardian alone, returning the guardians' configuration hash.
    function _createWithKeyPair() private returns (bytes32) {
        vm.pauseGasMetering();
        leanVerifier = new LeanSphincsVerifier();
        lean = new LeanSphincsTestSigner(keccak256("recovery code"));
        vm.resumeGasMetering();
        bytes[] memory members = new bytes[](2);
        members[0] = abi.encodePacked(vm.addr(GUARDIAN_A));
        members[1] = abi.encodePacked(address(leanVerifier), lean.publicKey());
        keyPair = _compositeKey(2, members, "");
        address[] memory guardians = new address[](1);
        uint24[] memory weights = new uint24[](1);
        (guardians[0], weights[0]) = (_compositeId(keyPair), 1);
        bytes memory guardianConfig = GuardianSignatures.config(guardians, weights, 1, bytes32(0));
        _create(guardianConfig);
        return keccak256(guardianConfig);
    }

    /// @dev The key pair's two entries over `op`'s final hash: its secp256k1 key's, then its leanSPHINCS key's.
    function _keyPairEntries(PackedUserOperation memory op, bytes32 configuration)
        private
        returns (bytes memory ecdsa, bytes memory leanSphincs)
    {
        bytes32 digest = _compositeDigest(
            COMPOSITE_KEY_VERIFIER,
            GuardianSignatures.finalDigest(address(signer), _signingHash(op), configuration, true)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GUARDIAN_A, digest);
        ecdsa = _compositeEntry(0, abi.encodePacked(r, s, v));
        leanSphincs = _compositeEntry(1, _leanSphincsSignature(lean, digest));
    }

    /// @dev Approvals bind the configuration hash: the same guardians under another generation's
    ///      salt sign for another configuration, which this account doesn't hold. An approval
    ///      before the last then recovers no guardian, and the signer reverts; a last one alone
    ///      fails softly.
    function testApprovalsForAnotherGenerationOfTheSameGuardiansFail() public {
        bytes memory guardians = _threeGuardians(2, bytes32(0));
        _create(guardians);
        bytes32 other = keccak256(_threeGuardians(2, bytes32(uint256(1))));
        (PackedUserOperation memory propose,) = _recovery(true);
        _approveAndFinalize(propose, GUARDIAN_A, GUARDIAN_C, other);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(WeightedSigner.ZeroWeightSigner.selector)
            )
        );
        _submit(propose);

        _create(_config(ALICE, 0));
        (propose,) = _recovery(true);
        _finalize(propose, ALICE, keccak256(_config(ALICE, 0, bytes32(uint256(1)))));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(propose);
    }

    /// @dev The wallet SDK's guardian approvals (`protocol/recoveryGuardians.test.ts`) for the same
    ///      inputs: keys 0xA11CE, 0xB0B and 0xC0C at weight 1 and threshold 2 under the first
    ///      generation's salt, permission 0x5ec0e7ed of account 0xacc0, a replayable nonce, on
    ///      chain 8453 and WeightedSigner's manifest address.
    function testGuardianDigestsAreTheSdks() public {
        vm.chainId(8453);
        address module =
            vm.parseJsonAddress(vm.readFile("deployments/addresses.json"), ".contracts.weightedSigner.address");
        uint256[] memory keys = new uint256[](3);
        (keys[0], keys[1], keys[2]) = (0xA11CE, 0xB0B, 0xC0C);
        keys = GuardianSignatures.sortByAddress(keys);
        address[] memory guardians = new address[](3);
        uint24[] memory weights = new uint24[](3);
        for (uint256 i; i < keys.length; i++) {
            guardians[i] = vm.addr(keys[i]);
            weights[i] = 1;
        }
        bytes32 configuration = keccak256(GuardianSignatures.config(guardians, weights, 2, bytes32(0)));
        assertEq(configuration, 0xa5abc3874b84660be9cfd22be90794258e9fba85dc5d23902dc3a69dee8b99b1);
        uint256 nonce = uint256(0x40) << 248 | uint256(0x02) << 240 | uint256(0x5ec0e7ed) << 208 | 7;
        assertEq(
            GuardianSignatures.proposalDigest(
                module, address(0xacc0), bytes32(bytes4(0x5ec0e7ed)), hex"e9ae5c53", nonce, configuration
            ),
            0xe4e6b8f83699541ed251e6d454d9eeb1c5e7b7772f5b8629e9f1c3a53c835e0e
        );
        assertEq(
            GuardianSignatures.finalDigest(module, keccak256("operation"), configuration, true),
            0x709e3e1e11a0e68e35bf6d72599b558f42429a39e63728d750a8b7afb5a531af
        );
    }

    /// @dev The account `packages` create, with BOB's passkey as its root and `guardianConfig`'s
    ///      guardians as its recovery.
    function _create(bytes memory guardianConfig) private {
        delete packages;
        packages.push(_rootInstall(address(validator), _config(BOB, 1)));
        KernelInstall[3] memory recovery =
            _recoveryPackages(address(calls), address(timelock), address(signer), guardianConfig);
        for (uint256 i; i < recovery.length; i++) {
            packages.push(recovery[i]);
        }
        account = _accountAddress(packages, 0);
    }

    /// @dev The three guardians at weight 1 each, in ascending order, as the SDK installs them.
    function _threeGuardians(uint24 threshold, bytes32 salt) private pure returns (bytes memory) {
        uint256[] memory keys = new uint256[](3);
        (keys[0], keys[1], keys[2]) = (GUARDIAN_A, GUARDIAN_B, GUARDIAN_C);
        keys = GuardianSignatures.sortByAddress(keys);
        address[] memory guardians = new address[](3);
        uint24[] memory weights = new uint24[](3);
        for (uint256 i; i < keys.length; i++) {
            guardians[i] = vm.addr(keys[i]);
            weights[i] = 1;
        }
        return GuardianSignatures.config(guardians, weights, threshold, salt);
    }

    /// @dev The creation (deploying the account when `deploy`) and the execution, unsigned, both
    ///      replayable on the recovery permission's own nonces.
    function _recovery(bool deploy)
        private
        view
        returns (PackedUserOperation memory propose, PackedUserOperation memory execute)
    {
        execute = _op(account, _permissionNonce(PERMISSION, 1, true), "", _rotation());
        propose = _op(
            account,
            _permissionNonce(PERMISSION, 0, true),
            deploy ? _initCode(packages, 0) : bytes(""),
            _single(
                address(timelock),
                0,
                abi.encodeCall(TimelockPolicy.createProposal, (ID, execute.callData, execute.nonce))
            )
        );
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

    /// @dev `key` alone signs `op` last, under `configuration`.
    function _finalize(PackedUserOperation memory op, uint256 key, bytes32 configuration) private view {
        op.signature = _permissionSignature(
            2,
            GuardianSignatures.sign(
                key, GuardianSignatures.finalDigest(address(signer), _signingHash(op), configuration, true)
            )
        );
    }

    /// @dev `approver` approves `op`'s proposal, then `finalizer` signs it last, under `configuration`.
    function _approveAndFinalize(
        PackedUserOperation memory op,
        uint256 approver,
        uint256 finalizer,
        bytes32 configuration
    ) private view {
        op.signature = _permissionSignature(
            2,
            bytes.concat(
                GuardianSignatures.sign(
                    approver,
                    GuardianSignatures.proposalDigest(
                        address(signer), op.sender, ID, op.callData, op.nonce, configuration
                    )
                ),
                GuardianSignatures.sign(
                    finalizer, GuardianSignatures.finalDigest(address(signer), _signingHash(op), configuration, true)
                )
            )
        );
    }
}
