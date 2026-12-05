// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {CallRecorder} from "../utils/KernelV4Harness.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {LeanSphincsTestSigner} from "../utils/LeanSphincsTestSigner.sol";
import {WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

/// @notice Accounts whose devices each need a passkey and a leanSPHINCS key, on Kernel v4 and EntryPoint 0.9. A device
///         is one root owner, at weight 1 under the root's threshold 1: an ERC-7913 signer of CompositeKeyVerifier
///         whose key is 2 of 2, the passkey's P-256 signer and the leanSPHINCS signer. Its approval is one, and its
///         signature holds both keys' signatures of the same hash, the operation's final one, fees included. Neither
///         key is an owner, so no number of keys of one kind acts, whatever devices the root holds.
contract LeanSphincsKernelTest is WeightedOwnersFixture {
    LeanSphincsVerifier private verifier;
    LeanSphincsTestSigner private leanSphincs;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;
    bytes32 private configuration;

    function setUp() public {
        _deployKernelV4();
        _owners();
        verifier = new LeanSphincsVerifier();
        leanSphincs = _leanSphincsKey(keccak256("leanSPHINCS account key"));
        recorder = new CallRecorder();
        bytes memory data = _rootOf(_device(BOB, leanSphincs), bytes32(0));
        configuration = keccak256(data);
        packages.push(_rootInstall(address(validator), data));
        account = _accountAddress(packages, 0);
    }

    // ==================== both are needed ====================

    function test_bothKeysCreateTheAccountAndActAtOnce() public {
        PackedUserOperation memory op = _op(account, 0, _initCode(packages, 0), _record());
        op.signature = _signed(BOB, leanSphincs, _final(op, configuration));
        _submit(op);
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
        (uint24 total, uint24 threshold,, uint16 count) = validator.weightedStorage(account);
        assertEq(total, 1);
        assertEq(threshold, 1);
        assertEq(count, 1);
        (uint24 weight,,) = validator.owners(_device(BOB, leanSphincs), account);
        assertEq(weight, 1);
    }

    function test_neitherKeyActsAlone() public {
        kernelFactory.deploy(packages, 0);
        PackedUserOperation memory op = _op(account, 0, "", _record());
        bytes32 finalHash = _final(op, configuration);
        // Neither key is an owner of its own.
        _refused(op, _approval(BOB, 1, finalHash));
        _refused(op, _leanApproval(leanSphincs, finalHash));
        // Nor does the device's approval count with one of its keys' signatures.
        (bytes memory deviceKey, bytes memory passkey, bytes memory lean) = _entries(BOB, leanSphincs, finalHash);
        _refused(op, _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, passkey));
        _refused(op, _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, lean));
        assertEq(recorder.callCount(), 0);
    }

    /// @dev The order of a device's keys is the device's: one whose leanSPHINCS key comes first acts too. Its
    ///      signatures follow its keys' order, and the other order is refused.
    function test_eitherKeyCanComeFirstInADevice() public {
        bytes[] memory members = new bytes[](2);
        (members[0], members[1]) = (_leanSphincsMember(address(verifier), leanSphincs.publicKey()), _passkeyMember(BOB));
        bytes memory leanFirst = _compositeKey(2, members, "");
        bytes memory data = _rootOf(_compositeId(leanFirst), bytes32(0));
        KernelInstall[] memory installs = new KernelInstall[](1);
        installs[0] = _rootInstall(address(validator), data);
        address other = kernelFactory.deploy(installs, 0);

        PackedUserOperation memory op = _op(other, 0, "", _record());
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, _final(op, keccak256(data)));
        bytes memory lean = _compositeEntry(0, _leanSphincsSignature(leanSphincs, digest));
        bytes memory passkey =
            _compositeEntry(1, _passkeySignature(BOB, digest, _authenticatorData(), _clientDataTail()));
        _refused(op, _keyApproval(COMPOSITE_KEY_VERIFIER, leanFirst, bytes.concat(passkey, lean)));
        op.signature = _keyApproval(COMPOSITE_KEY_VERIFIER, leanFirst, bytes.concat(lean, passkey));
        _submit(op);
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), other);
    }

    /// @dev Both keys sign the operation's final hash, fees included: a passkey's forger can't reprice an operation the
    ///      device signed, since the leanSPHINCS key's signature holds for the signed operation alone.
    function test_aSignedOperationCannotBeRepriced() public {
        kernelFactory.deploy(packages, 0);
        PackedUserOperation memory op = _op(account, 0, "", _record());
        (bytes memory deviceKey, bytes memory passkey, bytes memory lean) =
            _entries(BOB, leanSphincs, _final(op, configuration));
        op.preVerificationGas += 1;
        _refused(op, _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, bytes.concat(passkey, lean)));
        // The forger signs the repriced operation again with the passkey; the leanSPHINCS half doesn't follow.
        bytes32 repriced = _compositeDigest(COMPOSITE_KEY_VERIFIER, _final(op, configuration));
        passkey = _compositeEntry(0, _passkeySignature(BOB, repriced, _authenticatorData(), _clientDataTail()));
        _refused(op, _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, bytes.concat(passkey, lean)));
        assertEq(recorder.callCount(), 0);
    }

    /// @dev The leanSPHINCS key never signs a proposal apart from the fees: its signature of the operation's proposal
    ///      gives a passkey's forger nothing to reprice the operation with.
    function test_theLeanSphincsKeySignsTheFees() public {
        kernelFactory.deploy(packages, 0);
        PackedUserOperation memory op = _op(account, 0, "", _record());
        bytes memory deviceKey = _deviceKey(BOB, address(verifier), leanSphincs.publicKey());
        bytes32 proposal = _proposal(address(validator), false, op, 0, configuration);
        bytes memory lean =
            _compositeEntry(1, _leanSphincsSignature(leanSphincs, _compositeDigest(COMPOSITE_KEY_VERIFIER, proposal)));
        op.preVerificationGas += 1;
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, _final(op, configuration));
        bytes memory passkey =
            _compositeEntry(0, _passkeySignature(BOB, digest, _authenticatorData(), _clientDataTail()));
        _refused(op, _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, bytes.concat(passkey, lean)));
        assertEq(recorder.callCount(), 0);
    }

    function test_messagesNeedBothToo() public {
        kernelFactory.deploy(packages, 0);
        bytes32 bound = _rootMessage(keccak256("hash"), configuration);
        (bytes memory deviceKey, bytes memory passkey, bytes memory lean) = _entries(BOB, leanSphincs, bound);
        vm.startPrank(account);
        assertEq(
            validator.isValidSignatureWithSender(
                address(this),
                keccak256("hash"),
                _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, bytes.concat(passkey, lean))
            ),
            MAGIC
        );
        assertEq(
            validator.isValidSignatureWithSender(
                address(this), keccak256("hash"), _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, passkey)
            ),
            INVALID
        );
        assertEq(
            validator.isValidSignatureWithSender(
                address(this), keccak256("hash"), _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, lean)
            ),
            INVALID
        );
        assertEq(
            validator.isValidSignatureWithSender(address(this), keccak256("hash"), _approval(BOB, 1, bound)), INVALID
        );
        vm.stopPrank();
    }

    /// @dev A root holds at most 256 devices, and however many it holds, a passkey alone reaches nothing: it is no
    ///      owner, and its device needs its leanSPHINCS key's signature beside it.
    function test_everyDeviceARootCanHoldStillNeedsBothKeys() public {
        kernelFactory.deploy(packages, 0);
        vm.startPrank(account);
        for (uint256 i = 1; i < validator.MAX_OWNERS(); i++) {
            validator.addOwner(_deviceOwner(0x10000 + i, address(verifier), leanSphincs.publicKey()), 1);
        }
        vm.expectRevert(WeightedValidator.TooManyOwners.selector);
        validator.addOwner(address(0xdead), 1);
        vm.stopPrank();
        (uint24 total,,, uint16 count) = validator.weightedStorage(account);
        assertEq(count, validator.MAX_OWNERS());
        assertEq(total, validator.MAX_OWNERS());

        PackedUserOperation memory op = _op(account, 0, "", _record());
        bytes32 finalHash = _final(op, configuration);
        _refused(op, _approval(BOB, 1, finalHash));
        bytes memory deviceKey = _deviceKey(BOB, address(verifier), leanSphincs.publicKey());
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, finalHash);
        _refused(
            op,
            _keyApproval(
                COMPOSITE_KEY_VERIFIER,
                deviceKey,
                _compositeEntry(0, _passkeySignature(BOB, digest, _authenticatorData(), _clientDataTail()))
            )
        );
    }

    /// @dev Two devices' leanSPHINCS keys don't make a device: as a key of their own they are no owner, and in place
    ///      of a device's passkey the passkey's verifier refuses one.
    function test_twoLeanSphincsKeysAreRefusedWithoutAPasskey() public {
        kernelFactory.deploy(packages, 0);
        LeanSphincsTestSigner second = _leanSphincsKey(keccak256("second device"));
        address secondDevice = _device(CAROL, second);
        vm.prank(account);
        validator.addOwner(secondDevice, 1);
        PackedUserOperation memory op = _op(account, 0, "", _record());
        bytes32 finalHash = _final(op, configuration);

        bytes[] memory members = new bytes[](2);
        members[0] = _leanSphincsMember(address(verifier), leanSphincs.publicKey());
        members[1] = _leanSphincsMember(address(verifier), second.publicKey());
        bytes memory both = _compositeKey(2, members, "");
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, finalHash);
        _refused(
            op,
            _keyApproval(
                COMPOSITE_KEY_VERIFIER,
                both,
                bytes.concat(
                    _compositeEntry(0, _leanSphincsSignature(leanSphincs, digest)),
                    _compositeEntry(1, _leanSphincsSignature(second, digest))
                )
            )
        );

        bytes memory deviceKey = _deviceKey(BOB, address(verifier), leanSphincs.publicKey());
        digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, finalHash);
        _refused(
            op,
            _keyApproval(
                COMPOSITE_KEY_VERIFIER,
                deviceKey,
                bytes.concat(
                    _compositeEntry(0, _leanSphincsSignature(second, digest)),
                    _compositeEntry(1, _leanSphincsSignature(leanSphincs, digest))
                )
            )
        );
        assertEq(recorder.callCount(), 0);
    }

    /// @dev Two devices' passkeys don't make a device either: as a key of their own they are no owner, and in place of
    ///      a device's leanSPHINCS key the leanSPHINCS verifier refuses one.
    function test_twoPasskeysAreRefusedWithoutALeanSphincsKey() public {
        kernelFactory.deploy(packages, 0);
        vm.prank(account);
        validator.addOwner(_deviceOwner(CAROL, address(verifier), keccak256("second device's leanSPHINCS key")), 1);
        PackedUserOperation memory op = _op(account, 0, "", _record());
        bytes32 finalHash = _final(op, configuration);

        bytes[] memory members = new bytes[](2);
        (members[0], members[1]) = (_passkeyMember(BOB), _passkeyMember(CAROL));
        bytes memory both = _compositeKey(2, members, "");
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, finalHash);
        _refused(
            op,
            _keyApproval(
                COMPOSITE_KEY_VERIFIER,
                both,
                bytes.concat(
                    _compositeEntry(0, _passkeySignature(BOB, digest, _authenticatorData(), _clientDataTail())),
                    _compositeEntry(1, _passkeySignature(CAROL, digest, _authenticatorData(), _clientDataTail()))
                )
            )
        );

        bytes memory deviceKey = _deviceKey(BOB, address(verifier), leanSphincs.publicKey());
        digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, finalHash);
        _refused(
            op,
            _keyApproval(
                COMPOSITE_KEY_VERIFIER,
                deviceKey,
                bytes.concat(
                    _compositeEntry(0, _passkeySignature(BOB, digest, _authenticatorData(), _clientDataTail())),
                    _compositeEntry(1, _passkeySignature(CAROL, digest, _authenticatorData(), _clientDataTail()))
                )
            )
        );
        assertEq(recorder.callCount(), 0);
    }

    // ==================== devices and replacement ====================

    /// @dev Another device is one owner, added in one change; it then acts alone with its own two keys.
    function test_anotherDeviceIsOneOwnerAddedInOneChange() public {
        kernelFactory.deploy(packages, 0);
        LeanSphincsTestSigner second = _leanSphincsKey(keccak256("second device"));
        PackedUserOperation memory op = _op(
            account,
            0,
            "",
            _single(address(validator), 0, abi.encodeCall(WeightedValidator.addOwner, (_device(CAROL, second), 1)))
        );
        op.signature = _signed(BOB, leanSphincs, _final(op, configuration));
        _submit(op);
        // Adding an owner keeps the install hash: the new device signs under the creation's.
        assertEq(validator.installHash(account), configuration);
        (,,, uint16 count) = validator.weightedStorage(account);
        assertEq(count, 2);
        op = _op(account, 1, "", _record());
        op.signature = _signed(CAROL, second, _final(op, configuration));
        _submit(op);
        assertEq(recorder.callCount(), 1);
    }

    /// @dev What happens when leanSPHINCS is final: a new verifier, the same validator and account, and one change of
    ///      the account's that swaps the device for the same passkey beside the new key.
    function test_aNewVerifierReplacesTheOldOneWithoutANewAccount() public {
        kernelFactory.deploy(packages, 0);
        LeanSphincsVerifier newVerifier = new LeanSphincsVerifier();
        LeanSphincsTestSigner newKey = _leanSphincsKey(keccak256("the final parameters' key"));
        address newDevice = _deviceOwner(BOB, address(newVerifier), newKey.publicKey());
        PackedUserOperation memory op = _op(account, 0, "", _swap(_device(BOB, leanSphincs), newDevice));
        op.signature = _signed(BOB, leanSphincs, _final(op, configuration));
        _submit(op);
        assertEq(validator.installHash(account), configuration);

        op = _op(account, 1, "", _record());
        bytes32 finalHash = _final(op, configuration);
        _refused(op, _signed(BOB, leanSphincs, finalHash));
        op.signature = _deviceApproval(BOB, address(newVerifier), newKey, finalHash);
        _submit(op);
        assertEq(recorder.callCount(), 1);
        assertEq(_accountAddress(packages, 0), account);
    }

    /// @dev The same change on two chains with one approval: the device swaps its leanSPHINCS key in an operation of
    ///      Kernel's replayable mode, which one signature of each key serves on every chain.
    function test_oneApprovalReplacesTheKeyOnEveryChain() public {
        kernelFactory.deploy(packages, 0);
        LeanSphincsTestSigner newKey = _leanSphincsKey(keccak256("the next key"));
        address newDevice = _device(BOB, newKey);
        PackedUserOperation memory op =
            _op(account, _rootNonce(0, true), "", _swap(_device(BOB, leanSphincs), newDevice));
        op.signature = _signed(BOB, leanSphincs, _final(op, configuration));
        uint256 snapshot = vm.snapshotState();
        uint256[2] memory chains = [uint256(1), uint256(8453)];
        for (uint256 i; i < chains.length; i++) {
            vm.revertToState(snapshot);
            vm.chainId(chains[i]);
            _submit(op);
            (uint24 weight,,) = validator.owners(newDevice, account);
            assertEq(weight, 1);
            (uint24 old,, bool removed) = validator.owners(_device(BOB, leanSphincs), account);
            assertEq(old, 0);
            assertTrue(removed);
        }
    }

    /// @dev Later, the passkey's signature can stop being needed, with no new account: the device is swapped for its
    ///      leanSPHINCS key's own signer, which then acts alone.
    function test_thePasskeyCanStopBeingNeeded() public {
        kernelFactory.deploy(packages, 0);
        address leanOwner = _keyId(address(verifier), abi.encodePacked(leanSphincs.publicKey()));
        PackedUserOperation memory op = _op(account, 0, "", _swap(_device(BOB, leanSphincs), leanOwner));
        op.signature = _signed(BOB, leanSphincs, _final(op, configuration));
        _submit(op);
        // Swapping an owner keeps the install hash.
        assertEq(validator.installHash(account), configuration);
        op = _op(account, 1, "", _record());
        bytes32 finalHash = _final(op, configuration);
        _refused(op, _approval(BOB, 1, finalHash));
        op.signature = _leanApproval(leanSphincs, finalHash);
        _submit(op);
        assertEq(recorder.callCount(), 1);
    }

    /// @dev A person's devices under one owner: a 1-of-2 composite key whose members are two devices' composite
    ///      signers, so a composite key nests in another. Either device acts, with both its keys.
    function test_devicesNestUnderOneOwner() public {
        LeanSphincsTestSigner second = _leanSphincsKey(keccak256("second device"));
        bytes[] memory devices = new bytes[](2);
        devices[0] =
            abi.encodePacked(COMPOSITE_KEY_VERIFIER, _deviceKey(BOB, address(verifier), leanSphincs.publicKey()));
        devices[1] = abi.encodePacked(COMPOSITE_KEY_VERIFIER, _deviceKey(CAROL, address(verifier), second.publicKey()));
        bytes memory person = _compositeKey(1, devices, "");
        bytes memory data = _rootOf(_compositeId(person), bytes32(0));
        KernelInstall[] memory installs = new KernelInstall[](1);
        installs[0] = _rootInstall(address(validator), data);
        address other = _accountAddress(installs, 0);

        PackedUserOperation memory op = _op(other, 0, _initCode(installs, 0), _record());
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, _final(op, keccak256(data)));
        // A device's signature alone, not nested, is refused.
        bytes memory device = _deviceSignature(CAROL, address(verifier), second, digest);
        _refused(op, _keyApproval(COMPOSITE_KEY_VERIFIER, person, device));
        op.signature = _keyApproval(COMPOSITE_KEY_VERIFIER, person, _compositeEntry(1, device));
        _submit(op);

        op = _op(other, 1, "", _record());
        digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, _final(op, keccak256(data)));
        op.signature = _keyApproval(
            COMPOSITE_KEY_VERIFIER,
            person,
            _compositeEntry(0, _deviceSignature(BOB, address(verifier), leanSphincs, digest))
        );
        _submit(op);
        assertEq(recorder.callCount(), 2);
        assertEq(recorder.lastCaller(), other);
    }

    /// @dev A device's approval cut short anywhere, in its signer or in either key's signature, or with a byte after
    ///      its signature, is refused without reverting, and so are its keys' signatures in an approval of another kind.
    function test_aCutOrMalformedDeviceApprovalIsRefused() public {
        kernelFactory.deploy(packages, 0);
        PackedUserOperation memory op = _op(account, 0, "", _record());
        bytes32 hash = _signingHash(op);
        (bytes memory deviceKey, bytes memory passkey, bytes memory lean) =
            _entries(BOB, leanSphincs, _final(op, configuration));
        bytes memory signature = bytes.concat(passkey, lean);
        op.signature = _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, signature);
        vm.prank(account);
        assertEq(validator.validateUserOp(op, hash), 0);

        // The composite signature cut in its first entry's header and signature, at the entries' boundary, in the
        // second's header and signature, and one byte short, each in a well-formed approval.
        uint256[7] memory cuts = [
            uint256(0),
            2,
            passkey.length - 1,
            passkey.length,
            passkey.length + 2,
            passkey.length + 100,
            signature.length - 1
        ];
        for (uint256 i; i < cuts.length; i++) {
            op.signature = _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, _slice(signature, 0, cuts[i]));
            vm.prank(account);
            assertEq(validator.validateUserOp(op, hash), 1, vm.toString(cuts[i]));
        }
        // A byte after the last entry.
        op.signature = _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, bytes.concat(signature, hex"00"));
        vm.prank(account);
        assertEq(validator.validateUserOp(op, hash), 1);
        // The device's key cut short is another signer, which the root doesn't hold.
        op.signature = _keyApproval(COMPOSITE_KEY_VERIFIER, _slice(deviceKey, 0, deviceKey.length - 1), signature);
        vm.prank(account);
        assertEq(validator.validateUserOp(op, hash), 1);
        // The approval itself cut short is no approval.
        bytes memory approval = _keyApproval(COMPOSITE_KEY_VERIFIER, deviceKey, signature);
        uint256[4] memory approvalCuts = [uint256(1), 3, 3 + 20 + deviceKey.length, approval.length - 1];
        for (uint256 i; i < approvalCuts.length; i++) {
            op.signature = _slice(approval, 0, approvalCuts[i]);
            vm.prank(account);
            assertEq(validator.validateUserOp(op, hash), 1, vm.toString(approvalCuts[i]));
        }
    }

    // ==================== bundlers ====================

    /// @dev Neither the validator nor the verifiers, the composite one and its members', break ERC-7562's rules, and
    ///      the verifiers touch no storage.
    function test_validationKeepsToErc7562() public {
        kernelFactory.deploy(packages, 0);
        PackedUserOperation memory op = _op(account, 0, "", _record());
        op.signature = _signed(BOB, leanSphincs, _final(op, configuration));
        // The trace holds every step of a leanSPHINCS check: reading it isn't what this test measures.
        vm.pauseGasMetering();
        Vm.DebugStep[] memory steps = _traceValidation(op);
        address[4] memory modules = [address(validator), COMPOSITE_KEY_VERIFIER, address(verifier), P256_KEY_VERIFIER];
        for (uint256 i = 0; i < modules.length; i++) {
            Erc7562Trace.Report memory report = Erc7562Trace.inspect(steps, account, modules[i]);
            assertFalse(report.touchedUnassociatedStorage);
            assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
            assertFalse(report.touchedEmptyAccount, vm.toString(report.emptyAccount));
            assertEq(report.writes, 0);
            if (i != 0) assertEq(report.reads, 0);
        }
        // The trace holds every module's frames, so the checks above had something to look at.
        assertGt(Erc7562Trace.inspect(steps, account, address(validator)).reads, 0);
        uint256[4] memory counted;
        for (uint256 i = 0; i < steps.length; i++) {
            for (uint256 j = 1; j < modules.length; j++) {
                if (steps[i].contractAddr == modules[j]) counted[j]++;
            }
        }
        assertGt(counted[1], 100);
        assertGt(counted[2], 10_000);
        assertGt(counted[3], 100);
    }

    function test_gasOfBothApprovals() public {
        kernelFactory.deploy(packages, 0);
        PackedUserOperation memory op = _op(account, 0, "", _record());
        op.signature = _signed(BOB, leanSphincs, _final(op, configuration));
        bytes32 hash = _signingHash(op);
        vm.prank(account);
        assertEq(validator.validateUserOp(op, hash), 0);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("validator gas, one device: passkey and leanSPHINCS", used);
        emit log_named_uint("signature bytes", op.signature.length);
        assertLt(used, 420_000);
    }

    // ==================== helpers ====================

    /// @dev A device of `passkey` and `key` under this test's leanSPHINCS verifier.
    function _device(uint256 passkey, LeanSphincsTestSigner key) private view returns (address) {
        return _deviceOwner(passkey, address(verifier), key.publicKey());
    }

    function _signed(uint256 passkey, LeanSphincsTestSigner key, bytes32 hash) private returns (bytes memory) {
        return _deviceApproval(passkey, address(verifier), key, hash);
    }

    /// @dev A device's key and its two entries over `hash`, each a whole composite signature's entry: the passkey's,
    ///      then the leanSPHINCS key's.
    function _entries(uint256 passkey, LeanSphincsTestSigner key, bytes32 hash)
        private
        returns (bytes memory deviceKey, bytes memory passkeyEntry, bytes memory leanEntry)
    {
        deviceKey = _deviceKey(passkey, address(verifier), key.publicKey());
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, hash);
        passkeyEntry = _compositeEntry(0, _passkeySignature(passkey, digest, _authenticatorData(), _clientDataTail()));
        leanEntry = _compositeEntry(1, _leanSphincsSignature(key, digest));
    }

    /// @dev One root owner at weight 1 and threshold 1.
    function _rootOf(address owner, bytes32 salt) private pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        uint24[] memory weights = new uint24[](1);
        (owners[0], weights[0]) = (owner, 1);
        return abi.encode(owners, weights, uint24(1), salt);
    }

    /// @dev The root's change that adds `next` and removes `previous`, in one batch.
    function _swap(address previous, address next) private view returns (bytes memory) {
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        (targets[0], targets[1]) = (address(validator), address(validator));
        data[0] = abi.encodeCall(WeightedValidator.addOwner, (next, 1));
        data[1] = abi.encodeCall(WeightedValidator.removeOwner, (previous));
        return _batch(targets, data);
    }

    function _final(PackedUserOperation memory op, bytes32 hash) private view returns (bytes32) {
        return _finalDigest(address(validator), false, _signingHash(op), op.nonce, hash);
    }

    /// @dev An operation whose one approval is wrong: the root soft-fails it, and EntryPoint refuses the operation.
    function _refused(PackedUserOperation memory op, bytes memory signature) private {
        op.signature = signature;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
    }

    function _record() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }

    /// @dev A leanSPHINCS key's approval as an owner of its own.
    function _leanApproval(LeanSphincsTestSigner key, bytes32 hash) private returns (bytes memory) {
        return _keyApproval(address(verifier), abi.encodePacked(key.publicKey()), _leanSphincsSignature(key, hash));
    }

    function _slice(bytes memory data, uint256 start, uint256 end) private pure returns (bytes memory part) {
        part = new bytes(end - start);
        for (uint256 i; i < part.length; i++) {
            part[i] = data[start + i];
        }
    }
}
