// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {IERC7913SignatureVerifier} from "../../src/interfaces/IERC7913SignatureVerifier.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {P256KeyVerifier} from "../../src/verifiers/P256KeyVerifier.sol";
import {CallRecorder} from "../utils/KernelV4Harness.sol";
import {WeightedOwnersFixture} from "./WeightedOwnersFixture.sol";

interface IKernelV4Root {
    function setRoot(KernelInstall[] calldata packages, bool removeCurrent, bytes calldata uninstallData)
        external
        payable;
}

/// @dev Stands for a kind of key nobody had thought of when the account was created.
contract LaterVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external pure returns (bytes4) {
        return keccak256(signature) == keccak256(abi.encode(key, hash))
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}

/// @notice An account outlives every contract that checks its keys: verifiers and the root validator are replaced in
///         one change its owners sign, its address never moves, and a chain where it isn't deployed yet starts from the
///         same creation and takes the same change in the operation that deploys it.
contract AccountContinuityTest is WeightedOwnersFixture {
    P256KeyVerifier private nextVerifier;
    CallRecorder private recorder;
    KernelInstall[] private packages;
    address private account;
    bytes32 private configuration;

    function setUp() public {
        _deployKernelV4();
        _owners();
        nextVerifier = new P256KeyVerifier();
        recorder = new CallRecorder();
        configuration = _configHash(BOB, 1);
        packages.push(_rootInstall(address(validator), _config(BOB, 1)));
        account = _accountAddress(packages, 0);
    }

    function test_aNewPasskeyVerifierKeepsTheAccount() public {
        kernelFactory.deploy(packages, 0);
        _submit(_signed(_op(account, 0, "", _swap(_nextPasskey())), P256_KEY_VERIFIER));
        _onlyTheNextPasskeyActs(1);
    }

    /// @dev The creation still names the old verifier there, so its contract must stay deployed: the operation that
    ///      deploys the account signs under it once, and replaces it.
    function test_aChainWithoutTheAccountStartsFromItsCreationAndCatchesUpAtOnce() public {
        _submit(_signed(_op(account, 0, _initCode(packages, 0), _swap(_nextPasskey())), P256_KEY_VERIFIER));
        assertGt(account.code.length, 0);
        _onlyTheNextPasskeyActs(1);
    }

    /// @dev A kind of key added years later, needed beside the passkey from then on: the passkey's owner is swapped for
    ///      a composite key of both, 2 of 2.
    function test_aKindOfKeyThatDidNotExistCanBeRequiredLater() public {
        kernelFactory.deploy(packages, 0);
        LaterVerifier later = new LaterVerifier();
        bytes memory key = hex"c0ffee";
        bytes[] memory members = new bytes[](2);
        (members[0], members[1]) = (_passkeyMember(BOB), abi.encodePacked(address(later), key));
        bytes memory both = _compositeKey(2, members, "");
        _submit(_signed(_op(account, 0, "", _swap(_compositeId(both))), P256_KEY_VERIFIER));
        // Swapping an owner keeps the install hash.
        assertEq(validator.installHash(account), configuration);

        PackedUserOperation memory op = _op(account, 1, "", _record());
        _refused(_signed(op, P256_KEY_VERIFIER));
        bytes32 digest = _compositeDigest(
            COMPOSITE_KEY_VERIFIER, _finalDigest(address(validator), false, _signingHash(op), op.nonce, configuration)
        );
        bytes memory passkey =
            _compositeEntry(0, _passkeySignature(BOB, digest, _authenticatorData(), _clientDataTail()));
        op.signature = _keyApproval(COMPOSITE_KEY_VERIFIER, both, passkey);
        _refused(op);
        op.signature = _keyApproval(
            COMPOSITE_KEY_VERIFIER, both, bytes.concat(passkey, _compositeEntry(1, abi.encode(key, digest)))
        );
        _submit(op);
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
        assertEq(_accountAddress(packages, 0), account);
    }

    /// @dev A key kept on one device, of whatever kind, joins as its own owner and signs alone beside the passkey,
    ///      and can then remove the passkey for good.
    function test_aKeyKeptOnOneDeviceSignsAloneAndCanRemoveThePasskey() public {
        kernelFactory.deploy(packages, 0);
        LaterVerifier later = new LaterVerifier();
        bytes memory key = hex"c0ffee";
        bytes memory add = abi.encodeCall(WeightedValidator.addOwner, (_keyId(address(later), key), 1));
        _submit(_signed(_op(account, 0, "", _single(address(validator), 0, add)), P256_KEY_VERIFIER));
        assertEq(validator.installHash(account), configuration);

        _submit(_signedBy(_op(account, 1, "", _record()), address(later), key));
        _submit(_signed(_op(account, 2, "", _record()), P256_KEY_VERIFIER));
        assertEq(recorder.callCount(), 2);

        bytes memory remove = abi.encodeCall(WeightedValidator.removeOwner, (_passkeyOwner(BOB)));
        _submit(_signedBy(_op(account, 3, "", _single(address(validator), 0, remove)), address(later), key));
        PackedUserOperation memory op = _op(account, 4, "", _record());
        _refused(_signed(op, P256_KEY_VERIFIER));
        _submit(_signedBy(op, address(later), key));
        assertEq(recorder.callCount(), 3);
        assertEq(recorder.lastCaller(), account);
        assertEq(_accountAddress(packages, 0), account);
    }

    /// @dev Even the contract that counts the approvals.
    function test_aNewRootValidatorKeepsTheAccount() public {
        kernelFactory.deploy(packages, 0);
        _replaceRoot("");
    }

    function test_aChainWithoutTheAccountTakesTheNewRootAsItDeploys() public {
        _replaceRoot(_initCode(packages, 0));
    }

    function _replaceRoot(bytes memory initCode) private {
        WeightedValidator next = new WeightedValidator();
        assertNotEq(address(next), address(validator));
        KernelInstall[] memory root = new KernelInstall[](1);
        root[0] = _rootInstall(address(next), _config(CAROL, 1, bytes32(uint256(1))));
        _submit(
            _signed(
                _op(account, 0, initCode, _single(account, 0, abi.encodeCall(IKernelV4Root.setRoot, (root, true, "")))),
                P256_KEY_VERIFIER
            )
        );
        (uint24 left,,) = validator.owners(_passkeyOwner(BOB), account);
        assertEq(left, 0);

        // The old root's owner, and the new one's under the old root's domain, are refused.
        PackedUserOperation memory op = _op(account, 1, "", _record());
        _refused(_signed(op, P256_KEY_VERIFIER));
        bytes32 nextConfiguration = _nextConfigHash(CAROL);
        op.signature =
            _one(CAROL, 1, _finalDigest(address(validator), false, _signingHash(op), op.nonce, nextConfiguration));
        _refused(op);
        op.signature = _one(CAROL, 1, _finalDigest(address(next), false, _signingHash(op), op.nonce, nextConfiguration));
        _submit(op);
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
        assertEq(_accountAddress(packages, 0), account);
    }

    function _onlyTheNextPasskeyActs(uint256 nonce) private {
        PackedUserOperation memory op = _op(account, nonce, "", _record());
        _refused(_signed(op, P256_KEY_VERIFIER));
        _submit(_signed(op, address(nextVerifier)));
        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
        assertEq(_accountAddress(packages, 0), account);
        // Swapping an owner keeps the install hash, so one approval serves every chain, whatever it holds.
        assertEq(validator.installHash(account), configuration);
    }

    function _nextConfigHash(uint256 key) private pure returns (bytes32) {
        return keccak256(_config(key, 1, bytes32(uint256(1))));
    }

    /// @dev The same passkey, checked by the next verifier.
    function _nextPasskey() private view returns (address) {
        return _keyId(address(nextVerifier), _p256Key(BOB));
    }

    function _swap(address next) private view returns (bytes memory) {
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        (targets[0], targets[1]) = (address(validator), address(validator));
        data[0] = abi.encodeCall(WeightedValidator.addOwner, (next, 1));
        data[1] = abi.encodeCall(WeightedValidator.removeOwner, (_passkeyOwner(BOB)));
        return _batch(targets, data);
    }

    function _signed(PackedUserOperation memory op, address verifier)
        private
        view
        returns (PackedUserOperation memory)
    {
        bytes32 digest = _finalDigest(address(validator), false, _signingHash(op), op.nonce, configuration);
        op.signature = _keyApproval(
            verifier, _p256Key(BOB), _passkeySignature(BOB, digest, _authenticatorData(), _clientDataTail())
        );
        return op;
    }

    /// @dev Signed by a LaterVerifier key alone.
    function _signedBy(PackedUserOperation memory op, address verifier, bytes memory key)
        private
        view
        returns (PackedUserOperation memory)
    {
        bytes32 digest = _finalDigest(address(validator), false, _signingHash(op), op.nonce, configuration);
        op.signature = _keyApproval(verifier, key, abi.encode(key, digest));
        return op;
    }

    /// @dev The root refuses the operation's signature: EntryPoint reverts the bundle with AA24.
    function _refused(PackedUserOperation memory op) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
    }

    function _record() private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (1, address(this))));
    }
}
