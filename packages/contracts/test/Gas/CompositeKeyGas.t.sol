// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {console2} from "forge-std/console2.sol";
import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {P256} from "solady/utils/P256.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ScopedCallPolicy} from "../../src/policies/ScopedCallPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {LeanSphincs} from "../../src/verifiers/LeanSphincs.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsTestSigner} from "../utils/LeanSphincsTestSigner.sol";
import {SOLADY_P256_VERIFIER} from "../utils/P256VerifierEtcher.sol";
import {SOLADY_P256_VERIFIER_CODE} from "../WebAuthn/SoladyP256VerifierCode.sol";
import {GuardianSignatures} from "../WeightedOwners/GuardianSignatures.sol";
import {IWeightedMessageAccount, WeightedOwnersFixture} from "../WeightedOwners/WeightedOwnersFixture.sol";

/// @notice What composite keys cost, with real signatures on Kernel v4 and EntryPoint 0.9: each scenario's
///         verification gas (what EntryPoint measures of the operation's validation, account creation included, and
///         holds to `verificationGasLimit`), the gas of the `handleOps` call that runs it alone, the transaction's
///         (21,000, the call data at its standard rate or EIP-7623's floor, and the call), and the operation's and its
///         signature's bytes (the operation ABI-encoded, as `handleOps` takes it). Read the figures with `-vv`.
///
///         Forge runs each call a test makes as a transaction of its own (`isolate`), so the transaction's gas is
///         what it reports for the `handleOps` call, and the call's own is that less 21,000 and the call data at the
///         standard rate, the floor being under both in every scenario here (checked).
///
///         A device is a composite key of 2 of 2, its passkey's P-256 signer and its leanSPHINCS signer, at
///         `LeanSphincsVerifier`'s manifest address. EntryPoint's validation measure is found as the least
///         `verificationGasLimit` it takes, one gas less being refused as over the limit (`AA26`), which makes that
///         least limit exactly what it measured. A limit is part of the signed operation, so each try is signed again;
///         a leanSPHINCS signature takes the test signer seconds, so where one is in the operation the search runs on
///         a twin: the same operation, its leanSPHINCS verifiers accepting any signature. The twin's measure plus what
///         the real verifiers cost over the twin's, the difference of EntryPoint's `actualGasUsed` for the same
///         operation, is the operation's.
contract CompositeKeyGasTest is WeightedOwnersFixture {
    uint128 private constant VERIFICATION_GAS = 3_000_000;
    uint128 private constant CALL_GAS = 1_000_000;
    /// @dev PUSH4 0x024ad318 PUSH1 0xe0 SHL PUSH1 0 MSTORE PUSH1 0x20 PUSH1 0 RETURN: ERC-7913's answer to anything.
    bytes private constant ACCEPT_ALL = hex"63024ad31860e01b60005260206000f3";

    address private constant LEAN = LeanSphincs.VERIFIER;

    /// @dev The wallet SDK's budget for a root approval's verification (`getSliceWalletRootVerificationGas`,
    ///      packages/slicekit-wallet/src/rotation/estimate.ts): a leanSPHINCS signature's, beside the P-256 check's
    ///      with the chain's precompile or without it, and the account's creation where the operation deploys it (no
    ///      recovery method).
    uint256 private constant SDK_LEAN_SPHINCS = 250_000;
    uint256 private constant SDK_PRECOMPILE = 170_000;
    uint256 private constant SDK_SOLIDITY = 385_000;
    uint256 private constant SDK_DEPLOYMENT = 400_000;
    /// @dev Signatures measured without the precompile, whose P-256 check costs what its signature makes it.
    uint256 private constant SOLIDITY_SAMPLES = 8;
    /// @dev The relay's cap on an operation's verification gas (`sliceWalletRelayLimits`), which the SDK's budgets
    ///      pass where an operation creates the account with recovery.
    uint256 private constant RELAY_VERIFICATION_CAP = 1_600_000;
    /// @dev The most guardians a recovery method names (`sliceWalletRecoveryGuardianLimit`).
    uint256 private constant MAX_GUARDIANS = 16;

    struct Measured {
        uint256 verification;
        uint256 handleOps;
        uint256 transaction;
        uint256 operationBytes;
        uint256 signatureBytes;
    }

    LeanSphincsTestSigner private leanA;
    LeanSphincsTestSigner private leanB;
    /// @dev Whether leanSPHINCS signatures are the twin's, any bytes of their length.
    bool private twin;
    /// @dev The signature `_fixedSignature` gives at any limit.
    bytes private fixedSignature;

    // The scenario being measured, read by its signing function.
    address private account;
    bytes32 private configuration;
    bytes private keyA;
    bytes private keyB;
    bytes private keyC;
    address private timelock;

    function setUp() public {
        _deployKernelV4();
        _owners();
        vm.etch(LEAN, type(LeanSphincsVerifier).runtimeCode);
        leanA = _leanSphincsKey(keccak256("device A"));
        leanB = _leanSphincsKey(keccak256("device B"));
    }

    // ==================== 1. One device ====================

    function test_oneDevice() public {
        keyA = _deviceKey(BOB, LEAN, leanA.publicKey());
        KernelInstall[] memory installs = _root(_one(_compositeId(keyA)), 1);
        account = kernelFactory.deploy(installs, 0);
        _report("1. one device, existing account", _op(account, 0, "", _call()), _signByDeviceA, 1);
    }

    function test_oneDeviceCreatingTheAccount() public {
        keyA = _deviceKey(BOB, LEAN, leanA.publicKey());
        KernelInstall[] memory installs = _root(_one(_compositeId(keyA)), 1);
        account = _accountAddress(installs, 0);
        _report("1. one device, account created", _op(account, 0, _initCode(installs, 0), _call()), _signByDeviceA, 1);
    }

    // ==================== 2. Three devices, one signs ====================

    function test_threeDevicesOneSigns() public {
        keyA = _deviceKey(BOB, LEAN, leanA.publicKey());
        address[] memory owners = new address[](3);
        owners[0] = _compositeId(keyA);
        owners[1] = _deviceOwner(CAROL, LEAN, keccak256("device B's key"));
        owners[2] = _deviceOwner(ALICE, LEAN, keccak256("device C's key"));
        account = kernelFactory.deploy(_root(owners, 1), 0);
        _report("2. three devices as three owners, one signs", _op(account, 0, "", _call()), _signByDeviceA, 1);
    }

    // ==================== 3. Plain signers ====================

    /// @dev A passkey alone as the root's one owner: the root every account had before post-quantum keys.
    function test_passkeyOnly() public {
        KernelInstall[] memory installs = new KernelInstall[](1);
        installs[0] = _rootInstall(address(validator), _passkeyRootData(BOB));
        configuration = keccak256(_passkeyRootData(BOB));
        account = kernelFactory.deploy(installs, 0);
        _report("3. passkey-only owner (one P-256 owner)", _op(account, 0, "", _call()), _signByPasskey, 0);
    }

    function test_leanSphincsOnly() public {
        address owner = _keyId(LEAN, abi.encodePacked(leanA.publicKey()));
        account = kernelFactory.deploy(_root(_one(owner), 1), 0);
        _report("3. leanSPHINCS-only owner", _op(account, 0, "", _call()), _signByLeanSphincs, 1);
    }

    // ==================== 4. Two of three people, one device each ====================

    function test_twoOfThreePeopleOneDeviceEach() public {
        keyA = _deviceKey(BOB, LEAN, leanA.publicKey());
        keyB = _deviceKey(CAROL, LEAN, leanB.publicKey());
        address[] memory owners = new address[](3);
        (owners[0], owners[1]) = (_compositeId(keyA), _compositeId(keyB));
        owners[2] = _deviceOwner(ALICE, LEAN, keccak256("device C's key"));
        account = kernelFactory.deploy(_root(owners, 2), 0);
        _report("4. 2 of 3 people, one device each", _op(account, 0, "", _call()), _signByTwoDevices, 2);
    }

    // ==================== 5. Two of three people, three devices each ====================

    /// @dev Each person is a composite key of 1 of 3 over their devices, each a device's composite key: two nesting
    ///      levels. A and B sign, each with their first device.
    function test_twoOfThreePeopleThreeDevicesEach() public {
        keyA = _person(_deviceKey(BOB, LEAN, leanA.publicKey()), 0xA1);
        keyB = _person(_deviceKey(CAROL, LEAN, leanB.publicKey()), 0xB1);
        keyC = _person(_deviceKey(ALICE, LEAN, keccak256("person C's device")), 0xC1);
        address[] memory owners = new address[](3);
        (owners[0], owners[1], owners[2]) = (_compositeId(keyA), _compositeId(keyB), _compositeId(keyC));
        account = kernelFactory.deploy(_root(owners, 2), 0);
        _report("5. 2 of 3 people, 1 of 3 devices each", _op(account, 0, "", _call()), _signByTwoPeople, 2);
    }

    // ==================== 6. Guardians ====================

    function test_oneKeyPairGuardian() public {
        keyA = _keyPair(0x6a01, leanA.publicKey());
        _recoverable(_one(_compositeId(keyA)), 1);
        _report("6. guardians: 1 of 1 key pair (recovery proposal)", _recoveryProposal(), _guardianSigns, 1);
    }

    function test_twoOfThreeKeyPairGuardians() public {
        keyA = _keyPair(0x6a01, leanA.publicKey());
        keyB = _keyPair(0x6a02, leanB.publicKey());
        address[] memory guardians = new address[](3);
        (guardians[0], guardians[1]) = (_compositeId(keyA), _compositeId(keyB));
        guardians[2] = _compositeId(_keyPair(0x6a03, keccak256("guardian C's key")));
        _recoverable(guardians, 2);
        _report("6. guardians: 2 of 3 key pairs (recovery proposal)", _recoveryProposal(), _twoGuardiansSign, 2);
    }

    // ==================== 7. Account changes ====================

    function test_addADevice() public {
        _deviceAccount();
        bytes memory change = _single(
            address(validator),
            0,
            abi.encodeCall(WeightedValidator.addOwner, (_deviceOwner(CAROL, LEAN, keccak256("new device")), 1))
        );
        _report("7. add a device", _op(account, _rootNonce(0, true), "", change), _signByDeviceA, 1);
    }

    function test_removeADevice() public {
        _deviceAccount();
        address other = _deviceOwner(CAROL, LEAN, keccak256("old device"));
        vm.prank(account);
        validator.addOwner(other, 1);
        bytes memory change = _single(address(validator), 0, abi.encodeCall(WeightedValidator.removeOwner, (other)));
        _report("7. remove a device", _op(account, _rootNonce(0, true), "", change), _signByDeviceA, 1);
    }

    /// @dev The device swaps its leanSPHINCS key's verifier: the same passkey, beside a key of the new verifier's.
    function test_swapADevicesLeanSphincsVerifier() public {
        _deviceAccount();
        address next = address(new LeanSphincsVerifier());
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        (targets[0], targets[1]) = (address(validator), address(validator));
        data[0] = abi.encodeCall(WeightedValidator.addOwner, (_deviceOwner(BOB, next, keccak256("final key")), 1));
        data[1] = abi.encodeCall(WeightedValidator.removeOwner, (_compositeId(keyA)));
        _report(
            "7. swap a device's leanSPHINCS verifier",
            _op(account, _rootNonce(0, true), "", _batch(targets, data)),
            _signByDeviceA,
            1
        );
    }

    // ==================== 8. ERC-1271 ====================

    function test_erc1271OneDevice() public {
        _deviceAccount();
        bytes32 hash = keccak256("sign in");
        bytes memory signature =
            bytes.concat(hex"00", _deviceApproval(BOB, LEAN, leanA, _rootMessage(_personalSign(hash), configuration)));
        console2.log("8. ERC-1271, one device");
        console2.log("  isValidSignature gas %d, signature bytes %d", _erc1271Gas(hash, signature), signature.length);

        // The passkey-only root's, for comparison.
        KernelInstall[] memory installs = new KernelInstall[](1);
        installs[0] = _rootInstall(address(validator), _passkeyRootData(CAROL));
        address passkeyAccount = kernelFactory.deploy(installs, 0);
        account = passkeyAccount;
        signature = bytes.concat(
            hex"00", _approval(CAROL, 1, _rootMessage(_personalSign(hash), keccak256(_passkeyRootData(CAROL))))
        );
        console2.log("8. ERC-1271, passkey-only owner");
        console2.log("  isValidSignature gas %d, signature bytes %d", _erc1271Gas(hash, signature), signature.length);
    }

    /// @dev The gas of `account`'s `isValidSignature`, which must accept, as a call of its own: what a contract that
    ///      asks for it pays, the account's state cold.
    function _erc1271Gas(bytes32 hash, bytes memory signature) private returns (uint256) {
        bytes memory data = abi.encodeCall(IWeightedMessageAccount.isValidSignature, (hash, signature));
        (bool ok, bytes memory answer) = account.call(data);
        uint256 transaction = vm.lastCallGas().gasTotalUsed;
        assertTrue(ok);
        assertEq(abi.decode(answer, (bytes4)), MAGIC);
        return _callGas(data, transaction);
    }

    // ==================== 9. The SDK's budget ====================

    function test_oneDeviceWithinTheSdksBudgetWithThePrecompile() public {
        _againstTheSdksBudget(true, false);
    }

    function test_oneDeviceCreatingTheAccountWithinTheSdksBudgetWithThePrecompile() public {
        _againstTheSdksBudget(true, true);
    }

    function test_oneDeviceWithinTheSdksBudgetWithoutThePrecompile() public {
        _againstTheSdksBudget(false, false);
    }

    function test_oneDeviceCreatingTheAccountWithinTheSdksBudgetWithoutThePrecompile() public {
        _againstTheSdksBudget(false, true);
    }

    /// @dev One device's approval of the operation that creates the account with a recovery method of the most
    ///      guardians, on a chain with the P-256 precompile, as every chain Slice supports has: its verification fits
    ///      the relay's cap, which the SDK asks for there.
    function test_oneDeviceCreatingTheAccountWithTheMostGuardiansWithinTheRelaysCap() public {
        keyA = _deviceKey(BOB, LEAN, leanA.publicKey());
        address[] memory guardians = new address[](MAX_GUARDIANS);
        uint24[] memory weights = new uint24[](MAX_GUARDIANS);
        for (uint256 i; i < MAX_GUARDIANS; i++) {
            guardians[i] = _compositeId(_keyPair(0x6b00 + i, keccak256(abi.encode("guardian", i))));
            weights[i] = 1;
            // WeightedSigner takes its signers in ascending order.
            for (uint256 j = i; j > 0 && guardians[j] < guardians[j - 1]; j--) {
                (guardians[j], guardians[j - 1]) = (guardians[j - 1], guardians[j]);
            }
        }
        KernelInstall[] memory root = _root(_one(_compositeId(keyA)), 1);
        KernelInstall[3] memory recovery = _recoveryPackages(
            address(new ScopedCallPolicy()),
            address(new TimelockPolicy()),
            address(signer),
            GuardianSignatures.config(guardians, weights, 1, bytes32(0))
        );
        KernelInstall[] memory installs = new KernelInstall[](4);
        (installs[0], installs[1], installs[2], installs[3]) = (root[0], recovery[0], recovery[1], recovery[2]);
        account = _accountAddress(installs, 0);
        uint256 measured =
            _verificationWithOneSignature(_op(account, 0, _initCode(installs, 0), _call()), _signByDeviceA);
        console2.log("9. one device, account created with 16 guardians, with the P-256 precompile");
        console2.log("  verification gas %d, relay cap %d", measured, RELAY_VERIFICATION_CAP);
        assertLe(measured, RELAY_VERIFICATION_CAP, "the relay's cap covers the verification");
    }

    /// @dev One device's approval, of an existing account's operation or of the one that creates it, on a chain with
    ///      the P-256 precompile or without it (where Solady's verifier contract checks the passkey, its cost varying
    ///      with the signature: the most over several signatures), against the SDK's budget.
    function _againstTheSdksBudget(bool precompile, bool creating) private {
        keyA = _deviceKey(BOB, LEAN, leanA.publicKey());
        KernelInstall[] memory installs = _root(_one(_compositeId(keyA)), 1);
        account = creating ? _accountAddress(installs, 0) : kernelFactory.deploy(installs, 0);
        if (!precompile) {
            vm.etch(SOLADY_P256_VERIFIER, SOLADY_P256_VERIFIER_CODE);
            vm.mockCall(address(0x100), bytes(""), bytes(""));
            assertFalse(P256.hasPrecompile());
            assertTrue(P256.hasPrecompileOrVerifier());
        }
        uint256 most;
        uint256 samples = precompile ? 1 : SOLIDITY_SAMPLES;
        for (uint256 sample; sample < samples; sample++) {
            PackedUserOperation memory op = _op(account, 0, creating ? _initCode(installs, 0) : bytes(""), _call());
            // Another signed operation, so another signature.
            op.preVerificationGas += sample;
            uint256 measured = _verificationWithOneSignature(op, _signByDeviceA);
            if (measured > most) most = measured;
        }
        vm.clearMockedCalls();
        uint256 budget =
            SDK_LEAN_SPHINCS + (precompile ? SDK_PRECOMPILE : SDK_SOLIDITY) + (creating ? SDK_DEPLOYMENT : 0);
        console2.log(
            string.concat(
                "9. one device, ",
                creating ? "account created, " : "existing account, ",
                precompile ? "with the P-256 precompile" : "without the P-256 precompile"
            )
        );
        console2.log("  verification gas %d, SDK budget %d", most, budget);
        assertLe(most, budget, "the SDK's budget covers the verification");
    }

    /// @dev EntryPoint's validation measure of `op`, signed once by `sign`. The search for it runs on a twin whose
    ///      leanSPHINCS and P-256 verifiers accept anything, carrying the same signature at every limit (without the
    ///      precompile, another signature costs another amount); the twin's measure plus what the real verifiers cost
    ///      over the twin's (EntryPoint's `actualGasUsed` for the same operation) is the operation's.
    function _verificationWithOneSignature(
        PackedUserOperation memory op,
        function(PackedUserOperation memory) internal returns (bytes memory) sign
    ) private returns (uint256) {
        op = _limited(op, VERIFICATION_GAS);
        op.signature = sign(op);
        fixedSignature = op.signature;
        uint256 snapshot = vm.snapshotState();
        (bool taken, uint256 actual,) = _run(op);
        assertTrue(taken, "the operation is taken");
        vm.revertToState(snapshot);
        vm.etch(LEAN, ACCEPT_ALL);
        vm.etch(P256_KEY_VERIFIER, ACCEPT_ALL);
        uint256 twinActual;
        (taken, twinActual,) = _run(op);
        assertTrue(taken, "the twin is taken");
        vm.revertToState(snapshot);
        vm.etch(LEAN, ACCEPT_ALL);
        vm.etch(P256_KEY_VERIFIER, ACCEPT_ALL);
        uint256 least = _leastVerification(op, _fixedSignature);
        vm.revertToState(snapshot);
        return least + actual - twinActual;
    }

    function _fixedSignature(PackedUserOperation memory) private view returns (bytes memory) {
        return fixedSignature;
    }

    // ==================== Signing ====================

    function _signByDeviceA(PackedUserOperation memory op) private returns (bytes memory) {
        return _deviceApproval(BOB, LEAN, leanA, _final(op));
    }

    function _signByPasskey(PackedUserOperation memory op) private view returns (bytes memory) {
        return _approval(BOB, 1, _final(op));
    }

    function _signByLeanSphincs(PackedUserOperation memory op) private returns (bytes memory) {
        return _keyApproval(LEAN, abi.encodePacked(leanA.publicKey()), _leanSphincsSignature(leanA, _final(op)));
    }

    /// @dev The lower id approves the proposal, the other signs last.
    function _signByTwoDevices(PackedUserOperation memory op) private returns (bytes memory) {
        bytes32 proposal = _proposal(address(validator), false, op, 0, configuration);
        bool aFirst = _compositeId(keyA) < _compositeId(keyB);
        bytes memory a = _deviceApproval(BOB, LEAN, leanA, aFirst ? proposal : _final(op));
        bytes memory b = _deviceApproval(CAROL, LEAN, leanB, aFirst ? _final(op) : proposal);
        return aFirst ? bytes.concat(a, b) : bytes.concat(b, a);
    }

    function _signByTwoPeople(PackedUserOperation memory op) private returns (bytes memory) {
        bytes32 proposal = _proposal(address(validator), false, op, 0, configuration);
        bool aFirst = _compositeId(keyA) < _compositeId(keyB);
        bytes memory a = _personApproval(keyA, BOB, leanA, aFirst ? proposal : _final(op));
        bytes memory b = _personApproval(keyB, CAROL, leanB, aFirst ? _final(op) : proposal);
        return aFirst ? bytes.concat(a, b) : bytes.concat(b, a);
    }

    function _guardianSigns(PackedUserOperation memory op) private returns (bytes memory) {
        return _permissionSignature(2, _keyPairApproval(keyA, 0x6a01, leanA, _guardianFinal(op)));
    }

    function _twoGuardiansSign(PackedUserOperation memory op) private returns (bytes memory) {
        bytes32 proposal =
            GuardianSignatures.proposalDigest(address(signer), op.sender, ID, op.callData, op.nonce, configuration);
        bool aFirst = _compositeId(keyA) < _compositeId(keyB);
        bytes memory a = _keyPairApproval(keyA, 0x6a01, leanA, aFirst ? proposal : _guardianFinal(op));
        bytes memory b = _keyPairApproval(keyB, 0x6a02, leanB, aFirst ? _guardianFinal(op) : proposal);
        return _permissionSignature(2, aFirst ? bytes.concat(a, b) : bytes.concat(b, a));
    }

    /// @dev The twin's leanSPHINCS signatures are any bytes of a signature's length, which its verifiers accept.
    function _leanSphincsSignature(LeanSphincsTestSigner key, bytes32 hash)
        internal
        override
        returns (bytes memory signature)
    {
        if (!twin) return super._leanSphincsSignature(key, hash);
        signature = new bytes(LEAN_SPHINCS_SIGNATURE_LENGTH);
        for (uint256 i; i < signature.length; i += 32) {
            assembly ("memory-safe") {
                mstore(add(add(signature, 0x20), i), not(0))
            }
        }
    }

    // ==================== Keys and accounts ====================

    /// @dev A person: 1 of 3 of their devices, `device` first.
    function _person(bytes memory device, uint256 seed) private pure returns (bytes memory) {
        bytes[] memory devices = new bytes[](3);
        devices[0] = abi.encodePacked(COMPOSITE_KEY_VERIFIER, device);
        for (uint256 i = 1; i < 3; i++) {
            devices[i] = abi.encodePacked(
                COMPOSITE_KEY_VERIFIER, _deviceKey(seed << 8 | i, LEAN, keccak256(abi.encode(seed, i)))
            );
        }
        return _compositeKey(1, devices, "");
    }

    /// @dev `person`'s approval of `hash` with its first device, `passkey` and `lean`'s.
    function _personApproval(bytes memory person, uint256 passkey, LeanSphincsTestSigner lean, bytes32 hash)
        private
        returns (bytes memory)
    {
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, hash);
        return
            _keyApproval(
                COMPOSITE_KEY_VERIFIER, person, _compositeEntry(0, _deviceSignature(passkey, LEAN, lean, digest))
            );
    }

    /// @dev A recovery code's guardian: 2 of 2, its secp256k1 key's address and its leanSPHINCS key.
    function _keyPair(uint256 privateKey, bytes32 leanKey) private pure returns (bytes memory) {
        bytes[] memory members = new bytes[](2);
        (members[0], members[1]) = (abi.encodePacked(vm.addr(privateKey)), _leanSphincsMember(LEAN, leanKey));
        return _compositeKey(2, members, "");
    }

    function _keyPairApproval(bytes memory key, uint256 privateKey, LeanSphincsTestSigner lean, bytes32 hash)
        private
        returns (bytes memory)
    {
        bytes32 digest = _compositeDigest(COMPOSITE_KEY_VERIFIER, hash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return _keyApproval(
            COMPOSITE_KEY_VERIFIER,
            key,
            bytes.concat(
                _compositeEntry(0, abi.encodePacked(r, s, v)), _compositeEntry(1, _leanSphincsSignature(lean, digest))
            )
        );
    }

    /// @dev An account whose root is device A alone.
    function _deviceAccount() private {
        keyA = _deviceKey(BOB, LEAN, leanA.publicKey());
        account = kernelFactory.deploy(_root(_one(_compositeId(keyA)), 1), 0);
    }

    /// @dev An account whose root is device A and whose recovery's guardians are `guardians`, under `threshold`.
    function _recoverable(address[] memory guardians, uint24 threshold) private {
        uint24[] memory weights = new uint24[](guardians.length);
        for (uint256 i; i < weights.length; i++) {
            weights[i] = 1;
        }
        bytes memory guardianConfig = GuardianSignatures.config(guardians, weights, threshold, bytes32(0));
        KernelInstall[] memory installs = new KernelInstall[](4);
        installs[0] = _rootInstall(address(validator), _rootData(_one(_deviceOwner(BOB, LEAN, leanA.publicKey())), 1));
        timelock = address(new TimelockPolicy());
        KernelInstall[3] memory recovery =
            _recoveryPackages(address(new ScopedCallPolicy()), timelock, address(signer), guardianConfig);
        (installs[1], installs[2], installs[3]) = (recovery[0], recovery[1], recovery[2]);
        account = kernelFactory.deploy(installs, 0);
        configuration = keccak256(guardianConfig);
    }

    /// @dev The recovery's proposal: the timelock's `createProposal` of the root's rotation.
    function _recoveryProposal() private view returns (PackedUserOperation memory) {
        address[] memory targets = new address[](2);
        (targets[0], targets[1]) = (address(validator), address(validator));
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(WeightedValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WeightedValidator.onInstall, (_config(CAROL, 1)));
        uint256 nonce = _permissionNonce(PERMISSION, 1, true);
        bytes memory rotation = _batch(targets, data);
        return _op(
            account,
            _permissionNonce(PERMISSION, 0, true),
            "",
            _single(timelock, 0, abi.encodeCall(TimelockPolicy.createProposal, (ID, rotation, nonce)))
        );
    }

    function _root(address[] memory owners, uint24 threshold) private returns (KernelInstall[] memory installs) {
        installs = new KernelInstall[](1);
        installs[0] = _rootInstall(address(validator), _rootData(owners, threshold));
        configuration = keccak256(_rootData(owners, threshold));
    }

    function _rootData(address[] memory owners, uint24 threshold) private pure returns (bytes memory) {
        uint24[] memory weights = new uint24[](owners.length);
        for (uint256 i; i < weights.length; i++) {
            weights[i] = 1;
        }
        return abi.encode(owners, weights, threshold, bytes32(0));
    }

    function _one(address owner) private pure returns (address[] memory owners) {
        owners = new address[](1);
        owners[0] = owner;
    }

    /// @dev The operation's one call, to an address with no code: what it costs is nearly all the signature's.
    function _call() private pure returns (bytes memory) {
        return _single(address(0xBEEF), 0, "");
    }

    function _final(PackedUserOperation memory op) private view returns (bytes32) {
        return _finalDigest(address(validator), false, _signingHash(op), op.nonce, configuration);
    }

    function _guardianFinal(PackedUserOperation memory op) private view returns (bytes32) {
        return GuardianSignatures.finalDigest(address(signer), _signingHash(op), configuration, true);
    }

    function _personalSign(bytes32 hash) private view returns (bytes32) {
        return _typedDataHash(
            _domainSeparator(account), keccak256(abi.encode(keccak256("PersonalSign(bytes prefixed)"), hash))
        );
    }

    // ==================== Measurement ====================

    function _report(
        string memory label,
        PackedUserOperation memory op,
        function(PackedUserOperation memory) internal returns (bytes memory) sign,
        uint256 leanSignatures
    ) private {
        Measured memory measured = _measure(op, sign, leanSignatures);
        console2.log(label);
        console2.log("  verification gas %d, handleOps gas %d", measured.verification, measured.handleOps);
        console2.log("  transaction gas %d", measured.transaction);
        console2.log("  operation bytes %d, signature bytes %d", measured.operationBytes, measured.signatureBytes);
    }

    function _measure(
        PackedUserOperation memory op,
        function(PackedUserOperation memory) internal returns (bytes memory) sign,
        uint256 leanSignatures
    ) private returns (Measured memory measured) {
        op = _limited(op, VERIFICATION_GAS);
        op.signature = sign(op);
        measured.signatureBytes = op.signature.length;
        measured.operationBytes = abi.encode(op).length;
        uint256 snapshot = vm.snapshotState();
        (bool taken, uint256 actual, uint256 transaction) = _run(op);
        assertTrue(taken, "the operation is taken");
        measured.transaction = transaction;
        measured.handleOps = _callGas(_handleOps(op), transaction);
        vm.revertToState(snapshot);
        if (leanSignatures == 0) {
            measured.verification = _leastVerification(op, sign);
            return measured;
        }
        // The twin: the same operation, its leanSPHINCS verifier accepting anything.
        vm.etch(LEAN, ACCEPT_ALL);
        uint256 twinActual;
        (taken, twinActual,) = _run(op);
        assertTrue(taken, "the twin is taken");
        vm.revertToState(snapshot);
        vm.etch(LEAN, ACCEPT_ALL);
        twin = true;
        measured.verification = _leastVerification(op, sign) + actual - twinActual;
        twin = false;
        vm.revertToState(snapshot);
    }

    /// @dev The least `verificationGasLimit` under which `op`, signed again for it, is taken. One less is refused as
    ///      over the limit: so the gas EntryPoint measured is that limit.
    function _leastVerification(
        PackedUserOperation memory op,
        function(PackedUserOperation memory) internal returns (bytes memory) sign
    ) private returns (uint256 low) {
        low = 1;
        uint256 high = VERIFICATION_GAS;
        while (low < high) {
            uint256 middle = (low + high) / 2;
            PackedUserOperation memory probe = _limited(op, uint128(middle));
            probe.signature = sign(probe);
            uint256 snapshot = vm.snapshotState();
            (bool taken,,) = _run(probe);
            vm.revertToState(snapshot);
            if (taken) high = middle;
            else low = middle + 1;
        }
        PackedUserOperation memory below = _limited(op, uint128(low - 1));
        below.signature = sign(below);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = below;
        uint256 belowSnapshot = vm.snapshotState();
        vm.prank(submitter, submitter);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA26 over verificationGasLimit"));
        ENTRY_POINT.handleOps(ops, payable(submitter));
        vm.revertToState(belowSnapshot);
    }

    /// @dev `op` alone in `handleOps`, a transaction of its own: whether it was taken, EntryPoint's `actualGasUsed`
    ///      and the transaction's gas. Its calls must run.
    function _run(PackedUserOperation memory op) private returns (bool taken, uint256 actual, uint256 transaction) {
        bytes memory data = _handleOps(op);
        vm.recordLogs();
        vm.prank(submitter, submitter);
        (taken,) = address(ENTRY_POINT).call(data);
        transaction = vm.lastCallGas().gasTotalUsed;
        if (!taken) return (false, 0, 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] != IEntryPoint.UserOperationEvent.selector) continue;
            bool success;
            (, success,, actual) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            assertTrue(success, "the operation's calls run");
        }
    }

    function _handleOps(PackedUserOperation memory op) private view returns (bytes memory) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        return abi.encodeCall(IEntryPoint.handleOps, (ops, payable(submitter)));
    }

    /// @dev What a call with `data` spent, from its transaction's gas: less 21,000 and its call data at the standard
    ///      rate, which must have been above EIP-7623's floor.
    function _callGas(bytes memory data, uint256 transaction) private pure returns (uint256 spent) {
        uint256 zeros;
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] == 0) zeros += 1;
        }
        uint256 standard = 4 * zeros + 16 * (data.length - zeros);
        uint256 floor = 10 * (zeros + 4 * (data.length - zeros));
        spent = transaction - 21_000 - standard;
        assertGt(standard + spent, floor, "the floor is under the call's gas");
    }

    /// @dev A copy of `op` with verification gas `verification`, unsigned.
    function _limited(PackedUserOperation memory op, uint128 verification)
        private
        pure
        returns (PackedUserOperation memory)
    {
        return PackedUserOperation({
            sender: op.sender,
            nonce: op.nonce,
            initCode: op.initCode,
            callData: op.callData,
            accountGasLimits: bytes32(uint256(verification) << 128 | CALL_GAS),
            preVerificationGas: op.preVerificationGas,
            gasFees: op.gasFees,
            paymasterAndData: op.paymasterAndData,
            signature: ""
        });
    }
}
