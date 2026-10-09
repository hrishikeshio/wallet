// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {PackedUserOperation} from "../../src/account-abstraction/interfaces/PackedUserOperation.sol";
import {IModule} from "../../src/kernel-7579-plugins/src/interfaces/IERC7579Modules.sol";
import {WeightedECDSASigner} from "../../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {GuardianSignatures} from "./GuardianSignatures.sol";

/// @dev A contract that accepts every ERC-1271 signature.
contract AcceptingSmartWallet {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

/// @dev The vendored WeightedECDSASigner (PR #61) as Slice ID's recovery signer: guardians are
/// ECDSA keys (EOAs or EIP-7702-delegated EOAs), and a recovery operation needs approvals worth
/// the threshold.
contract WeightedECDSASignerTest is Test {
    bytes32 private constant ID = bytes32(bytes4(0x5ec0e7ed));
    bytes32 private constant OTHER_ID = bytes32(bytes4(0x0bad0bad));
    address private constant ACCOUNT = address(0xAcc0);
    address private constant OTHER_ACCOUNT = address(0xAcc1);
    uint256 private constant KEY_A = 0xA11CE;
    uint256 private constant KEY_B = 0xB0B;
    uint256 private constant KEY_C = 0xC0C;
    uint256 private constant OUTSIDER = 0xBAD;
    bytes32 private constant USER_OP_HASH = keccak256("recovery operation");
    bytes private constant CALL_DATA = hex"e9ae5c53";
    uint256 private constant SUCCESS = 0;
    uint256 private constant FAILURE = 1;
    /// @dev Kernel permission nonce: mode, type 0x02, the 4-byte id, sequence 0.
    uint256 private constant NONCE = uint256(0x02) << 240 | uint256(uint32(bytes4(ID))) << 208;
    uint256 private constant REPLAYABLE_NONCE = uint256(0x40) << 248 | NONCE;

    WeightedECDSASigner private signer;

    function setUp() public {
        signer = new WeightedECDSASigner();
    }

    // ==================== Installation ====================

    function testInstallRecordsGuardiansAndBumpsTheConfigurationEpoch() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 2, 3), 4);

        (uint24 totalWeight, uint24 threshold,) = signer.weightedStorage(ID, ACCOUNT);
        assertEq(totalWeight, 6);
        assertEq(threshold, 4);
        (uint24 weightB,) = signer.guardian(vm.addr(KEY_B), ID, ACCOUNT);
        assertEq(weightB, 2);
        assertEq(signer.configurationEpoch(ID, ACCOUNT), 1);
        assertTrue(signer.isModuleType(6));
    }

    function testInstallRejectsAZeroGuardian() public {
        address[] memory guardians = _guardians(KEY_A, KEY_B, KEY_C);
        guardians[1] = address(0);
        _expectInstallRevert(guardians, _weights(1, 1, 1), 2, WeightedECDSASigner.ZeroAddressGuardian.selector);
    }

    function testInstallRejectsTheAccountAsItsOwnGuardian() public {
        address[] memory guardians = _guardians(KEY_A, KEY_B, KEY_C);
        guardians[2] = ACCOUNT;
        _expectInstallRevert(guardians, _weights(1, 1, 1), 2, WeightedECDSASigner.GuardianCannotBeSelf.selector);
    }

    function testInstallRejectsADuplicateGuardian() public {
        address[] memory guardians = _guardians(KEY_A, KEY_B, KEY_C);
        guardians[2] = guardians[0];
        _expectInstallRevert(guardians, _weights(1, 1, 1), 2, WeightedECDSASigner.GuardianAlreadyEnabled.selector);
    }

    function testInstallRejectsZeroWeightsAndUnreachableThresholds() public {
        address[] memory guardians = _guardians(KEY_A, KEY_B, KEY_C);
        _expectInstallRevert(guardians, _weights(1, 0, 1), 1, WeightedECDSASigner.ZeroWeight.selector);
        _expectInstallRevert(guardians, _weights(1, 1, 1), 0, WeightedECDSASigner.ZeroThreshold.selector);
        _expectInstallRevert(guardians, _weights(1, 1, 1), 4, WeightedECDSASigner.ThresholdExceedsTotalWeight.selector);
    }

    function testInstallRejectsMismatchedOrEmptyGuardianLists() public {
        uint24[] memory twoWeights = new uint24[](2);
        twoWeights[0] = 1;
        twoWeights[1] = 1;
        _expectInstallRevert(
            _guardians(KEY_A, KEY_B, KEY_C), twoWeights, 1, WeightedECDSASigner.LengthMismatch.selector
        );
        _expectInstallRevert(new address[](0), new uint24[](0), 1, WeightedECDSASigner.EmptyGuardians.selector);
    }

    function testInstallRefusesAnInstalledConfiguration() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        _expectInstallRevert(
            _guardians(KEY_A, KEY_B, KEY_C),
            _weights(1, 1, 1),
            2,
            abi.encodeWithSelector(IModule.AlreadyInitialized.selector, ACCOUNT)
        );
    }

    function testUninstallRemovesGuardiansAndKeepsTheEpoch() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        vm.prank(ACCOUNT);
        signer.onUninstall(abi.encodePacked(ID));

        (uint24 totalWeight, uint24 threshold, address first) = signer.weightedStorage(ID, ACCOUNT);
        assertEq(totalWeight, 0);
        assertEq(threshold, 0);
        assertEq(first, address(0));
        (uint24 weightA, address nextA) = signer.guardian(vm.addr(KEY_A), ID, ACCOUNT);
        assertEq(weightA, 0);
        assertEq(nextA, address(0));
        assertEq(signer.configurationEpoch(ID, ACCOUNT), 1);

        vm.expectRevert(abi.encodeWithSelector(IModule.NotInitialized.selector, ACCOUNT));
        vm.prank(ACCOUNT);
        signer.onUninstall(abi.encodePacked(ID));
    }

    // ==================== Thresholds and weights ====================

    function testAOneOfOneGuardianSignsTheOperationAlone() public {
        _install(_guardians(KEY_A), _weights(1), 1);

        assertEq(_check(NONCE, _signature(new uint256[](0), KEY_A, NONCE, 1)), SUCCESS);
        assertEq(_check(REPLAYABLE_NONCE, _signature(new uint256[](0), KEY_A, REPLAYABLE_NONCE, 1)), SUCCESS);
        assertEq(_check(NONCE, _signature(new uint256[](0), OUTSIDER, NONCE, 1)), FAILURE);
    }

    function testTwoOfThreeNeedsTwoDistinctGuardians() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);

        assertEq(_check(NONCE, _signature(_keys(KEY_A), KEY_B, NONCE, 1)), SUCCESS);
        assertEq(_check(NONCE, _signature(_keys(KEY_C), KEY_A, NONCE, 1)), SUCCESS);
        assertEq(_check(NONCE, _signature(new uint256[](0), KEY_B, NONCE, 1)), FAILURE);
        // A guardian who approves and also finalizes counts once.
        assertEq(_check(NONCE, _signature(_keys(KEY_A), KEY_A, NONCE, 1)), FAILURE);
        // Every approver plus a finalizer drawn from them: still two distinct guardians.
        assertEq(_check(NONCE, _signature(_keys(KEY_A, KEY_B), KEY_A, NONCE, 1)), SUCCESS);
    }

    function testWeightsCountTowardTheThreshold() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(3, 1, 1), 3);

        assertEq(_check(NONCE, _signature(new uint256[](0), KEY_A, NONCE, 1)), SUCCESS);
        assertEq(_check(NONCE, _signature(_keys(KEY_B), KEY_C, NONCE, 1)), FAILURE);
        assertEq(_check(NONCE, _signature(_keys(KEY_B, KEY_C), KEY_A, NONCE, 1)), SUCCESS);
    }

    // ==================== Ordering and duplicates ====================

    function testApprovalsMustBeInAscendingSignerOrder() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 3);
        uint256[] memory sorted = GuardianSignatures.sortByAddress(_keys(KEY_A, KEY_B));
        bytes32 proposal = _proposal(NONCE, 1);
        bytes memory descending = bytes.concat(
            GuardianSignatures.sign(sorted[1], proposal),
            GuardianSignatures.sign(sorted[0], proposal),
            GuardianSignatures.sign(KEY_C, _final(NONCE, 1))
        );

        _expectCheckRevert(NONCE, descending, WeightedECDSASigner.SignersNotSorted.selector);
    }

    function testADuplicateApprovalIsRejected() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        bytes32 proposal = _proposal(NONCE, 1);
        bytes memory duplicated = bytes.concat(
            GuardianSignatures.sign(KEY_A, proposal),
            GuardianSignatures.sign(KEY_A, proposal),
            GuardianSignatures.sign(KEY_A, _final(NONCE, 1))
        );

        _expectCheckRevert(NONCE, duplicated, WeightedECDSASigner.SignersNotSorted.selector);
    }

    function testAnApprovalFromANonGuardianReverts() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);

        _expectCheckRevert(
            NONCE, _signature(_keys(OUTSIDER), KEY_A, NONCE, 1), WeightedECDSASigner.ZeroWeightSigner.selector
        );
    }

    function testASignatureThatRecoversNoAddressNeverCounts() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 1);
        bytes memory unrecoverable = new bytes(65);

        assertEq(ECDSA.tryRecover(_final(NONCE, 1), unrecoverable), address(0));
        assertEq(_check(NONCE, unrecoverable), FAILURE);
        _expectCheckRevert(
            NONCE,
            bytes.concat(unrecoverable, GuardianSignatures.sign(KEY_A, _final(NONCE, 1))),
            WeightedECDSASigner.SignersNotSorted.selector
        );
    }

    function testMalformedSignaturesFail() public {
        _install(_guardians(KEY_A), _weights(1), 1);
        bytes memory valid = _signature(new uint256[](0), KEY_A, NONCE, 1);

        assertEq(_check(NONCE, ""), FAILURE);
        assertEq(_check(NONCE, bytes.concat(valid, hex"00")), FAILURE);
        assertEq(_check(NONCE, _slice(valid, 64)), FAILURE);
    }

    // ==================== What a signature binds ====================

    function testSignaturesBindTheOperationAndTheAccount() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        bytes memory signature = _signature(_keys(KEY_A), KEY_B, NONCE, 1);

        // Another user operation hash: the final signature recovers someone else.
        vm.prank(ACCOUNT);
        assertEq(signer.checkUserOpSignature(ID, _userOp(NONCE, signature), keccak256("other operation")), FAILURE);
        // Other calldata or another nonce: the approval recovers a non-guardian.
        PackedUserOperation memory otherCall = _userOp(NONCE, signature);
        otherCall.callData = hex"deadbeef";
        vm.expectRevert(WeightedECDSASigner.ZeroWeightSigner.selector);
        vm.prank(ACCOUNT);
        signer.checkUserOpSignature(ID, otherCall, USER_OP_HASH);
        _expectCheckRevert(NONCE + 1, signature, WeightedECDSASigner.ZeroWeightSigner.selector);
        // Another account or permission has no guardians here.
        vm.prank(OTHER_ACCOUNT);
        assertEq(signer.checkUserOpSignature(ID, _userOp(NONCE, signature), USER_OP_HASH), FAILURE);
        vm.prank(ACCOUNT);
        assertEq(signer.checkUserOpSignature(OTHER_ID, _userOp(NONCE, signature), USER_OP_HASH), FAILURE);
    }

    function testSignaturesFromAnEarlierInstallationNeverValidate() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        bytes memory firstEpoch = _signature(_keys(KEY_A), KEY_B, NONCE, 1);
        assertEq(_check(NONCE, firstEpoch), SUCCESS);

        vm.prank(ACCOUNT);
        signer.onUninstall(abi.encodePacked(ID));
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);

        assertEq(signer.configurationEpoch(ID, ACCOUNT), 2);
        _expectCheckRevert(NONCE, firstEpoch, WeightedECDSASigner.ZeroWeightSigner.selector);
        assertEq(_check(NONCE, _signature(new uint256[](0), KEY_A, NONCE, 1)), FAILURE);
        assertEq(_check(NONCE, _signature(_keys(KEY_A), KEY_B, NONCE, 2)), SUCCESS);
    }

    function testAPersonalSignatureOverTheDigestFails() public {
        _install(_guardians(KEY_A), _weights(1), 1);
        bytes memory personal = GuardianSignatures.sign(KEY_A, ECDSA.toEthSignedMessageHash(_final(NONCE, 1)));
        bytes memory overTheRawHash = GuardianSignatures.sign(KEY_A, USER_OP_HASH);

        assertEq(_check(NONCE, personal), FAILURE);
        assertEq(_check(NONCE, overTheRawHash), FAILURE);
    }

    // ==================== Chains ====================

    function testReplayableSignaturesVerifyOnEveryChain() public {
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        vm.chainId(8453);
        bytes memory signature = _signature(_keys(KEY_C), KEY_A, REPLAYABLE_NONCE, 1);

        uint64[4] memory chains = [uint64(1), 10, 8453, 42161];
        for (uint256 i = 0; i < chains.length; i++) {
            vm.chainId(chains[i]);
            assertEq(_check(REPLAYABLE_NONCE, signature), SUCCESS);
        }
    }

    function testChainBoundSignaturesFailOnAnotherChain() public {
        _install(_guardians(KEY_A), _weights(1), 1);
        vm.chainId(8453);
        bytes memory signature = _signature(new uint256[](0), KEY_A, NONCE, 1);
        assertEq(_check(NONCE, signature), SUCCESS);

        vm.chainId(1);
        assertEq(_check(NONCE, signature), FAILURE);
    }

    function testModesDoNotShareSignatures() public {
        _install(_guardians(KEY_A), _weights(1), 1);
        bytes memory replayable = _signature(new uint256[](0), KEY_A, REPLAYABLE_NONCE, 1);
        bytes memory chainBound = _signature(new uint256[](0), KEY_A, NONCE, 1);

        assertEq(_check(NONCE, replayable), FAILURE);
        assertEq(_check(REPLAYABLE_NONCE, chainBound), FAILURE);
    }

    // ==================== Guardian kinds ====================

    function testAGuardianDelegatedWithEip7702SignsWithItsKey() public {
        AcceptingSmartWallet delegate = new AcceptingSmartWallet();
        vm.signAndAttachDelegation(address(delegate), KEY_A);
        address guardianA = vm.addr(KEY_A);
        assertEq(guardianA.code, abi.encodePacked(hex"ef0100", address(delegate)));
        _install(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);

        assertEq(_check(NONCE, _signature(_keys(KEY_B), KEY_A, NONCE, 1)), SUCCESS);
        // Its delegate accepts any ERC-1271 signature; the signer never asks it.
        bytes memory forged = bytes.concat(GuardianSignatures.sign(KEY_B, _proposal(NONCE, 1)), new bytes(65));
        assertEq(_check(NONCE, forged), FAILURE);
    }

    function testAContractGuardianCannotSign() public {
        address wallet = address(new AcceptingSmartWallet());
        address[] memory guardians = new address[](1);
        guardians[0] = wallet;
        _install(guardians, _weights(1), 1);

        assertEq(_check(NONCE, new bytes(65)), FAILURE);
        assertEq(_check(NONCE, _signature(new uint256[](0), KEY_A, NONCE, 1)), FAILURE);
    }

    // ==================== Helpers ====================

    function _install(address[] memory guardians, uint24[] memory weights, uint24 threshold) private {
        vm.prank(ACCOUNT);
        signer.onInstall(abi.encodePacked(ID, abi.encode(guardians, weights, threshold)));
    }

    function _expectInstallRevert(address[] memory guardians, uint24[] memory weights, uint24 threshold, bytes4 err)
        private
    {
        _expectInstallRevert(guardians, weights, threshold, abi.encodeWithSelector(err));
    }

    function _expectInstallRevert(
        address[] memory guardians,
        uint24[] memory weights,
        uint24 threshold,
        bytes memory err
    ) private {
        vm.expectRevert(err);
        vm.prank(ACCOUNT);
        signer.onInstall(abi.encodePacked(ID, abi.encode(guardians, weights, threshold)));
    }

    function _userOp(uint256 nonce, bytes memory signature) private pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: ACCOUNT,
            nonce: nonce,
            initCode: "",
            callData: CALL_DATA,
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: signature
        });
    }

    function _check(uint256 nonce, bytes memory signature) private returns (uint256) {
        vm.prank(ACCOUNT);
        return signer.checkUserOpSignature(ID, _userOp(nonce, signature), USER_OP_HASH);
    }

    function _expectCheckRevert(uint256 nonce, bytes memory signature, bytes4 err) private {
        vm.expectRevert(err);
        vm.prank(ACCOUNT);
        signer.checkUserOpSignature(ID, _userOp(nonce, signature), USER_OP_HASH);
    }

    function _proposal(uint256 nonce, uint256 epoch) private view returns (bytes32) {
        return GuardianSignatures.proposalDigest(address(signer), ACCOUNT, ID, CALL_DATA, nonce, epoch);
    }

    function _final(uint256 nonce, uint256 epoch) private view returns (bytes32) {
        return
            GuardianSignatures.finalDigest(address(signer), USER_OP_HASH, epoch, GuardianSignatures.isReplayable(nonce));
    }

    function _signature(uint256[] memory approvers, uint256 finalizer, uint256 nonce, uint256 epoch)
        private
        view
        returns (bytes memory)
    {
        return GuardianSignatures.encode(approvers, _proposal(nonce, epoch), finalizer, _final(nonce, epoch));
    }

    function _keys(uint256 a) private pure returns (uint256[] memory keys) {
        keys = new uint256[](1);
        keys[0] = a;
    }

    function _keys(uint256 a, uint256 b) private pure returns (uint256[] memory keys) {
        keys = new uint256[](2);
        keys[0] = a;
        keys[1] = b;
    }

    function _guardians(uint256 a) private pure returns (address[] memory guardians) {
        guardians = new address[](1);
        guardians[0] = vm.addr(a);
    }

    function _guardians(uint256 a, uint256 b, uint256 c) private pure returns (address[] memory guardians) {
        guardians = new address[](3);
        guardians[0] = vm.addr(a);
        guardians[1] = vm.addr(b);
        guardians[2] = vm.addr(c);
    }

    function _weights(uint24 a) private pure returns (uint24[] memory weights) {
        weights = new uint24[](1);
        weights[0] = a;
    }

    function _weights(uint24 a, uint24 b, uint24 c) private pure returns (uint24[] memory weights) {
        weights = new uint24[](3);
        weights[0] = a;
        weights[1] = b;
        weights[2] = c;
    }

    function _slice(bytes memory data, uint256 length) private pure returns (bytes memory result) {
        result = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            result[i] = data[i];
        }
    }
}
