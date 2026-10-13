// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {INonceManager} from "account-abstraction/interfaces/INonceManager.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {
    CallPolicy,
    ParamRule,
    Permission
} from "../../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {SudoPolicy} from "../../src/kernel-7579-plugins/src/policies/SudoPolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedECDSASigner} from "../../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {WebAuthnValidator} from "../../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {GuardianSignatures} from "../WeightedECDSASigner/GuardianSignatures.sol";
import {Erc7562Trace} from "../utils/Erc7562Trace.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IKernelV4Stop {
    error InvalidVid(bytes21 validationId);

    function installModule(bool replayable, uint256 nonce, KernelInstall[] calldata packages, bytes calldata signature)
        external
        payable;
    function setValidNonceFrom(uint64 sequence) external payable;
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
}

/// @dev The stop of a recovery request that one passkey signs once for every chain, whatever each
///      chain ran before, through Kernel v4 (c960b42) and EntryPoint v0.9 `handleOps`.
///
///      It is one operation in Kernel's replayable mode (nonce bit 0x40) with a zero fee, whose
///      only calls are EntryPoint's `incrementNonce`, twice, on the request's own key. Unlike the
///      stop of ZeroFeeAccountChange.t.sol, which runs on nonce key 0 of the signer's replayable
///      key, beside every other account change, it runs on a key of its own: the signer's
///      replayable key under the request's own two-byte nonce key. Nothing else of the account is
///      signed there, so the key stands at sequence 0 on every chain and the one signature serves
///      them all. An EOA that holds none of the account's keys sends it and pays for the
///      transaction. The account holds no ETH and no EntryPoint deposit, and the block has a base
///      fee.
contract OnePromptStopTest is KernelV4Harness {
    bytes4 private constant DEVICE_ID = 0xde71ce01;
    bytes4 private constant LATER_DEVICE_ID = 0xde71ce02;
    bytes4 private constant RECOVERY_ID = 0x7ec0ae42;
    /// @dev The request's own nonce key under the recovery permission, 1 to 65,535.
    uint16 private constant REQUEST_KEY = 0x51ce;
    uint48 private constant DELAY = 3 days;
    uint48 private constant EXPIRATION = 30 days;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant DEVICE_KEY = 0xDE71CE;
    uint256 private constant LATER_DEVICE_KEY = 0xDE71CE02;
    uint256 private constant NEW_ROOT_KEY = 0xB0B;
    uint256 private constant GUARDIAN_KEY = 0xC0FFEE;
    uint256 private constant RECOVERY_POLICIES = 2;
    uint256 private constant BASE_FEE = 30 gwei;
    /// @dev What the relayer's terms have a stop signed with (RELAYER-SPEC §4.3).
    uint256 private constant VERIFICATION_GAS = 800_000;
    uint256 private constant CALL_GAS = 1_000_000;
    bool private constant ROOT = false;
    bool private constant DEVICE = true;
    bytes32 private constant ANY_CHAIN_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");

    enum Proposed {
        Nowhere,
        Pending,
        PastItsDelay
    }

    WebAuthnValidator private rootValidator;
    SudoPolicy private sudoPolicy;
    WebAuthnSigner private webAuthnSigner;
    CallPolicy private callPolicy;
    TimelockPolicy private timelock;
    WeightedECDSASigner private guardians;
    KernelInstall[] private packages;
    address private account;
    /// @dev The same account at another index, with no code.
    address private fresh;
    address private relayer = makeAddr("Slice relayer");
    address private stranger = makeAddr("stranger");

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WebAuthnValidator();
        sudoPolicy = new SudoPolicy();
        webAuthnSigner = new WebAuthnSigner();
        callPolicy = new CallPolicy();
        timelock = new TimelockPolicy();
        guardians = new WeightedECDSASigner();
        submitter = relayer;
        vm.deal(relayer, 1 ether);
        vm.fee(BASE_FEE);

        packages.push(_rootInstall(address(rootValidator), _webAuthnInstallData(ROOT_KEY)));
        packages.push(_policyInstall(DEVICE_ID, address(sudoPolicy), ""));
        packages.push(_signerInstall(DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(DEVICE_KEY)));
        KernelInstall[] memory method = _recoveryMethod();
        for (uint256 i = 0; i < method.length; i++) {
            packages.push(method[i]);
        }
        account = kernelFactory.deploy(packages, 0);
        fresh = kernelFactory.getAddress(packages, 7);
    }

    // ==================== The stop's own key ====================

    function testAStopSignedByTheRootPasskeyRunsOnTheRequestsOwnKey() public {
        _assertAStopRuns(ROOT);
    }

    function testAStopSignedByADevicePasskeyRunsOnTheRequestsOwnKey() public {
        _assertAStopRuns(DEVICE);
    }

    /// @dev The stop's key is the signer's replayable key with the request's own two-byte key in
    ///      the nonce's key field: the root's is `0x40 ‖ 0x00 ‖ 20 zero bytes ‖ request key`, a
    ///      device's `0x40 ‖ 0x02 ‖ its permission id ‖ 16 zero bytes ‖ request key`. EntryPoint
    ///      counts each 192-bit key on its own, so the stop moves neither the key the signer's
    ///      account changes run on (nonce key 0) nor the request's.
    function testAStopsKeyIsNeitherTheSignersChangeKeyNorTheRequests() public pure {
        assertEq(_stopKey(ROOT), uint192(0x40) << 184 | REQUEST_KEY);
        assertEq(_stopKey(DEVICE), uint192(0x4002) << 176 | uint192(uint32(DEVICE_ID)) << 144 | REQUEST_KEY);
        assertEq(_requestKey(), uint192(0x4002) << 176 | uint192(uint32(RECOVERY_ID)) << 144 | REQUEST_KEY);
        assertTrue(_stopKey(ROOT) != _changeKey(ROOT));
        assertTrue(_stopKey(DEVICE) != _changeKey(DEVICE));
        assertTrue(_stopKey(DEVICE) != _requestKey());
    }

    // ==================== Every chain, however it stands ====================

    /// @dev Signed once, before any chain is chosen. The same bytes then run on chains that stand
    ///      differently: the signer's own account changes at sequence 0, 1 or 3 of nonce key 0;
    ///      the request's proposal never sent, pending, or past its delay and executable; and the
    ///      request's key already burned by an earlier stop. Each `incrementNonce` moves the
    ///      request's key by one from wherever it stands, so it ends two past where it stood: at
    ///      2 or more everywhere, past both of the request's nonces. The proposal (sequence 0)
    ///      and the execution (sequence 1) are then refused by EntryPoint for good.
    function testTheSameSignedStopRunsOnChainsThatStandDifferently() public {
        PackedUserOperation[2] memory stops = [_stop(ROOT), _stop(DEVICE)];
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(account, 0);
        uint256 initial = vm.snapshotState();
        uint64[4] memory chains = [uint64(1), 10, 8453, 42161];
        uint8[3] memory changes = [0, 1, 3];
        uint256 run;

        for (uint256 signer = 0; signer < 2; signer++) {
            for (uint256 c = 0; c < changes.length; c++) {
                for (uint256 p = 0; p < 3; p++) {
                    for (uint256 burned = 0; burned < 2; burned++) {
                        vm.revertToState(initial);
                        vm.chainId(chains[run++ % chains.length]);
                        bool device = signer == 1;

                        // The signer's own account changes on nonce key 0, before the stop.
                        for (uint64 i = 0; i < changes[c]; i++) {
                            _submit(_change(device, i));
                        }
                        assertEq(_sequence(_changeKey(device)), changes[c]);
                        // Where the request stands.
                        if (Proposed(p) != Proposed.Nowhere) _submit(propose);
                        if (Proposed(p) == Proposed.PastItsDelay) vm.warp(block.timestamp + DELAY + 1);
                        if (burned == 1) _burnAsAnEarlierStop();
                        uint64 before = _sequence(_requestKey());
                        assertEq(before, (Proposed(p) == Proposed.Nowhere ? 0 : 1) + 2 * burned);

                        (bool ran, uint256 charged) = _relay(stops[signer]);

                        assertTrue(ran);
                        assertEq(charged, 0);
                        assertEq(_sequence(_requestKey()), before + 2);
                        assertEq(_sequence(_stopKey(device)), 1);
                        assertEq(_sequence(_changeKey(device)), changes[c]);
                        assertEq(account.balance, 0);
                        assertEq(ENTRY_POINT.balanceOf(account), 0);
                        // Neither of the request's operations validates again, now or later.
                        _assertRefused(propose);
                        _assertRefused(execute);
                        vm.warp(block.timestamp + DELAY + 1);
                        _assertRefused(execute);
                        assertTrue(_rootIs(account, ROOT_KEY));
                    }
                }
            }
        }
        assertEq(run, 36);
    }

    // ==================== Where it does not run ====================

    /// @dev EntryPoint's sequences only grow: the same bytes run once on a chain.
    function testAStopRunsOnceOnAChain() public {
        bool[2] memory signers = [ROOT, DEVICE];
        for (uint256 i = 0; i < signers.length; i++) {
            PackedUserOperation memory stop = _stop(signers[i]);
            _submit(stop);
            _assertRefused(stop);
        }
        assertEq(_sequence(_requestKey()), 4);
    }

    /// @dev Once the recovery ran, the chain's root is the recovered passkey. The former root's
    ///      stop is then a signature of a key the account no longer holds: refused, with its
    ///      nonce unspent. A device the chain still holds stops as before, which undoes nothing:
    ///      the root stays the recovered one.
    function testAStopSignedByTheRootDoesNotRunOnceTheRecoveryExecuted() public {
        PackedUserOperation[2] memory stops = [_stop(ROOT), _stop(DEVICE)];
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(account, 0);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);
        _submit(execute);
        assertTrue(_rootIs(account, NEW_ROOT_KEY));
        assertEq(_sequence(_requestKey()), 2);

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(stops[0]);
        assertEq(_sequence(_stopKey(ROOT)), 0);

        (bool ran,) = _relay(stops[1]);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 4);
        assertTrue(_rootIs(account, NEW_ROOT_KEY));
    }

    /// @dev A device passkey the account removed on a chain stops nothing there: Kernel no longer
    ///      holds its permission and refuses the operation while validating it. Its nonce is
    ///      unspent. The root's stop is untouched by it.
    function testAStopSignedByADeviceTheChainRemovedDoesNotRun() public {
        PackedUserOperation[2] memory stops = [_stop(ROOT), _stop(DEVICE)];
        _uninstall(_policyInstall(DEVICE_ID, address(sudoPolicy), ""));
        _uninstall(_signerInstall(DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(DEVICE_KEY)));

        vm.expectRevert(_notInstalled(DEVICE_ID));
        _submit(stops[1]);
        assertEq(_sequence(_stopKey(DEVICE)), 0);
        assertEq(_sequence(_requestKey()), 0);

        (bool ran,) = _relay(stops[0]);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 2);
    }

    /// @dev Where the account has no code EntryPoint refuses every operation of it without
    ///      `initCode`, and a replayable operation carries none. KernelFactory checks no caller:
    ///      once anyone creates the account there, the same bytes run. The device here is one the
    ///      account is created with.
    function testAStopRunsWhereTheAccountHasNoCodeOnlyOnceItIsDeployed() public {
        bool[2] memory signers = [ROOT, DEVICE];
        uint256 initial = vm.snapshotState();
        for (uint256 i = 0; i < signers.length; i++) {
            vm.revertToState(initial);
            PackedUserOperation memory stop = _stopOf(fresh, signers[i], _stopNonce(signers[i], 0));
            assertEq(fresh.code.length, 0);

            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA20 account not deployed"));
            _submit(stop);

            vm.prank(stranger);
            kernelFactory.deploy(packages, 7);
            (bool ran, uint256 charged) = _relayOf(fresh, stop);
            assertTrue(ran);
            assertEq(charged, 0);
            assertEq(uint64(ENTRY_POINT.getNonce(fresh, _requestKey())), 2);
            assertEq(fresh.balance, 0);
        }
    }

    /// @dev Why a stop is worth keeping for a chain where the account has no code. A recoverer can
    ///      create the account there (it starts with the recovery it was created with) and send
    ///      the request's proposal. The stop signed long before, for no chain in particular, still
    ///      runs then: the request's key goes from 1 to 3 and the execution never validates.
    function testAStopSignedBeforeTheAccountExistsEndsARequestStartedThereLater() public {
        PackedUserOperation memory stop = _stopOf(fresh, ROOT, _stopNonce(ROOT, 0));
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(fresh, 0);

        vm.prank(stranger);
        kernelFactory.deploy(packages, 7);
        _submit(propose);
        assertEq(uint64(ENTRY_POINT.getNonce(fresh, _requestKey())), 1);

        (bool ran, uint256 charged) = _relayOf(fresh, stop);
        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(uint64(ENTRY_POINT.getNonce(fresh, _requestKey())), 3);
        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(execute);
        assertTrue(_rootIs(fresh, ROOT_KEY));
    }

    /// @dev A device passkey that holds only the root's approval (Kernel's `InstallPackages`
    ///      without a chain id, DeviceSelfInstall.t.sol) signs the stop before any chain holds
    ///      it. Kernel refuses the stop where the permission is not installed. Once anyone hands
    ///      the approval to the account, the same bytes run: two transactions of the relayer and
    ///      still one signature of the device.
    function testAStopSignedByAnApprovedDeviceRunsOnceItsApprovalIsHandedIn() public {
        PackedUserOperation memory stop = _unsignedStop(account, _laterDeviceStopNonce());
        stop.signature = _permissionSignature(1, _webAuthnSignature(LATER_DEVICE_KEY, _signingHash(stop)));
        KernelInstall[] memory installs = new KernelInstall[](2);
        installs[0] = _policyInstall(LATER_DEVICE_ID, address(sudoPolicy), "");
        installs[1] = _signerInstall(LATER_DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(LATER_DEVICE_KEY));
        uint256 installNonce = uint256(uint192(0x01) << 184 | uint192(uint32(LATER_DEVICE_ID)) << 152) << 64;
        bytes memory approval = _webAuthnSignature(ROOT_KEY, _anyChainInstallDigest(account, installNonce, installs));

        vm.expectRevert(_notInstalled(LATER_DEVICE_ID));
        _submit(stop);
        assertEq(_sequence(_requestKey()), 0);

        vm.prank(relayer);
        IKernelV4Stop(account).installModule(true, installNonce, installs, approval);
        (bool ran, uint256 charged) = _relay(stop);
        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(_sequence(_requestKey()), 2);
    }

    /// @dev Kernel's floor under its install nonces (`setValidNonceFrom`, which Slice never
    ///      raises) ends every unused approval of a device. It is no part of an operation's
    ///      validation: the root's stop and an installed device's both still run under it.
    function testARaisedInstallNonceFloorStopsNoStop() public {
        PackedUserOperation[2] memory stops = [_stop(ROOT), _stop(DEVICE)];
        vm.prank(account);
        IKernelV4Stop(account).setValidNonceFrom(5);

        for (uint256 i = 0; i < stops.length; i++) {
            (bool ran,) = _relay(stops[i]);
            assertTrue(ran);
        }
        assertEq(_sequence(_requestKey()), 4);
    }

    // ==================== The proposal left pending ====================

    /// @dev The stop cancels nothing: where the request's proposal ran, TimelockPolicy still
    ///      holds it as pending, with its window. It can never run: only the operation at the
    ///      proposal's own nonce executes it, and EntryPoint is past that nonce for good. The
    ///      same calls signed by the guardian at the key's next nonce are another operation, which
    ///      TimelockPolicy takes for no proposal. The record stays pending past its expiry, since
    ///      nothing writes it; the account can still cancel it, which only tidies the record.
    function testAProposalLeftPendingByAStopCanNeverRun() public {
        (PackedUserOperation memory propose, PackedUserOperation memory execute) = _recovery(account, 0);
        _submit(propose);
        (bool ran,) = _relay(_stop(ROOT));
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 3);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Pending));

        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(execute);
        // The same rotation at the key's next nonce: no proposal of TimelockPolicy's.
        PackedUserOperation memory again = _op(account, _requestNonce(3), "", execute.callData);
        _guardianSign(again);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(again);
        assertTrue(_rootIs(account, ROOT_KEY));

        vm.warp(block.timestamp + EXPIRATION + 1);
        _assertRefused(execute);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Pending));

        vm.prank(account);
        timelock.cancelProposal(bytes32(RECOVERY_ID), account, execute.callData, execute.nonce);
        assertEq(uint256(_proposalStatus(execute)), uint256(TimelockPolicy.ProposalStatus.Cancelled));
    }

    /// @dev A stop ends the request, not the key. The guardians can sign another request on the
    ///      same key from where it now stands (here 3 and 4), and its proposal runs. The first
    ///      stop's bytes are spent on this chain; a second stop by the same passkey is at
    ///      sequence 1 of the same stop key here, and at sequence 0 on a chain the first never
    ///      reached. There the first stop's bytes still run, and bring that chain to sequence 1.
    function testARequestSignedAgainOnAStoppedKeyTakesAnotherStop() public {
        PackedUserOperation memory first = _stop(ROOT);
        PackedUserOperation memory second = _stopOf(account, ROOT, _stopNonce(ROOT, 1));
        (PackedUserOperation memory propose,) = _recovery(account, 0);
        (PackedUserOperation memory proposeAgain, PackedUserOperation memory executeAgain) = _recovery(account, 3);
        uint256 missed = vm.snapshotState();

        _submit(propose);
        _submit(first);
        assertEq(_sequence(_requestKey()), 3);
        _submit(proposeAgain);
        assertEq(uint256(_proposalStatus(executeAgain)), uint256(TimelockPolicy.ProposalStatus.Pending));
        _assertRefused(first);
        (bool ran,) = _relay(second);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 6);
        vm.warp(block.timestamp + DELAY + 1);
        _assertRefused(executeAgain);

        // A chain the first stop never reached: the second waits for the first.
        vm.revertToState(missed);
        _assertRefused(second);
        _submit(first);
        (ran,) = _relay(second);
        assertTrue(ran);
        assertEq(_sequence(_requestKey()), 4);
        _assertRefused(proposeAgain);
    }

    // ==================== What Kernel reads of the key ====================

    /// @dev Of a nonce's key Kernel reads the mode byte, the validation type and, for a
    ///      permission, its four-byte id. The rest only tells EntryPoint's sequences apart: a
    ///      stop validates the same with the request's key in the two-byte field, and with any
    ///      bytes in the field Kernel ignores (twenty for the root, sixteen for a permission).
    ///      The plan uses the two-byte field alone; the wider field is free.
    function testKernelReadsNothingOfAStopsKeyButItsValidation() public {
        uint256 initial = vm.snapshotState();
        uint256[4] memory nonces = [
            uint256(0x40) << 248 | uint256(uint160(uint256(keccak256("any bytes")))) << 80 | uint256(REQUEST_KEY) << 64,
            uint256(0x40) << 248 | uint256(type(uint160).max) << 80 | uint256(type(uint16).max) << 64,
            _permissionNonce(DEVICE_ID, 0, true) | uint256(uint128(uint256(keccak256("any bytes")))) << 80
                | uint256(REQUEST_KEY) << 64,
            _permissionNonce(DEVICE_ID, 0, true) | uint256(type(uint128).max) << 80 | uint256(type(uint16).max) << 64
        ];
        for (uint256 i = 0; i < nonces.length; i++) {
            vm.revertToState(initial);
            (bool ran, uint256 charged) = _relay(_stopOf(account, i >= 2, nonces[i]));
            assertTrue(ran);
            assertEq(charged, 0);
            assertEq(_sequence(_requestKey()), 2);
            assertEq(_sequence(uint192(nonces[i] >> 64)), 1);
        }
    }

    // ==================== ERC-7562 ====================

    /// @dev The stop's validation is that of every replayable operation: Kernel asks EntryPoint
    ///      for its EIP-712 domain once (`Lib4337.chainAgnosticUserOpHash`, OP-054), and nothing
    ///      else calls EntryPoint. The modules read the passkey from storage associated with the
    ///      account and write nothing. The custom key adds no call and no storage.
    function testAStopOnItsOwnKeyValidatesLikeAnyReplayableOperation() public {
        bool[2] memory signers = [ROOT, DEVICE];
        for (uint256 i = 0; i < signers.length; i++) {
            bytes4[] memory calls = this.entryPointCalls(_stop(signers[i]));
            assertEq(calls.length, 1);
            assertEq(calls[0], bytes4(keccak256("eip712Domain()")));
            bytes4[] memory ordinary = this.entryPointCalls(_change(signers[i], 0));
            assertEq(ordinary.length, 1);
            assertEq(ordinary[0], calls[0]);
        }

        Vm.DebugStep[] memory steps = _traceValidation(_stop(ROOT));
        assertGt(_assertFollowsTheRules(steps, address(rootValidator)).reads, 0);
        steps = _traceValidation(_stop(DEVICE));
        assertGt(_assertFollowsTheRules(steps, address(webAuthnSigner)).reads, 0);
        assertEq(_assertFollowsTheRules(steps, address(sudoPolicy)).reads, 0);
    }

    function entryPointCalls(PackedUserOperation calldata op) external returns (bytes4[] memory) {
        return _entryPointCalls(_traceValidation(op));
    }

    // ==================== Gas ====================

    /// @dev What the stop takes under the relayer's terms (800,000 and 1,000,000, no fee, no
    ///      pre-verification gas), from storage committed in `setUp`: the gas of its `handleOps`,
    ///      and the least gas that transaction can be given. The passkey's signature is checked
    ///      by the P-256 precompile.
    function testGasOfAOnePromptStop() public {
        bool[2] memory signers = [ROOT, DEVICE];
        for (uint256 i = 0; i < signers.length; i++) {
            PackedUserOperation memory stop = _stop(signers[i]);
            uint256 initial = vm.snapshotState();
            _submit(stop);
            uint256 used = vm.lastCallGas().gasTotalUsed;
            assertEq(_sequence(_requestKey()), 2);
            vm.revertToState(initial);

            uint256 low = 0;
            uint256 high = 4_000_000;
            while (high - low > 1) {
                uint256 tried = (low + high) / 2;
                vm.revertToState(initial);
                if (_tryToRelay(stop, tried) && _sequence(_requestKey()) == 2) high = tried;
                else low = tried;
            }
            vm.revertToState(initial);
            emit log_named_uint(signers[i] ? "device passkey: handleOps" : "root passkey: handleOps", used);
            emit log_named_uint(
                signers[i] ? "device passkey: least gas for handleOps" : "root passkey: least gas for handleOps", high
            );
            assertLt(used, 140_000);
            assertLt(high, VERIFICATION_GAS + CALL_GAS + 200_000);
        }
    }

    function _tryToRelay(PackedUserOperation memory op, uint256 gas) private returns (bool) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(relayer, relayer);
        try ENTRY_POINT.handleOps{gas: gas}(ops, payable(relayer)) {
            return true;
        } catch {
            return false;
        }
    }

    // ==================== Helpers ====================

    function _assertAStopRuns(bool device) private {
        PackedUserOperation memory stop = _stop(device);
        assertEq(stop.gasFees, bytes32(0));
        assertEq(stop.preVerificationGas, 0);
        assertEq(stop.accountGasLimits, bytes32(VERIFICATION_GAS << 128 | CALL_GAS));
        assertEq(stop.paymasterAndData.length, 0);
        assertEq(stop.initCode.length, 0);
        assertEq(uint64(stop.nonce), 0);
        assertEq(block.basefee, BASE_FEE);
        assertEq(account.balance, 0);
        assertEq(ENTRY_POINT.balanceOf(account), 0);
        uint256 balance = relayer.balance;

        (bool ran, uint256 charged) = _relay(stop);

        assertTrue(ran);
        assertEq(charged, 0);
        assertEq(_sequence(_requestKey()), 2);
        assertEq(_sequence(_stopKey(device)), 1);
        assertEq(_sequence(_changeKey(device)), 0);
        assertEq(account.balance, 0);
        assertEq(ENTRY_POINT.balanceOf(account), 0);
        assertEq(relayer.balance, balance);
    }

    function _relay(PackedUserOperation memory op) private returns (bool ran, uint256 charged) {
        return _relayOf(account, op);
    }

    /// @dev `op` in the relayer's `handleOps`: whether its calls ran, and what EntryPoint charged.
    function _relayOf(address, PackedUserOperation memory op) private returns (bool ran, uint256 charged) {
        vm.recordLogs();
        _submit(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] != IEntryPoint.UserOperationEvent.selector) continue;
            (, ran, charged,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            return (ran, charged);
        }
        revert("handleOps included no operation");
    }

    /// @dev Kernel's refusal of an operation whose permission the account does not hold:
    ///      `InvalidVid(0x02 ‖ permission id)`, reverting validation ("AA23 reverted").
    function _notInstalled(bytes4 id) private pure returns (bytes memory) {
        return abi.encodeWithSelector(
            IEntryPoint.FailedOpWithRevert.selector,
            0,
            "AA23 reverted",
            abi.encodeWithSelector(IKernelV4Stop.InvalidVid.selector, bytes21(abi.encodePacked(bytes1(0x02), id)))
        );
    }

    function _assertRefused(PackedUserOperation memory op) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _submit(op);
    }

    /// @dev The request's EntryPoint key: the recovery permission's replayable key under the
    ///      request's own two-byte nonce key.
    function _requestKey() private pure returns (uint192) {
        return uint192(_requestNonce(0) >> 64);
    }

    function _requestNonce(uint64 sequence) private pure returns (uint256) {
        return _permissionNonce(RECOVERY_ID, sequence, true) | uint256(REQUEST_KEY) << 64;
    }

    /// @dev The stop's nonce: the signer's replayable key under the request's own nonce key.
    function _stopNonce(bool device, uint64 sequence) private pure returns (uint256) {
        return (device ? _permissionNonce(DEVICE_ID, sequence, true) : _rootNonce(sequence, true))
            | uint256(REQUEST_KEY) << 64;
    }

    function _laterDeviceStopNonce() private pure returns (uint256) {
        return _permissionNonce(LATER_DEVICE_ID, 0, true) | uint256(REQUEST_KEY) << 64;
    }

    function _stopKey(bool device) private pure returns (uint192) {
        return uint192(_stopNonce(device, 0) >> 64);
    }

    /// @dev The key the signer's account changes run on: its replayable key, nonce key 0.
    function _changeKey(bool device) private pure returns (uint192) {
        return uint192((device ? _permissionNonce(DEVICE_ID, 0, true) : _rootNonce(0, true)) >> 64);
    }

    function _sequence(uint192 key) private view returns (uint64) {
        return uint64(ENTRY_POINT.getNonce(account, key));
    }

    /// @dev The stop's whole call data: `incrementNonce` of the request's key, twice.
    function _burns() private pure returns (bytes memory) {
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        for (uint256 i = 0; i < 2; i++) {
            targets[i] = address(ENTRY_POINT);
            data[i] = abi.encodeCall(INonceManager.incrementNonce, (_requestKey()));
        }
        return _batch(targets, data);
    }

    function _unsignedStop(address owner, uint256 nonce) private pure returns (PackedUserOperation memory op) {
        op = _op(owner, nonce, "", _burns());
        op.accountGasLimits = bytes32(VERIFICATION_GAS << 128 | CALL_GAS);
        op.preVerificationGas = 0;
    }

    function _stopOf(address owner, bool device, uint256 nonce) private view returns (PackedUserOperation memory op) {
        op = _unsignedStop(owner, nonce);
        _sign(op, device);
    }

    function _stop(bool device) private view returns (PackedUserOperation memory) {
        return _stopOf(account, device, _stopNonce(device, 0));
    }

    /// @dev One of the signer's own account changes: a replayable operation on nonce key 0, here
    ///      a call that does nothing.
    function _change(bool device, uint64 sequence) private view returns (PackedUserOperation memory op) {
        op = _op(
            account,
            device ? _permissionNonce(DEVICE_ID, sequence, true) : _rootNonce(sequence, true),
            "",
            _single(stranger, 0, "")
        );
        _sign(op, device);
    }

    function _sign(PackedUserOperation memory op, bool device) private view {
        bytes memory assertion = _webAuthnSignature(device ? DEVICE_KEY : ROOT_KEY, _signingHash(op));
        op.signature = device ? _permissionSignature(1, assertion) : assertion;
    }

    /// @dev What an earlier stop of the same request leaves: the account's own two burns.
    function _burnAsAnEarlierStop() private {
        vm.startPrank(account);
        ENTRY_POINT.incrementNonce(_requestKey());
        ENTRY_POINT.incrementNonce(_requestKey());
        vm.stopPrank();
    }

    function _uninstall(KernelInstall memory install) private {
        vm.prank(account);
        IKernelV4Stop(account)
            .uninstallModule(install.moduleType, install.module, abi.encode(install.moduleData, install.internalData));
    }

    function _rootIs(address owner, uint256 key) private view returns (bool) {
        (uint256 x, uint256 y) = rootValidator.webAuthnValidatorStorage(owner);
        (uint256 keyX, uint256 keyY) = _webAuthnKey(key);
        return x == keyX && y == keyY;
    }

    function _anyChainInstallDigest(address owner, uint256 installNonce, KernelInstall[] memory installs)
        private
        pure
        returns (bytes32)
    {
        bytes32[] memory hashes = new bytes32[](installs.length);
        for (uint256 i = 0; i < installs.length; i++) {
            hashes[i] = keccak256(
                abi.encode(
                    INSTALL_TYPEHASH,
                    installs[i].moduleType,
                    installs[i].module,
                    keccak256(installs[i].moduleData),
                    keccak256(installs[i].internalData)
                )
            );
        }
        return _typedDataHash(
            keccak256(abi.encode(ANY_CHAIN_DOMAIN_TYPEHASH, keccak256("Kernel"), keccak256("0.4.0"), owner)),
            keccak256(abi.encode(INSTALL_PACKAGES_TYPEHASH, installNonce, keccak256(abi.encodePacked(hashes))))
        );
    }

    // ==================== Recovery ====================

    function _recoveryMethod() private view returns (KernelInstall[] memory installs) {
        Permission[] memory permissions = new Permission[](3);
        permissions[0] = _allow(address(timelock), TimelockPolicy.createProposal.selector);
        permissions[1] = _allow(address(rootValidator), WebAuthnValidator.onUninstall.selector);
        permissions[2] = _allow(address(rootValidator), WebAuthnValidator.onInstall.selector);
        address[] memory signers = new address[](1);
        signers[0] = vm.addr(GUARDIAN_KEY);
        uint24[] memory weights = new uint24[](1);
        weights[0] = 1;
        installs = new KernelInstall[](RECOVERY_POLICIES + 1);
        installs[0] = _policyInstall(RECOVERY_ID, address(callPolicy), abi.encode(permissions));
        installs[1] = _policyInstall(RECOVERY_ID, address(timelock), abi.encode(DELAY, EXPIRATION, address(0)));
        installs[2] = _signerInstall(RECOVERY_ID, address(guardians), abi.encode(signers, weights, uint24(1)));
    }

    function _allow(address target, bytes4 selector) private pure returns (Permission memory) {
        return Permission({
            callType: CallType.wrap(0x00), target: target, selector: selector, valueLimit: 0, rules: new ParamRule[](0)
        });
    }

    /// @dev A request on the request key from sequence `start`: its proposal there and the root's
    ///      rotation it proposes at the next, both signed now by the guardian, replayable and at
    ///      no fee. Slice's own requests start at 0.
    function _recovery(address owner, uint64 start)
        private
        view
        returns (PackedUserOperation memory propose, PackedUserOperation memory execute)
    {
        address[] memory targets = new address[](2);
        targets[0] = address(rootValidator);
        targets[1] = address(rootValidator);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeCall(WebAuthnValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WebAuthnValidator.onInstall, (_webAuthnInstallData(NEW_ROOT_KEY)));
        execute = _op(owner, _requestNonce(start + 1), "", _batch(targets, data));
        propose = _op(
            owner,
            _requestNonce(start),
            "",
            _single(
                address(timelock),
                0,
                abi.encodeCall(TimelockPolicy.createProposal, (bytes32(RECOVERY_ID), execute.callData, execute.nonce))
            )
        );
        _guardianSign(propose);
        _guardianSign(execute);
    }

    function _guardianSign(PackedUserOperation memory op) private view {
        op.signature = _permissionSignature(
            RECOVERY_POLICIES,
            GuardianSignatures.sign(
                GUARDIAN_KEY, GuardianSignatures.finalDigest(address(guardians), _signingHash(op), 1, true)
            )
        );
    }

    function _proposalStatus(PackedUserOperation memory execute) private view returns (TimelockPolicy.ProposalStatus) {
        (TimelockPolicy.ProposalStatus status,,) =
            timelock.getProposal(account, execute.callData, execute.nonce, bytes32(RECOVERY_ID), account);
        return status;
    }

    // ==================== Traces ====================

    function _assertFollowsTheRules(Vm.DebugStep[] memory steps, address module)
        private
        view
        returns (Erc7562Trace.Report memory report)
    {
        report = Erc7562Trace.inspect(steps, account, module);
        assertFalse(report.touchedUnassociatedStorage, vm.toString(report.unassociatedSlot));
        assertFalse(report.usedBlockedOpcode, vm.toString(uint256(report.blockedOpcode)));
        assertEq(report.writes, 0);
    }

    function _entryPointCalls(Vm.DebugStep[] memory steps) private pure returns (bytes4[] memory selectors) {
        uint256 count;
        for (uint256 pass = 0; pass < 2; pass++) {
            if (pass == 1) selectors = new bytes4[](count);
            count = 0;
            for (uint256 i = 0; i < steps.length; i++) {
                uint8 opcode = steps[i].opcode;
                if (opcode != 0xf1 && opcode != 0xf2 && opcode != 0xf4 && opcode != 0xfa) continue;
                if (address(uint160(steps[i].stack[1])) != address(ENTRY_POINT)) continue;
                if (pass == 1) selectors[count] = bytes4(steps[i].memoryInput);
                count++;
            }
        }
    }
}
