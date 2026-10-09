// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {WeightedECDSASigner} from "../../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {DETERMINISTIC_DEPLOYER, ENTRY_POINT_V09, EntryPointV09} from "../utils/EntryPointV09.sol";
import {GuardianSignatures} from "./GuardianSignatures.sol";

interface IKernelFactory {
    function deploy(KernelInstall[] calldata packages, uint256 nonce) external payable returns (address);
    function getAddress(KernelInstall[] calldata packages, uint256 nonce) external view returns (address);
}

interface IKernelExecute {
    function execute(bytes32 mode, bytes calldata executionData) external payable;
}

interface IERC5267 {
    function eip712Domain()
        external
        view
        returns (bytes1, string memory, string memory, uint256, address, bytes32, uint256[] memory);
}

/// @dev Stands in for the WebAuthn root validator: the account's root key is whatever it last
/// installed, so a recovery's rotation is visible.
contract RootValidatorDouble {
    mapping(address account => bytes rootKey) public rootKey;

    function onInstall(bytes calldata data) external payable {
        rootKey[msg.sender] = data;
    }

    function onUninstall(bytes calldata) external payable {
        delete rootKey[msg.sender];
    }

    function isModuleType(uint256 moduleType) external pure returns (bool) {
        return moduleType == 1;
    }

    function validateUserOp(PackedUserOperation calldata, bytes32) external payable returns (uint256) {
        return 1;
    }

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}

/// @dev A smart wallet cannot submit its own recovery: EntryPoint v0.9 requires an EOA caller.
contract ContractSubmitter {
    function submit(PackedUserOperation[] calldata ops) external {
        IEntryPoint(ENTRY_POINT_V09).handleOps(ops, payable(address(this)));
    }
}

/// @dev Slice ID recovery on Kernel v4 (zerodevapp/kernel c960b42, built from the release
/// manifest): a permission of TimelockPolicy and the vendored WeightedECDSASigner (PR #61),
/// proposed and then executed through EntryPoint v0.9 `handleOps`, submitted by an EOA that is
/// not a guardian. The permission's CallPolicy is ZeroDev's deployed contract, not built here.
contract WeightedECDSASignerKernelTest is Test {
    bytes4 private constant PERMISSION_ID = 0x5ec0e7ed;
    bytes32 private constant ID = bytes32(PERMISSION_ID);
    bytes4 private constant EXECUTE_SELECTOR = IKernelExecute.execute.selector;
    bytes32 private constant SINGLE_MODE = bytes32(0);
    bytes32 private constant BATCH_MODE = bytes32(uint256(1) << 248);
    bytes32 private constant PACKED_USEROP_TYPEHASH = keccak256(
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
    );
    uint48 private constant DELAY = 3 days;
    uint48 private constant EXPIRATION = 30 days;
    uint256 private constant ACCOUNT_INDEX = 0;
    uint256 private constant KEY_A = 0xA11CE;
    uint256 private constant KEY_B = 0xB0B;
    uint256 private constant KEY_C = 0xC0C;
    bytes private constant ORIGINAL_ROOT = hex"01";
    bytes private constant NEW_ROOT = hex"02";
    IEntryPoint private constant ENTRY_POINT = IEntryPoint(ENTRY_POINT_V09);

    IKernelFactory private factory;
    RootValidatorDouble private rootValidator;
    TimelockPolicy private timelock;
    WeightedECDSASigner private signer;
    address private relayer = makeAddr("in-page relayer");

    function setUp() public {
        EntryPointV09.deploy();
        string memory manifest = vm.readFile("deployments/kernel-v0.4.0.json");
        string[3] memory kernelPaths = [".contracts[0]", ".contracts[1]", ".contracts[2]"];
        for (uint256 i = 0; i < kernelPaths.length; i++) {
            (bool success,) = DETERMINISTIC_DEPLOYER.call(
                bytes.concat(bytes32(0), vm.parseJsonBytes(manifest, string.concat(kernelPaths[i], ".init_code")))
            );
            assertTrue(success);
        }
        factory = IKernelFactory(vm.parseJsonAddress(manifest, ".contracts[2].expected_address"));
        rootValidator = new RootValidatorDouble();
        timelock = new TimelockPolicy();
        signer = new WeightedECDSASigner();
        vm.deal(relayer, 1 ether);
    }

    // ==================== Recovery through handleOps ====================

    function testTwoOfThreeGuardiansRecoverACounterfactualAccount() public {
        KernelInstall[] memory packages = _packages(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        address account = factory.getAddress(packages, ACCOUNT_INDEX);
        vm.deal(account, 1 ether);
        (PackedUserOperation memory propose, PackedUserOperation memory execute) =
            _recovery(packages, true, _keys(KEY_A), KEY_B, _keys(KEY_C), KEY_A);

        _submit(propose);
        (TimelockPolicy.ProposalStatus status, uint256 validAfter,) =
            timelock.getProposal(account, execute.callData, execute.nonce, ID, account);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Pending));
        assertEq(validAfter, block.timestamp + DELAY);
        assertEq(signer.configurationEpoch(ID, account), 1);
        assertEq(rootValidator.rootKey(account), ORIGINAL_ROOT);

        // Not before the delay has passed.
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _submit(execute);

        vm.warp(validAfter + 1);
        _submit(execute);
        assertEq(rootValidator.rootKey(account), NEW_ROOT);
        (status,,) = timelock.getProposal(account, execute.callData, execute.nonce, ID, account);
        assertEq(uint256(status), uint256(TimelockPolicy.ProposalStatus.Executed));
    }

    function testAOneOfOneRecoveryKeyRecoversAlone() public {
        KernelInstall[] memory packages = _packages(_guardians(KEY_A), _weights(1), 1);
        address account = factory.getAddress(packages, ACCOUNT_INDEX);
        vm.deal(account, 1 ether);
        (PackedUserOperation memory propose, PackedUserOperation memory execute) =
            _recovery(packages, true, new uint256[](0), KEY_A, new uint256[](0), KEY_A);

        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);
        _submit(execute);
        assertEq(rootValidator.rootKey(account), NEW_ROOT);
    }

    function testReplayableSignaturesRecoverOnEveryChain() public {
        KernelInstall[] memory packages = _packages(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        address account = factory.getAddress(packages, ACCOUNT_INDEX);
        vm.deal(account, 1 ether);
        // Signed once, on no chain in particular.
        (PackedUserOperation memory propose, PackedUserOperation memory execute) =
            _recovery(packages, true, _keys(KEY_B), KEY_C, _keys(KEY_A), KEY_B);
        uint256 initial = vm.snapshotState();

        uint64[3] memory chains = [uint64(1), 8453, 10];
        for (uint256 i = 0; i < chains.length; i++) {
            vm.revertToState(initial);
            vm.chainId(chains[i]);
            _submit(propose);
            vm.warp(block.timestamp + DELAY + 1);
            _submit(execute);
            assertEq(rootValidator.rootKey(account), NEW_ROOT);
        }
    }

    function testChainBoundSignaturesRecoverOnlyOnTheirChain() public {
        KernelInstall[] memory packages = _packages(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        vm.deal(factory.getAddress(packages, ACCOUNT_INDEX), 1 ether);
        vm.chainId(8453);
        (PackedUserOperation memory propose,) = _recovery(packages, false, _keys(KEY_A), KEY_B, _keys(KEY_A), KEY_B);
        uint256 initial = vm.snapshotState();

        _submit(propose);

        // On another chain the approval recovers no guardian, which the signer rejects.
        vm.revertToState(initial);
        vm.chainId(1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(WeightedECDSASigner.ZeroWeightSigner.selector)
            )
        );
        _submit(propose);
    }

    function testOneGuardianOfTwoNeededCannotPropose() public {
        KernelInstall[] memory packages = _packages(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        vm.deal(factory.getAddress(packages, ACCOUNT_INDEX), 1 ether);
        (PackedUserOperation memory propose,) =
            _recovery(packages, true, new uint256[](0), KEY_A, new uint256[](0), KEY_A);

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(propose);
    }

    function testExecutionNeedsItsOwnGuardianSignatures() public {
        KernelInstall[] memory packages = _packages(_guardians(KEY_A, KEY_B, KEY_C), _weights(1, 1, 1), 2);
        address account = factory.getAddress(packages, ACCOUNT_INDEX);
        vm.deal(account, 1 ether);
        (PackedUserOperation memory propose, PackedUserOperation memory execute) =
            _recovery(packages, true, _keys(KEY_A), KEY_B, _keys(KEY_A), KEY_B);
        _submit(propose);
        vm.warp(block.timestamp + DELAY + 1);

        // The proposal's signatures do not authorize its execution: its approval recovers no
        // guardian, which the signer rejects.
        execute.signature = _permissionSignature("", _signerSlot(propose, true, _keys(KEY_A), KEY_B));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(WeightedECDSASigner.ZeroWeightSigner.selector)
            )
        );
        _submit(execute);
        assertEq(rootValidator.rootKey(account), ORIGINAL_ROOT);
    }

    function testASmartWalletCannotSubmitItsOwnRecovery() public {
        KernelInstall[] memory packages = _packages(_guardians(KEY_A), _weights(1), 1);
        vm.deal(factory.getAddress(packages, ACCOUNT_INDEX), 1 ether);
        (PackedUserOperation memory propose,) =
            _recovery(packages, true, new uint256[](0), KEY_A, new uint256[](0), KEY_A);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = propose;
        ContractSubmitter submitter = new ContractSubmitter();

        vm.expectRevert(bytes4(keccak256("Reentrancy()")));
        vm.prank(relayer, relayer);
        submitter.submit(ops);
    }

    // ==================== Operations ====================

    /// @dev Kernel's install packages for an account whose root is the validator double and
    /// whose recovery permission is TimelockPolicy plus the guardian signer.
    function _packages(address[] memory guardians, uint24[] memory weights, uint24 threshold)
        private
        view
        returns (KernelInstall[] memory packages)
    {
        packages = new KernelInstall[](3);
        packages[0] =
            KernelInstall({moduleType: 1, module: address(rootValidator), moduleData: ORIGINAL_ROOT, internalData: ""});
        packages[1] = KernelInstall({
            moduleType: 5,
            module: address(timelock),
            moduleData: abi.encodePacked(ID, abi.encode(DELAY, EXPIRATION, address(0))),
            internalData: abi.encodePacked(PERMISSION_ID)
        });
        packages[2] = KernelInstall({
            moduleType: 6,
            module: address(signer),
            moduleData: abi.encodePacked(ID, abi.encode(guardians, weights, threshold)),
            internalData: abi.encodePacked(PERMISSION_ID, EXECUTE_SELECTOR)
        });
    }

    /// @dev The signed proposal (which also deploys the account) and the signed execution that
    /// rotates the root, each authorized by its own guardian approvals and final signature.
    function _recovery(
        KernelInstall[] memory packages,
        bool replayable,
        uint256[] memory proposeApprovers,
        uint256 proposeFinalizer,
        uint256[] memory executeApprovers,
        uint256 executeFinalizer
    ) private view returns (PackedUserOperation memory propose, PackedUserOperation memory execute) {
        address account = factory.getAddress(packages, ACCOUNT_INDEX);
        execute = _userOperation(account, _nonce(replayable, 1), "", _rotationCallData());
        (bytes memory proposeCallData, bytes memory timelockSignature) = _proposal(execute.callData, execute.nonce);
        propose = _userOperation(
            account,
            _nonce(replayable, 0),
            abi.encodePacked(address(factory), abi.encodeCall(IKernelFactory.deploy, (packages, ACCOUNT_INDEX))),
            proposeCallData
        );
        propose.signature = _permissionSignature(
            timelockSignature, _signerSlot(propose, replayable, proposeApprovers, proposeFinalizer)
        );
        execute.signature =
            _permissionSignature("", _signerSlot(execute, replayable, executeApprovers, executeFinalizer));
    }

    /// @dev The proposal: the account's own call to TimelockPolicy.createProposal, inside the
    /// signed calldata, with an empty timelock signature slot (kernel-7579-plugins PR #61's
    /// TimelockPolicy, as Slice adapts it).
    function _proposal(bytes memory executionCallData, uint256 executionNonce)
        private
        view
        returns (bytes memory proposeCallData, bytes memory timelockSignature)
    {
        proposeCallData = abi.encodeCall(
            IKernelExecute.execute,
            (
                SINGLE_MODE,
                abi.encodePacked(
                    address(timelock),
                    uint256(0),
                    abi.encodeCall(TimelockPolicy.createProposal, (ID, executionCallData, executionNonce))
                )
            )
        );
        timelockSignature = "";
    }

    function _rotationCallData() private view returns (bytes memory) {
        Call[] memory calls = new Call[](2);
        calls[0] = Call(address(rootValidator), 0, abi.encodeCall(RootValidatorDouble.onUninstall, ("")));
        calls[1] = Call(address(rootValidator), 0, abi.encodeCall(RootValidatorDouble.onInstall, (NEW_ROOT)));
        return abi.encodeCall(IKernelExecute.execute, (BATCH_MODE, abi.encode(calls)));
    }

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    function _signerSlot(PackedUserOperation memory op, bool replayable, uint256[] memory approvers, uint256 finalizer)
        private
        view
        returns (bytes memory)
    {
        bytes32 opHash = replayable ? _chainAgnosticUserOpHash(op) : ENTRY_POINT.getUserOpHash(op);
        return GuardianSignatures.encode(
            approvers,
            GuardianSignatures.proposalDigest(address(signer), op.sender, ID, op.callData, op.nonce, 1),
            finalizer,
            GuardianSignatures.finalDigest(address(signer), opHash, 1, replayable)
        );
    }

    /// @dev Kernel's permission signature: one slot per policy, in install order, then the signer's.
    function _permissionSignature(bytes memory timelockSignature, bytes memory signerSignature)
        private
        pure
        returns (bytes memory)
    {
        bytes[] memory slots = new bytes[](2);
        slots[0] = timelockSignature;
        slots[1] = signerSignature;
        return abi.encode(slots);
    }

    /// @dev Kernel nonce: validation mode (0x40 replayable), type 0x02 permission, the permission
    /// id, custom key zero, then the sequence.
    function _nonce(bool replayable, uint64 sequence) private pure returns (uint256) {
        return (replayable ? uint256(0x40) << 248 : 0) | uint256(0x02) << 240 | uint256(uint32(PERMISSION_ID)) << 208
            | sequence;
    }

    function _userOperation(address account, uint256 nonce, bytes memory initCode, bytes memory callData)
        private
        pure
        returns (PackedUserOperation memory)
    {
        return PackedUserOperation({
            sender: account,
            nonce: nonce,
            initCode: initCode,
            callData: callData,
            accountGasLimits: bytes32(uint256(3_000_000) << 128 | 700_000),
            preVerificationGas: 150_000,
            // Zero fees: recovery operations charge the account nothing; their submitter pays.
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: ""
        });
    }

    /// @dev Kernel's `Lib4337.chainAgnosticUserOpHash`: EntryPoint v0.9's user operation struct
    /// hash under its EIP-712 domain without the chain id.
    function _chainAgnosticUserOpHash(PackedUserOperation memory op) private view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                PACKED_USEROP_TYPEHASH,
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData)
            )
        );
        (, string memory name, string memory version,,,,) = IERC5267(ENTRY_POINT_V09).eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                GuardianSignatures.DOMAIN_TYPEHASH_SANS_CHAIN_ID,
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                ENTRY_POINT_V09
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function _submit(PackedUserOperation memory op) private {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(relayer, relayer);
        ENTRY_POINT.handleOps(ops, payable(relayer));
    }

    function _keys(uint256 a) private pure returns (uint256[] memory keys) {
        keys = new uint256[](1);
        keys[0] = a;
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
}
