// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {Base64} from "solady/utils/Base64.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ISenderCreator} from "account-abstraction/interfaces/ISenderCreator.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DETERMINISTIC_DEPLOYER, ENTRY_POINT_V09, EntryPointV09} from "./EntryPointV09.sol";

interface IKernelV4Factory {
    function deploy(KernelInstall[] calldata packages, uint256 nonce) external payable returns (address);
    function getAddress(KernelInstall[] calldata packages, uint256 nonce) external view returns (address);
}

interface IKernelV4Account {
    function execute(bytes32 mode, bytes calldata executionData) external payable;
    function installModule(KernelInstall[] calldata packages) external payable;
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        payable
        returns (uint256 validationData);
}

interface IWeightedRoot {
    function configurationHash(address account) external view returns (bytes32);
    function guardian(address owner, address account) external view returns (uint24 weight, address next);
    function weightedStorage(address account)
        external
        view
        returns (uint24 totalWeight, uint24 threshold, address firstGuardian);
}

/// @dev Records the calls an account makes, as an ordinary call target.
contract CallRecorder {
    struct Call {
        address caller;
        uint256 value;
        bytes data;
    }

    Call[] private _calls;

    function record(uint256 amount, address recipient) external payable {
        _calls.push(Call(msg.sender, msg.value, abi.encode(amount, recipient)));
    }

    function other(uint256) external payable {
        _calls.push(Call(msg.sender, msg.value, msg.data));
    }

    function callCount() external view returns (uint256) {
        return _calls.length;
    }

    function lastCaller() external view returns (address) {
        return _calls[_calls.length - 1].caller;
    }
}

/// @dev Kernel v4 as Slice runs it: zerodevapp/kernel c960b42 built from the release manifest
/// (`deployments/kernel-v0.4.0.json`), EntryPoint v0.9 at its canonical address, accounts created
/// by KernelFactory through `initCode`, and every operation sent through `handleOps` by an EOA.
/// Permission installs follow the Slice wallet SDK's layout: each module's data is prefixed with
/// the right-padded four-byte permission id, and the signer is granted Kernel's `execute`.
abstract contract KernelV4Harness is Test {
    bytes4 internal constant EXECUTE_SELECTOR = IKernelV4Account.execute.selector;
    bytes32 internal constant SINGLE_MODE = bytes32(0);
    bytes32 internal constant BATCH_MODE = bytes32(uint256(1) << 248);
    uint256 internal constant REPLAYABLE_MODE = 0x40;
    uint256 internal constant ENABLE_MODE = 0x08;
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant INSTALL_TYPEHASH =
        keccak256("Install(uint256 moduleType,address module,bytes moduleData,bytes internalData)");
    bytes32 internal constant INSTALL_PACKAGES_TYPEHASH = keccak256(
        "InstallPackages(uint256 nonce,Install[] packages)Install(uint256 moduleType,address module,bytes moduleData,bytes internalData)"
    );
    bytes32 internal constant PACKED_USEROP_TYPEHASH = keccak256(
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
    );
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    IEntryPoint internal constant ENTRY_POINT = IEntryPoint(ENTRY_POINT_V09);

    IKernelV4Factory internal kernelFactory;
    address internal submitter = makeAddr("EOA submitter");

    function _deployKernelV4() internal {
        EntryPointV09.deploy();
        string memory manifest = vm.readFile("deployments/kernel-v0.4.0.json");
        string[3] memory paths = [".contracts[0]", ".contracts[1]", ".contracts[2]"];
        for (uint256 i = 0; i < paths.length; i++) {
            (bool success,) = DETERMINISTIC_DEPLOYER.call(
                bytes.concat(bytes32(0), vm.parseJsonBytes(manifest, string.concat(paths[i], ".init_code")))
            );
            address expected = vm.parseJsonAddress(manifest, string.concat(paths[i], ".expected_address"));
            require(success && expected.code.length != 0, "Kernel v4 release deployment failed");
        }
        kernelFactory = IKernelV4Factory(vm.parseJsonAddress(manifest, ".contracts[2].expected_address"));
        vm.deal(submitter, 100 ether);
    }

    // ==================== Accounts and installs ====================

    function _initCode(KernelInstall[] memory packages, uint256 index) internal view returns (bytes memory) {
        return abi.encodePacked(address(kernelFactory), abi.encodeCall(IKernelV4Factory.deploy, (packages, index)));
    }

    function _accountAddress(KernelInstall[] memory packages, uint256 index) internal view returns (address) {
        return kernelFactory.getAddress(packages, index);
    }

    function _rootInstall(address validator, bytes memory data) internal pure returns (KernelInstall memory) {
        return KernelInstall({moduleType: 1, module: validator, moduleData: data, internalData: ""});
    }

    function _policyInstall(bytes4 permissionId, address policy, bytes memory data)
        internal
        pure
        returns (KernelInstall memory)
    {
        return KernelInstall({
            moduleType: 5,
            module: policy,
            moduleData: bytes.concat(bytes32(permissionId), data),
            internalData: abi.encodePacked(permissionId)
        });
    }

    function _signerInstall(bytes4 permissionId, address signer, bytes memory data)
        internal
        pure
        returns (KernelInstall memory)
    {
        return KernelInstall({
            moduleType: 6,
            module: signer,
            moduleData: bytes.concat(bytes32(permissionId), data),
            internalData: abi.encodePacked(permissionId, EXECUTE_SELECTOR)
        });
    }

    // ==================== Operations ====================

    function _rootNonce(uint64 sequence, bool replayable) internal pure returns (uint256) {
        return (replayable ? REPLAYABLE_MODE << 248 : 0) | sequence;
    }

    /// @dev `[1B mode][1B type 0x02][4B permission id][16B zero][2B key][8B sequence]`.
    function _permissionNonce(bytes4 permissionId, uint64 sequence, bool replayable) internal pure returns (uint256) {
        return (replayable ? REPLAYABLE_MODE << 248 : 0) | uint256(0x02) << 240 | uint256(uint32(permissionId)) << 208
            | sequence;
    }

    function _single(address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(EXECUTE_SELECTOR, SINGLE_MODE, abi.encodePacked(target, value, data));
    }

    function _batch(address[] memory targets, bytes[] memory data) internal pure returns (bytes memory) {
        bytes memory executions;
        {
            Execution[] memory calls = new Execution[](targets.length);
            for (uint256 i = 0; i < targets.length; i++) {
                calls[i] = Execution(targets[i], 0, data[i]);
            }
            executions = abi.encode(calls);
        }
        return abi.encodeWithSelector(EXECUTE_SELECTOR, BATCH_MODE, executions);
    }

    struct Execution {
        address target;
        uint256 value;
        bytes callData;
    }

    /// @dev Zero fees: the operation charges the account nothing, and its EOA submitter pays.
    function _op(address sender, uint256 nonce, bytes memory initCode, bytes memory callData)
        internal
        pure
        returns (PackedUserOperation memory)
    {
        return PackedUserOperation({
            sender: sender,
            nonce: nonce,
            initCode: initCode,
            callData: callData,
            accountGasLimits: bytes32(uint256(3_000_000) << 128 | 1_000_000),
            preVerificationGas: 100_000,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: ""
        });
    }

    function _withFees(PackedUserOperation memory op, uint128 maxPriorityFeePerGas, uint128 maxFeePerGas)
        internal
        pure
        returns (PackedUserOperation memory)
    {
        op.gasFees = bytes32(uint256(maxPriorityFeePerGas) << 128 | maxFeePerGas);
        return op;
    }

    function _submit(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(submitter, submitter);
        ENTRY_POINT.handleOps(ops, payable(submitter));
    }

    /// @dev Validates `op` as EntryPoint does within `handleOps`, and returns every opcode that
    ///      ran, for Erc7562Trace: the sender's creation when the operation carries `initCode`,
    ///      then the account's `validateUserOp`, which must accept the operation. These are the
    ///      frames ERC-7562 restricts; the trace leaves out EntryPoint's own code and the
    ///      operation's execution. Forge records opcodes only when it traces (verbosity 3, this
    ///      project's default, or more).
    function _traceValidation(PackedUserOperation memory op) internal returns (Vm.DebugStep[] memory steps) {
        bytes32 userOpHash = ENTRY_POINT.getUserOpHash(op);
        ISenderCreator senderCreator = ENTRY_POINT.senderCreator();
        _startTrace();
        if (op.initCode.length != 0) {
            vm.prank(address(ENTRY_POINT));
            senderCreator.createSender(op.initCode);
        }
        vm.prank(address(ENTRY_POINT));
        uint256 validationData = IKernelV4Account(op.sender).validateUserOp(op, userOpHash, 0);
        steps = vm.stopAndReturnDebugTraceRecording();
        // forge-lint: disable-next-line(unsafe-typecast)
        assertEq(uint160(validationData), 0, "validation refused the operation");
    }

    /// @dev The opcodes of `account` installing `installs` itself. A module is installed by the
    ///      same call from the account whoever starts the install, so its frames here are those of
    ///      an install during validation, without the passkey checks around them.
    function _traceInstall(address account, KernelInstall[] memory installs)
        internal
        returns (Vm.DebugStep[] memory steps)
    {
        _startTrace();
        vm.prank(account);
        IKernelV4Account(account).installModule(installs);
        steps = vm.stopAndReturnDebugTraceRecording();
    }

    function _startTrace() private {
        try vm.startDebugTraceRecording() {}
        catch {
            vm.skip(true, "ERC-7562 checks need forge's tracer: run forge test with -vvv or more.");
        }
    }

    function _structHash(PackedUserOperation memory op) internal pure returns (bytes32) {
        return keccak256(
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
    }

    /// @dev What Kernel hands its validators: EntryPoint's hash, or in replayable mode (nonce bit
    ///      0x40) Kernel's `Lib4337.chainAgnosticUserOpHash`, the same EIP-712 hash without the
    ///      chain id in its domain.
    function _signingHash(PackedUserOperation memory op) internal view returns (bytes32) {
        if (op.nonce >> 248 & REPLAYABLE_MODE == 0) return ENTRY_POINT.getUserOpHash(op);
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
                keccak256("ERC4337"),
                keccak256("1"),
                address(ENTRY_POINT)
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, _structHash(op)));
    }

    function _permissionSignature(uint256 policies, bytes memory signerSignature) internal pure returns (bytes memory) {
        bytes[] memory signatures = new bytes[](policies + 1);
        signatures[policies] = signerSignature;
        return abi.encode(signatures);
    }

    // ==================== Enable mode ====================

    /// @dev Kernel's own EIP-712 domain, as `eip712Domain()` reports it for `owner`.
    function _domainSeparator(address owner) internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Kernel"), keccak256("0.4.0"), block.chainid, owner));
    }

    function _typedDataHash(bytes32 domainSeparator, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, structHash));
    }

    /// @dev What the root signs to approve `installs`: Kernel's `InstallPackages` at one of the
    ///      account's install nonces (`[24B key][8B sequence]`, each key counting on its own).
    function _installDigest(address owner, uint256 installNonce, KernelInstall[] memory installs)
        internal
        view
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
            _domainSeparator(owner),
            keccak256(abi.encode(INSTALL_PACKAGES_TYPEHASH, installNonce, keccak256(abi.encodePacked(hashes))))
        );
    }

    /// @dev An enable-mode operation's signature: the modules it installs during validation, the
    ///      root's approval of them at `installNonce`, and the new permission's own signature.
    function _enableSignature(
        uint256 installNonce,
        KernelInstall[] memory installs,
        bytes memory approval,
        bytes memory permissionSignature
    ) internal pure returns (bytes memory) {
        return abi.encode(installNonce, installs, approval, permissionSignature);
    }

    // ==================== Weighted root ====================

    /// @dev WeightedValidator's install data for the root Slice ID creates: one passkey owner,
    ///      weight 1, threshold 1, salt zero.
    function _passkeyRootData(uint256 privateKey) internal pure returns (bytes memory) {
        address[] memory owners = new address[](1);
        uint24[] memory weights = new uint24[](1);
        owners[0] = _passkeyOwner(privateKey);
        weights[0] = 1;
        return abi.encode(owners, weights, uint24(1), bytes32(0));
    }

    /// @dev A P-256 owner's address in the weighted modules: the low 20 bytes of keccak(x, y).
    function _passkeyOwner(uint256 privateKey) internal pure returns (address) {
        (uint256 x, uint256 y) = vm.publicKeyP256(privateKey);
        return address(uint160(uint256(keccak256(abi.encode(x, y)))));
    }

    /// @dev The weighted modules' EIP-712 domain, without the chain for replayable hashes.
    function _weightedDomain(address module, bool permission, bool replayable) internal view returns (bytes32) {
        bytes32 name = permission ? keccak256("WeightedSigner") : keccak256("WeightedValidator");
        return replayable
            ? keccak256(
                abi.encode(
                    keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
                    name,
                    keccak256("0.0.1"),
                    module
                )
            )
            : keccak256(abi.encode(DOMAIN_TYPEHASH, name, keccak256("0.0.1"), block.chainid, module));
    }

    /// @dev The configuration hash an approval for `account` signs: the root's installed one, or,
    ///      for an account its operation's `initCode` creates, that of `key`'s one-passkey root.
    function _rootConfiguration(address root, address account, uint256 key)
        internal
        view
        returns (bytes32 configuration)
    {
        configuration = IWeightedRoot(root).configurationHash(account);
        if (configuration == bytes32(0)) configuration = keccak256(_passkeyRootData(key));
    }

    /// @dev Whether `key`'s passkey is the root's only owner.
    function _rootIsPasskey(address root, address account, uint256 key) internal view returns (bool) {
        (uint24 weight,) = IWeightedRoot(root).guardian(_passkeyOwner(key), account);
        (uint24 totalWeight,,) = IWeightedRoot(root).weightedStorage(account);
        return weight != 0 && weight == totalWeight;
    }

    function _passkeyRootSignature(address root, PackedUserOperation memory op, uint256 privateKey)
        internal
        view
        returns (bytes memory)
    {
        return _passkeyRootSignature(root, op, privateKey, _rootConfiguration(root, op.sender, privateKey));
    }

    function _passkeyRootMessageSignature(address root, address account, bytes32 hash, uint256 privateKey)
        internal
        view
        returns (bytes memory)
    {
        return _passkeyRootMessageSignature(root, hash, privateKey, _rootConfiguration(root, account, privateKey));
    }

    /// @dev A one-passkey root's approval of `op`: `WeightedUserOperation(userOpHash, configurationHash)`.
    function _passkeyRootSignature(
        address root,
        PackedUserOperation memory op,
        uint256 privateKey,
        bytes32 configuration
    ) internal view returns (bytes memory) {
        bytes32 digest = _typedDataHash(
            _weightedDomain(root, false, op.nonce >> 248 & REPLAYABLE_MODE != 0),
            keccak256(
                abi.encode(
                    keccak256("WeightedUserOperation(bytes32 userOpHash,bytes32 configurationHash)"),
                    _signingHash(op),
                    configuration
                )
            )
        );
        return _passkeyApproval(privateKey, digest, _authenticatorData(), _clientDataTail());
    }

    /// @dev A one-passkey root's approval of a Kernel hash, an ERC-1271 message or an install
    ///      digest: `WeightedMessage(hash, configurationHash)` in the validator's chain-agnostic domain.
    function _passkeyRootMessageSignature(address root, bytes32 hash, uint256 privateKey, bytes32 configuration)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = _typedDataHash(
            _weightedDomain(root, false, true),
            keccak256(
                abi.encode(keccak256("WeightedMessage(bytes32 hash,bytes32 configurationHash)"), hash, configuration)
            )
        );
        return _passkeyApproval(privateKey, digest, _authenticatorData(), _clientDataTail());
    }

    /// @dev A packed passkey approval (type 1): the client data after the challenge rides along,
    ///      and the weighted modules rebuild the JSON's start from the hash they check.
    function _passkeyApproval(uint256 key, bytes32 digest, bytes memory authenticatorData, bytes memory tail)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory clientDataJSON = bytes.concat(
            '{"type":"webauthn.get","challenge":"', bytes(Base64.encode(abi.encodePacked(digest), true, true)), tail
        );
        bytes32 message = sha256(abi.encodePacked(authenticatorData, sha256(clientDataJSON)));
        (bytes32 r, bytes32 s) = vm.signP256(key, message);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        return abi.encodePacked(
            uint8(1),
            _compressedKey(key),
            r,
            s,
            uint16(authenticatorData.length),
            authenticatorData,
            uint16(tail.length),
            tail
        );
    }

    function _authenticatorData() internal pure returns (bytes memory) {
        return abi.encodePacked(sha256("id.slice.so"), bytes1(0x05), bytes4(0));
    }

    function _clientDataTail() internal pure returns (bytes memory) {
        return bytes('","origin":"https://id.slice.so","crossOrigin":false}');
    }

    function _compressedKey(uint256 key) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(key);
        return abi.encodePacked(uint8(2 + (y & 1)), x);
    }

    // ==================== WebAuthn ====================

    function _webAuthnKey(uint256 privateKey) internal pure returns (uint256 x, uint256 y) {
        return vm.publicKeyP256(privateKey);
    }

    /// @dev `abi.encode(x, y, bytes32 authenticatorIdHash)`, WebAuthnSigner's install data.
    function _webAuthnInstallData(uint256 privateKey) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) = _webAuthnKey(privateKey);
        return abi.encode(x, y, keccak256(abi.encode("credential", privateKey)));
    }

    /// @dev A passkey assertion over `hash`, in the six-field legacy ABI
    ///      `(authenticatorData, clientDataJSON, responseTypeLocation, r, s, usePrecompiled)`.
    function _webAuthnSignature(uint256 privateKey, bytes32 hash) internal pure returns (bytes memory) {
        bytes memory authenticatorData = abi.encodePacked(sha256("id.slice.so"), bytes1(0x05), bytes4(0));
        string memory clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"',
            Base64.encode(abi.encodePacked(hash), true, true),
            '","origin":"https://id.slice.so","crossOrigin":false}'
        );
        bytes32 message = sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON))));
        (bytes32 r, bytes32 s) = vm.signP256(privateKey, message);
        if (uint256(s) > P256_N / 2) s = bytes32(P256_N - uint256(s));
        return abi.encode(authenticatorData, clientDataJSON, uint256(1), uint256(r), uint256(s), false);
    }
}
