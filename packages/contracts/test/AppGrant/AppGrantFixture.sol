// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ScopedCallPolicy, ParamCondition, ParamRule, Permission} from "../../src/policies/ScopedCallPolicy.sol";
import {RateLimitPolicy} from "../../src/kernel-7579-plugins-v3/policies/ratelimit/src/RateLimitPolicy.sol";
import {TimestampPolicy} from "../../src/kernel-7579-plugins-v3/policies/timestamp/src/TimestampPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {CallRecorder, KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IKernelV4Modules {
    error InvalidVid(bytes21 validationId);
    error ModuleInstallFailed();

    struct ValidationInfo {
        uint32 nonce;
        bool installed;
        address scopedExecutionHook;
        address signer;
        address[] policies;
    }

    function installModule(KernelInstall[] calldata packages) external payable;
    function installModule(bool replayable, uint256 nonce, KernelInstall[] calldata packages, bytes calldata signature)
        external
        payable;
    function nonce(uint192 key) external view returns (uint256);
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
    function validationInfo(bytes21 validationId) external view returns (ValidationInfo memory);
}

/// @dev An app grant in `@slicekit/wallet`'s layout (`toWalletPermissionPolicies`) on Kernel v4
///      (c960b42), with ScopedCallPolicy for its call rules: ZeroDev's TimestampPolicy and
///      RateLimitPolicy (kernel-7579-plugins 00746ff5), Slice's DenySignaturePolicy, and a session
///      key behind PR #61's WebAuthnSigner, under a one-passkey WeightedValidator root. Operations go through EntryPoint v0.9
///      `handleOps`; the grant's first one may install it, in Kernel's enable mode.
abstract contract AppGrantFixture is KernelV4Harness {
    uint256 internal constant ROOT_KEY = 0xA11CE;
    uint256 internal constant SESSION_KEY = 0x5E5510;
    uint256 internal constant GRANT_POLICIES = 4;
    uint48 internal constant INTERVAL = 1 minutes;
    uint48 internal constant COUNT = 10;
    address internal constant RECIPIENT = address(0xbeef);

    WeightedValidator internal rootValidator;
    ScopedCallPolicy internal callPolicy;
    TimestampPolicy internal timestampPolicy;
    RateLimitPolicy internal rateLimitPolicy;
    DenySignaturePolicy internal denySignaturePolicy;
    WebAuthnSigner internal webAuthnSigner;
    CallRecorder internal recorder;
    uint48 internal validAfter;
    uint48 internal validUntil;

    function _deployAppGrantModules() internal {
        vm.warp(1_800_000_000);
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        callPolicy = new ScopedCallPolicy();
        timestampPolicy = new TimestampPolicy();
        rateLimitPolicy = new RateLimitPolicy();
        denySignaturePolicy = new DenySignaturePolicy();
        webAuthnSigner = new WebAuthnSigner();
        recorder = new CallRecorder();
        validAfter = uint48(block.timestamp);
        validUntil = uint48(block.timestamp + 1 days);
    }

    /// @dev EntryPoint v0.9 treats an operation as due only strictly after its validAfter.
    function _passValidAfter() internal {
        vm.warp(block.timestamp + 1);
    }

    // ==================== Accounts ====================

    /// @dev The root passkey, then `grant`: the packages of an account created holding it.
    function _accountPackages(KernelInstall[] memory grant) internal view returns (KernelInstall[] memory packages) {
        packages = new KernelInstall[](1 + grant.length);
        packages[0] = _rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY));
        for (uint256 i = 0; i < grant.length; i++) {
            packages[1 + i] = grant[i];
        }
    }

    function _deployAccount(KernelInstall[] memory grant, uint256 index) internal returns (address) {
        return kernelFactory.deploy(_accountPackages(grant), index);
    }

    // ==================== The grant ====================

    /// @dev The grant's modules in the SDK's order.
    function _grant(bytes4 id, bytes memory callRules) internal view returns (KernelInstall[] memory installs) {
        installs = new KernelInstall[](GRANT_POLICIES + 1);
        installs[0] = _policyInstall(id, address(callPolicy), callRules);
        installs[1] = _policyInstall(id, address(timestampPolicy), abi.encode(validAfter, validUntil));
        installs[2] = _policyInstall(id, address(rateLimitPolicy), abi.encodePacked(INTERVAL, COUNT, validAfter));
        installs[3] = _policyInstall(id, address(denySignaturePolicy), "");
        installs[4] = _signerInstall(id, address(webAuthnSigner), _webAuthnInstallData(SESSION_KEY));
    }

    function _grantModules() internal view returns (address[] memory modules) {
        modules = new address[](GRANT_POLICIES + 1);
        modules[0] = address(callPolicy);
        modules[1] = address(timestampPolicy);
        modules[2] = address(rateLimitPolicy);
        modules[3] = address(denySignaturePolicy);
        modules[4] = address(webAuthnSigner);
    }

    /// @dev `record(amount, recipient)` and then other selectors of the same target, each under
    ///      `parameterRules` one-value rules: `amount <= 100` and `recipient == RECIPIENT` in turn.
    function _callRules(uint256 callRules, uint256 parameterRules) internal view returns (bytes memory) {
        Permission[] memory permissions = new Permission[](callRules);
        for (uint256 i = 0; i < callRules; i++) {
            ParamRule[] memory rules = new ParamRule[](parameterRules);
            for (uint256 j = 0; j < parameterRules; j++) {
                rules[j] = j % 2 == 0
                    ? _rule(ParamCondition.LESS_THAN_OR_EQUAL, 0, bytes32(uint256(100)))
                    : _rule(ParamCondition.EQUAL, 32, bytes32(uint256(uint160(RECIPIENT))));
            }
            permissions[i] = Permission({
                callType: CallType.wrap(0x00),
                target: address(recorder),
                // forge-lint: disable-next-line(unsafe-typecast)
                selector: i == 0 ? CallRecorder.record.selector : bytes4(uint32(0x10000000 + i)),
                valueLimit: 0,
                rules: rules
            });
        }
        return abi.encode(permissions);
    }

    function _rule(ParamCondition condition, uint64 offset, bytes32 param) internal pure returns (ParamRule memory) {
        bytes32[] memory params = new bytes32[](1);
        params[0] = param;
        return ParamRule({condition: condition, offset: offset, params: params});
    }

    function _record(uint256 amount) internal view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (amount, RECIPIENT)));
    }

    function _validationInfo(address owner, bytes4 id) internal view returns (IKernelV4Modules.ValidationInfo memory) {
        return IKernelV4Modules(owner).validationInfo(bytes21(abi.encodePacked(bytes1(0x02), id)));
    }

    // ==================== Operations ====================

    /// @dev Room for the largest grant's install; an operation pays for the gas it uses.
    function _roomy(PackedUserOperation memory op) internal pure returns (PackedUserOperation memory) {
        op.accountGasLimits = bytes32(uint256(12_000_000) << 128 | 6_000_000);
        return op;
    }

    /// @dev The session key's operation at its permission's next nonce.
    function _grantOp(address sender, bytes4 id, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        uint256 nonce = _permissionNonce(id, 0, false);
        op = _roomy(_op(sender, ENTRY_POINT.getNonce(sender, uint192(nonce >> 64)), "", callData));
        op.signature = _permissionSignature(GRANT_POLICIES, _webAuthnSignature(SESSION_KEY, _signingHash(op)));
    }

    /// @dev The root's approval of `installs` at one of the account's install nonces.
    function _approval(address sender, uint256 installNonce, KernelInstall[] memory installs)
        internal
        view
        returns (bytes memory)
    {
        return _passkeyRootMessageSignature(
            address(rootValidator),
            _installDigest(sender, installNonce, installs),
            ROOT_KEY,
            _rootConfiguration(address(rootValidator), sender, ROOT_KEY)
        );
    }

    /// @dev The session key's operation in enable mode: during validation it installs `installs`
    ///      under the root's `approval` of them at `installNonce`.
    function _enablingOp(
        address sender,
        bytes4 id,
        uint256 installNonce,
        KernelInstall[] memory installs,
        bytes memory approval,
        bytes memory callData
    ) internal view returns (PackedUserOperation memory op) {
        uint256 nonce = ENABLE_MODE << 248 | _permissionNonce(id, 0, false);
        op = _roomy(_op(sender, nonce | uint64(ENTRY_POINT.getNonce(sender, uint192(nonce >> 64))), "", callData));
        op.signature = _enableSignature(
            installNonce,
            installs,
            approval,
            _permissionSignature(installs.length - 1, _webAuthnSignature(SESSION_KEY, _signingHash(op)))
        );
    }

    /// @dev The root's operation revoking `grant`: its policies, last first, then its signer.
    function _revocation(address sender, KernelInstall[] memory grant)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        address[] memory targets = new address[](grant.length);
        bytes[] memory data = new bytes[](grant.length);
        for (uint256 i = 0; i < grant.length; i++) {
            KernelInstall memory install = grant[i == grant.length - 1 ? i : grant.length - 2 - i];
            targets[i] = sender;
            data[i] = abi.encodeCall(
                IKernelV4Modules.uninstallModule,
                (install.moduleType, install.module, abi.encode(install.moduleData, install.internalData))
            );
        }
        op = _roomy(_op(sender, ENTRY_POINT.getNonce(sender, 0), "", _batch(targets, data)));
        op.signature = _passkeyRootSignature(address(rootValidator), op, ROOT_KEY);
    }
}
