// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ERC20} from "solady/tokens/ERC20.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IAccountExecute} from "../../src/interfaces/IAccountExecute.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {ScopedCallPolicy, ParamCondition, ParamRule, Permission} from "../../src/policies/ScopedCallPolicy.sol";
import {RateLimitPolicy} from "../../src/kernel-7579-plugins-v3/policies/ratelimit/src/RateLimitPolicy.sol";
import {TimestampPolicy} from "../../src/kernel-7579-plugins-v3/policies/timestamp/src/TimestampPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {GasPolicy} from "../../src/policies/GasPolicy.sol";
import {SpendingLimitHook, SpendingLimit} from "../../src/hooks/SpendingLimitHook.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";
import {TestPermit2} from "../utils/TestPermit2.sol";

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

/// @dev A standard token an app grant may name, as USDC stands for on a public chain.
contract GrantToken is ERC20 {
    function name() public pure override returns (string memory) {
        return "Grant Token";
    }

    function symbol() public pure override returns (string memory) {
        return "GRT";
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    /// @dev A standard ERC-20: its owner approves Permit2 as any spender.
    function _givePermit2InfiniteAllowance() internal pure override returns (bool) {
        return false;
    }
}

/// @dev A paymaster that sponsors every operation from its EntryPoint deposit.
contract SponsorPaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata, bytes32, uint256)
        external
        pure
        returns (bytes memory context, uint256 validationData)
    {
        return ("", 0);
    }

    function postOp(uint8, bytes calldata, uint256, uint256) external pure {}
}

/// @dev An app grant in `@slicekit/wallet`'s layout (`toWalletPermissionPolicies`,
///      `toWalletPermissionHook`) on Kernel v4 (c960b42): ScopedCallPolicy with call rules that name
///      what they reach and never how much (a token's recipient, a token's spender through Permit2,
///      whose allowance can't outlast the grant, or a native recipient),
///      ZeroDev's TimestampPolicy and, when the app asks for one, RateLimitPolicy (kernel-7579-plugins
///      00746ff5), PR #61's GasPolicy for its fees, Slice's DenySignaturePolicy, a session key behind
///      PR #61's WebAuthnSigner, and SpendingLimitHook as the permission's scoped hook for each limited
///      token, under a one-passkey WeightedValidator root. Operations go through EntryPoint v0.9
///      `handleOps`; the grant's first one may install it, in Kernel's enable mode.
abstract contract AppGrantFixture is KernelV4Harness {
    uint256 internal constant ROOT_KEY = 0xA11CE;
    uint256 internal constant SESSION_KEY = 0x5E5510;
    uint48 internal constant INTERVAL = 1 minutes;
    uint48 internal constant COUNT = 10;
    /// @dev The limited token's allowance for each period.
    uint256 internal constant LIMIT = 100;
    uint48 internal constant PERIOD = 1 days;
    /// @dev An account-paid grant's fee budget for its whole life.
    uint128 internal constant FEE_BUDGET = 0.01 ether;
    address internal constant RECIPIENT = address(0xbeef);
    address internal constant SPENDER = address(0xa9900);
    address internal constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;

    /// @dev What the app asked for beside its call rules.
    struct GrantOptions {
        bool rateLimit;
        /// @dev The paymaster that pays every operation, or none for an account-paid budget.
        address sponsor;
        /// @dev The tokens the hook limits to LIMIT each PERIOD; none installs no hook.
        address[] limited;
        /// @dev An account-paid budget's period: zero for FEE_BUDGET over the grant's life, or
        ///      FEE_BUDGET each period.
        uint48 feePeriod;
    }

    WeightedValidator internal rootValidator;
    ScopedCallPolicy internal callPolicy;
    TimestampPolicy internal timestampPolicy;
    RateLimitPolicy internal rateLimitPolicy;
    GasPolicy internal gasPolicy;
    DenySignaturePolicy internal denySignaturePolicy;
    SpendingLimitHook internal spendingLimitHook;
    WebAuthnSigner internal webAuthnSigner;
    GrantToken internal token;
    uint48 internal validAfter;
    uint48 internal validUntil;

    function _deployAppGrantModules() internal {
        vm.warp(1_800_000_000);
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        callPolicy = new ScopedCallPolicy();
        timestampPolicy = new TimestampPolicy();
        rateLimitPolicy = new RateLimitPolicy();
        gasPolicy = new GasPolicy();
        denySignaturePolicy = new DenySignaturePolicy();
        spendingLimitHook = new SpendingLimitHook();
        webAuthnSigner = new WebAuthnSigner();
        new TestPermit2().etch(vm);
        token = new GrantToken();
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

    /// @dev An account holding `grant` and 1,000 of the token.
    function _deployAccount(KernelInstall[] memory grant, uint256 index) internal returns (address account) {
        account = kernelFactory.deploy(_accountPackages(grant), index);
        token.mint(account, 1_000);
    }

    // ==================== The grant ====================

    /// @dev A grant as the SDK installs it for an app that asked for a rate limit, pays its own
    ///      fees and limits the token.
    function _grant(bytes4 id, bytes memory callRules) internal view returns (KernelInstall[] memory) {
        address[] memory limited = new address[](1);
        limited[0] = address(token);
        return
            _grant(id, callRules, GrantOptions({rateLimit: true, sponsor: address(0), limited: limited, feePeriod: 0}));
    }

    /// @dev The grant's modules in the SDK's order: its policies, its signer, then its hook.
    function _grant(bytes4 id, bytes memory callRules, GrantOptions memory options)
        internal
        view
        returns (KernelInstall[] memory installs)
    {
        uint256 policies = options.rateLimit ? 5 : 4;
        installs = new KernelInstall[](policies + (options.limited.length == 0 ? 1 : 2));
        uint256 next;
        installs[next++] = _policyInstall(id, address(callPolicy), callRules);
        installs[next++] = _policyInstall(id, address(timestampPolicy), abi.encode(validAfter, validUntil));
        if (options.rateLimit) {
            installs[next++] =
                _policyInstall(id, address(rateLimitPolicy), abi.encodePacked(INTERVAL, COUNT, validAfter));
        }
        installs[next++] = _policyInstall(
            id,
            address(gasPolicy),
            options.sponsor == address(0)
                ? abi.encode(FEE_BUDGET, false, address(0), options.feePeriod)
                : abi.encode(type(uint128).max, true, options.sponsor, uint48(0))
        );
        installs[next++] = _policyInstall(id, address(denySignaturePolicy), "");
        installs[next++] = _signerInstall(id, address(webAuthnSigner), _webAuthnInstallData(SESSION_KEY));
        if (options.limited.length != 0) {
            SpendingLimit[] memory limits = new SpendingLimit[](options.limited.length);
            for (uint256 i = 0; i < limits.length; i++) {
                limits[i] = SpendingLimit(options.limited[i], LIMIT, PERIOD);
            }
            installs[next++] = KernelInstall(
                11, address(spendingLimitHook), bytes.concat(_hookId(id), abi.encode(limits)), _hookTarget(id)
            );
        }
    }

    /// @dev Kernel scopes a permission's hook to its validation: 0x01, then its `ValidationId`.
    function _hookTarget(bytes4 id) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"0102", id, bytes16(0));
    }

    /// @dev The id Kernel hands the hook: its target, padded to 32 bytes.
    function _hookId(bytes4 id) internal pure returns (bytes32) {
        return bytes32(_hookTarget(id));
    }

    /// @dev How many policies `installs` holds: its permission signature has a slot for each.
    function _policyCount(KernelInstall[] memory installs) internal pure returns (uint256 policies) {
        for (uint256 i = 0; i < installs.length; i++) {
            if (installs[i].moduleType == 5) policies++;
        }
    }

    /// @dev The SDK's app-grant rules, `callRules` of them: the token's transfer to RECIPIENT, its
    ///      approval of Permit2 and SPENDER's Permit2 allowance on it, then native transfers, each to
    ///      a recipient of its own.
    function _callRules(uint256 callRules) internal view returns (bytes memory) {
        Permission[] memory permissions = new Permission[](callRules);
        for (uint256 i = 0; i < callRules; i++) {
            permissions[i] = i == 0
                ? _tokenRule(address(token), ERC20.transfer.selector, RECIPIENT)
                : i == 1
                    ? _permit2ApprovalRule(address(token))
                    : i == 2 ? _permit2Rule(address(token), SPENDER) : _nativeRule(address(uint160(0x10000 + i)));
        }
        return abi.encode(permissions);
    }

    /// @dev The token's approval of Permit2 as the SDK writes it: the largest amount alone, which
    ///      every Permit2 spender relies on, so a key never lowers it.
    function _permit2ApprovalRule(address target) internal pure returns (Permission memory) {
        ParamRule[] memory rules = new ParamRule[](2);
        rules[0] = _rule(ParamCondition.EQUAL, 0, bytes32(uint256(uint160(PERMIT2))));
        rules[1] = _rule(ParamCondition.EQUAL, 32, bytes32(type(uint256).max));
        return Permission({
            callType: CallType.wrap(0x00), target: target, selector: ERC20.approve.selector, valueLimit: 0, rules: rules
        });
    }

    /// @dev A Permit2 allowance as the SDK writes it: its token and spender, and an expiry no later
    ///      than the grant's end.
    function _permit2Rule(address target, address spender) internal view returns (Permission memory) {
        ParamRule[] memory rules = new ParamRule[](3);
        rules[0] = _rule(ParamCondition.EQUAL, 0, bytes32(uint256(uint160(target))));
        rules[1] = _rule(ParamCondition.EQUAL, 32, bytes32(uint256(uint160(spender))));
        rules[2] = _rule(ParamCondition.LESS_THAN_OR_EQUAL, 96, bytes32(uint256(validUntil)));
        return Permission({
            callType: CallType.wrap(0x00),
            target: PERMIT2,
            selector: TestPermit2.approve.selector,
            valueLimit: 0,
            rules: rules
        });
    }

    /// @dev An ERC-20 rule as the SDK writes it: its recipient or spender, and no amount.
    function _tokenRule(address target, bytes4 selector, address party) internal pure returns (Permission memory) {
        ParamRule[] memory rules = new ParamRule[](1);
        rules[0] = _rule(ParamCondition.EQUAL, 0, bytes32(uint256(uint160(party))));
        return
            Permission({callType: CallType.wrap(0x00), target: target, selector: selector, valueLimit: 0, rules: rules});
    }

    /// @dev A native transfer as the SDK writes it: its recipient, any value.
    function _nativeRule(address recipient) internal pure returns (Permission memory) {
        return Permission({
            callType: CallType.wrap(0x00),
            target: recipient,
            selector: bytes4(0),
            valueLimit: type(uint256).max,
            rules: new ParamRule[](0)
        });
    }

    function _rule(ParamCondition condition, uint64 offset, bytes32 param) internal pure returns (ParamRule memory) {
        bytes32[] memory params = new bytes32[](1);
        params[0] = param;
        return ParamRule({condition: condition, offset: offset, params: params});
    }

    /// @dev The token's transfer of `amount` to RECIPIENT, through `executeUserOp` as a permission
    ///      with a hook runs.
    function _transfer(uint256 amount) internal view returns (bytes memory) {
        return _transfer(address(token), RECIPIENT, amount);
    }

    function _transfer(address asset, address to, uint256 amount) internal pure returns (bytes memory) {
        return _execute(_single(asset, 0, abi.encodeCall(ERC20.transfer, (to, amount))));
    }

    function _execute(bytes memory execution) internal pure returns (bytes memory) {
        return bytes.concat(IAccountExecute.executeUserOp.selector, execution);
    }

    /// @dev What the hook counted for `id`'s limit on the token this period.
    function _spent(address account, bytes4 id) internal view returns (uint256 spent) {
        (,, spent) = spendingLimitHook.spendingLimit(0, _hookId(id), account);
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

    /// @dev The session key's operation at its permission's next nonce, for a grant with
    ///      `policies` policies.
    function _grantOp(address sender, bytes4 id, uint256 policies, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        uint256 nonce = _permissionNonce(id, 0, false);
        op = _roomy(_op(sender, ENTRY_POINT.getNonce(sender, uint192(nonce >> 64)), "", callData));
        op.signature = _sessionSignature(op, policies);
    }

    function _sessionSignature(PackedUserOperation memory op, uint256 policies) internal view returns (bytes memory) {
        return _permissionSignature(policies, _webAuthnSignature(SESSION_KEY, _signingHash(op)));
    }

    /// @dev The root's approval of `installs` at one of the account's install nonces.
    function _approval(address sender, uint256 installNonce, KernelInstall[] memory installs)
        internal
        view
        returns (bytes memory)
    {
        return _passkeyRootMessageSignature(
            address(rootValidator), sender, _installDigest(sender, installNonce, installs), ROOT_KEY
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
        op.signature = _enableSignature(installNonce, installs, approval, _sessionSignature(op, _policyCount(installs)));
    }

    /// @dev The root's operation revoking `grant` as the SDK does: its hook, its policies last
    ///      first, then its signer, which Kernel removes only once the rest are gone.
    function _revocation(address sender, KernelInstall[] memory grant)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        uint256 policies = _policyCount(grant);
        address[] memory targets = new address[](grant.length);
        bytes[] memory data = new bytes[](grant.length);
        uint256 next;
        for (uint256 i = policies + 1; i < grant.length; i++) {
            data[next++] = _uninstall(grant[i]);
        }
        for (uint256 i = policies; i > 0; i--) {
            data[next++] = _uninstall(grant[i - 1]);
        }
        data[next++] = _uninstall(grant[policies]);
        for (uint256 i = 0; i < grant.length; i++) {
            targets[i] = sender;
        }
        op = _roomy(_op(sender, ENTRY_POINT.getNonce(sender, 0), "", _batch(targets, data)));
        op.signature = _passkeyRootSignature(address(rootValidator), op, ROOT_KEY);
    }

    function _uninstall(KernelInstall memory install) private pure returns (bytes memory) {
        return abi.encodeCall(
            IKernelV4Modules.uninstallModule,
            (install.moduleType, install.module, abi.encode(install.moduleData, install.internalData))
        );
    }
}
