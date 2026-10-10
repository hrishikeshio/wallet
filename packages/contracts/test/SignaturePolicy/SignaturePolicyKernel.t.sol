// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {SudoPolicy} from "../../src/kernel-7579-plugins/src/policies/SudoPolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WebAuthnValidator} from "../../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {
    CallPolicy,
    ParamCondition,
    ParamRule,
    Permission
} from "../../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {RateLimitPolicy} from "../../src/kernel-7579-plugins-v3/policies/ratelimit/src/RateLimitPolicy.sol";
import {
    SignaturePolicy,
    Status
} from "../../src/kernel-7579-plugins-v3/policies/signature-caller/src/SignaturePolicy.sol";
import {TimestampPolicy} from "../../src/kernel-7579-plugins-v3/policies/timestamp/src/TimestampPolicy.sol";
import {CallType} from "../../src/kernel-v3/src/types/Types.sol";
import {DETERMINISTIC_DEPLOYER} from "../utils/EntryPointV09.sol";
import {CallRecorder, KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IKernelV4Validation {
    error InvalidVid(bytes21 validationId);

    struct ValidationInfo {
        uint32 nonce;
        bool installed;
        address scopedExecutionHook;
        address signer;
        address[] policies;
    }

    function installModule(KernelInstall[] calldata packages) external payable;
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
    function nonce(uint192 key) external view returns (uint256);
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
    function validationInfo(bytes21 validationId) external view returns (ValidationInfo memory);
}

/// @dev An app grant's key signs no message for the account. Kernel v4 (c960b42) takes an ERC-1271
///      signature from any installed permission whose policies and signer let it through, and the
///      policies of an app grant (CallPolicy, TimestampPolicy, RateLimitPolicy) let every one
///      through: without more, a grant's session key would sign a token permit or an off-chain
///      order for the account, outside its call rules and its validity window. The wallet SDK
///      therefore ends every app grant with SignaturePolicy (kernel-7579-plugins 00746ff5),
///      installed with no caller listed: it passes every user operation and refuses every
///      signature. The grant here is the one `toWalletPermissionPolicies` builds, through
///      EntryPoint v0.9 `handleOps`; the same key on the same policies without SignaturePolicy
///      shows what it removes.
contract SignaturePolicyKernelTest is KernelV4Harness {
    enum Form {
        PersonalSign,
        TypedDataSign,
        ReplayableTypedDataSign
    }

    /// @dev What a verifier asks the account about (`hash`), what the key signs for it under
    ///      Kernel's nested EIP-712 (`digest`), and what follows the key's signature (`trailer`).
    struct Message {
        bytes32 hash;
        bytes32 digest;
        bytes trailer;
    }

    bytes4 private constant APP_ID = 0xa9910001;
    /// @dev The same grant without SignaturePolicy.
    bytes4 private constant UNGUARDED_ID = 0xa9910002;
    bytes4 private constant LATER_ID = 0xa9910003;
    bytes4 private constant DEVICE_ID = 0xde71ce01;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant SESSION_KEY = 0x5E5510;
    uint256 private constant DEVICE_KEY = 0xDE71CE;
    uint256 private constant GRANT_POLICIES = 4;
    uint256 private constant ENABLE_MODE = 0x08;
    uint48 private constant INTERVAL = 1 minutes;
    uint48 private constant COUNT = 10;
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;
    bytes32 private constant ERC6492_SUFFIX = 0x6492649264926492649264926492649264926492649264926492649264926492;
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant PERSONAL_SIGN_TYPEHASH = keccak256("PersonalSign(bytes prefixed)");
    bytes32 private constant INSTALL_TYPEHASH =
        keccak256("Install(uint256 moduleType,address module,bytes moduleData,bytes internalData)");
    bytes32 private constant INSTALL_PACKAGES_TYPEHASH = keccak256(
        "InstallPackages(uint256 nonce,Install[] packages)Install(uint256 moduleType,address module,bytes moduleData,bytes internalData)"
    );
    address private constant TOKEN = address(0x70ce4);
    address private constant SPENDER = address(0x5be4de7);

    WebAuthnValidator private rootValidator;
    CallPolicy private callPolicy;
    TimestampPolicy private timestampPolicy;
    RateLimitPolicy private rateLimitPolicy;
    SignaturePolicy private signaturePolicy;
    SudoPolicy private sudoPolicy;
    WebAuthnSigner private webAuthnSigner;
    CallRecorder private recorder;
    /// @dev Holds the grant, the same grant without SignaturePolicy, and a device passkey.
    address private account;
    /// @dev Holds its root passkey only.
    address private fresh;
    uint48 private validAfter;
    uint48 private validUntil;

    function setUp() public {
        vm.warp(1_800_000_000);
        _deployKernelV4();
        rootValidator = new WebAuthnValidator();
        callPolicy = new CallPolicy();
        timestampPolicy = new TimestampPolicy();
        rateLimitPolicy = new RateLimitPolicy();
        sudoPolicy = new SudoPolicy();
        webAuthnSigner = new WebAuthnSigner();
        recorder = new CallRecorder();
        // As DeploySliceWalletContracts and the local seed deploy it.
        (bool deployed,) = DETERMINISTIC_DEPLOYER.call(
            bytes.concat(keccak256("slice.kernel.signature-caller-policy.v1"), type(SignaturePolicy).creationCode)
        );
        signaturePolicy = SignaturePolicy(
            vm.parseJsonAddress(vm.readFile("deployments/addresses.json"), ".contracts.signatureCallerPolicy.address")
        );
        require(deployed && address(signaturePolicy).code.length != 0, "SignaturePolicy deployment failed");
        validAfter = uint48(block.timestamp);
        validUntil = uint48(block.timestamp + 1 days);

        KernelInstall[] memory grant = _grant(APP_ID, true);
        KernelInstall[] memory unguarded = _grant(UNGUARDED_ID, false);
        KernelInstall[] memory packages = new KernelInstall[](1 + grant.length + unguarded.length + 2);
        packages[0] = _rootInstall(address(rootValidator), _webAuthnInstallData(ROOT_KEY));
        for (uint256 i = 0; i < grant.length; i++) {
            packages[1 + i] = grant[i];
        }
        for (uint256 i = 0; i < unguarded.length; i++) {
            packages[1 + grant.length + i] = unguarded[i];
        }
        packages[packages.length - 2] = _policyInstall(DEVICE_ID, address(sudoPolicy), "");
        packages[packages.length - 1] =
            _signerInstall(DEVICE_ID, address(webAuthnSigner), _webAuthnInstallData(DEVICE_KEY));
        account = kernelFactory.deploy(packages, 0);

        KernelInstall[] memory rootOnly = new KernelInstall[](1);
        rootOnly[0] = packages[0];
        fresh = kernelFactory.deploy(rootOnly, 1);
        // EntryPoint v0.9 treats an operation as due only strictly after its validAfter.
        vm.warp(block.timestamp + 1);
    }

    // ==================== Operations ====================

    function testTheGrantStillRunsItsAllowedCalls() public {
        _submit(_grantOp(account, APP_ID, GRANT_POLICIES, _record(50)));

        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), account);
    }

    function testTheGrantsCallRulesStillHold() public {
        PackedUserOperation memory op = _grantOp(account, APP_ID, GRANT_POLICIES, _record(101));

        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(CallPolicy.CallViolatesParamRule.selector)
            )
        );
        _submit(op);
    }

    // ==================== Messages ====================

    /// @dev Every form Kernel takes a permission's signature in: its nested EIP-712 `PersonalSign`
    ///      and `TypedDataSign`, the chain-agnostic `TypedDataSign`, and each inside an ERC-6492
    ///      wrapper. Without SignaturePolicy the key signs all of them for the account.
    function testTheGrantsKeySignsNoMessageInAnyFormKernelTakes() public view {
        for (uint256 form = 0; form < 3; form++) {
            Message memory message = _message(account, Form(form));
            for (uint256 wrapped = 0; wrapped < 2; wrapped++) {
                assertEq(
                    _ask(
                        account,
                        message,
                        _throughPermission(UNGUARDED_ID, GRANT_POLICIES - 1, SESSION_KEY, message.digest),
                        wrapped == 1
                    ),
                    ERC1271_MAGIC
                );
                assertEq(
                    _ask(
                        account,
                        message,
                        _throughPermission(APP_ID, GRANT_POLICIES, SESSION_KEY, message.digest),
                        wrapped == 1
                    ),
                    ERC1271_INVALID
                );
            }
        }
    }

    /// @dev TimestampPolicy bounds operations, not signatures: without SignaturePolicy the key
    ///      signs for the account after the grant has expired.
    function testWithoutThePolicyTheKeySignsPastTheGrantsWindow() public {
        vm.warp(uint256(validUntil) + 1);
        Message memory message = _message(account, Form.TypedDataSign);

        assertEq(
            _ask(
                account,
                message,
                _throughPermission(UNGUARDED_ID, GRANT_POLICIES - 1, SESSION_KEY, message.digest),
                false
            ),
            ERC1271_MAGIC
        );
        assertEq(
            _ask(account, message, _throughPermission(APP_ID, GRANT_POLICIES, SESSION_KEY, message.digest), false),
            ERC1271_INVALID
        );
    }

    /// @dev Kernel takes a signature over the hash itself from a 7702 account's own key only: not
    ///      from a permission, with or without the policy, and not from the root.
    function testASignatureOverTheHashItselfIsNeverTaken() public view {
        Message memory message = _message(account, Form.TypedDataSign);
        message.trailer = "";

        assertEq(
            _ask(account, message, _throughPermission(APP_ID, GRANT_POLICIES, SESSION_KEY, message.hash), false),
            ERC1271_INVALID
        );
        assertEq(
            _ask(
                account, message, _throughPermission(UNGUARDED_ID, GRANT_POLICIES - 1, SESSION_KEY, message.hash), false
            ),
            ERC1271_INVALID
        );
        assertEq(_ask(account, message, _throughRoot(ROOT_KEY, message.hash), false), ERC1271_INVALID);
    }

    /// @dev No caller is listed, so the answer is the same whoever asks the account.
    function testFuzz_TheGrantsKeySignsForNoRequester(address requester) public {
        Message memory message = _message(account, Form.TypedDataSign);
        bytes memory signature =
            _signed(message, _throughPermission(APP_ID, GRANT_POLICIES, SESSION_KEY, message.digest), false);

        vm.prank(requester);
        assertEq(IKernelV4Validation(account).isValidSignature(message.hash, signature), ERC1271_INVALID);
        assertFalse(signaturePolicy.allowedCaller(bytes32(APP_ID), requester, account));
    }

    /// @dev The key is its own permission's signer and nothing else of the account's.
    function testNoOtherRouteTakesTheGrantsKey() public {
        Message memory message = _message(account, Form.PersonalSign);
        bytes memory assertion = _webAuthnSignature(SESSION_KEY, message.digest);

        // As the root, by its type or by its validator's address.
        assertEq(_ask(account, message, abi.encodePacked(bytes1(0x00), assertion), false), ERC1271_INVALID);
        assertEq(
            _ask(account, message, abi.encodePacked(bytes1(0x01), address(rootValidator), assertion), false),
            ERC1271_INVALID
        );
        // As the device passkey's permission.
        assertEq(
            _ask(
                account, message, abi.encodePacked(bytes1(0x02), DEVICE_ID, _permissionSignature(1, assertion)), false
            ),
            ERC1271_INVALID
        );
        // Its signer module is no validator of the account.
        vm.expectRevert(
            abi.encodeWithSelector(
                IKernelV4Validation.InvalidVid.selector,
                bytes21(abi.encodePacked(bytes1(0x01), address(webAuthnSigner)))
            )
        );
        IKernelV4Validation(account)
            .isValidSignature(message.hash, abi.encodePacked(bytes1(0x01), address(webAuthnSigner), assertion));
    }

    function testTheRootPasskeyStillSignsInEveryForm() public view {
        for (uint256 form = 0; form < 3; form++) {
            Message memory message = _message(account, Form(form));
            for (uint256 wrapped = 0; wrapped < 2; wrapped++) {
                assertEq(_ask(account, message, _throughRoot(ROOT_KEY, message.digest), wrapped == 1), ERC1271_MAGIC);
                // The grant's key is not the root's.
                assertEq(
                    _ask(account, message, _throughRoot(SESSION_KEY, message.digest), wrapped == 1), ERC1271_INVALID
                );
            }
        }
    }

    /// @dev A device passkey's permission (SudoPolicy) is root-equivalent by design, and unchanged.
    function testADevicePasskeyStillSignsInEveryForm() public view {
        for (uint256 form = 0; form < 3; form++) {
            Message memory message = _message(account, Form(form));
            for (uint256 wrapped = 0; wrapped < 2; wrapped++) {
                assertEq(
                    _ask(account, message, _throughPermission(DEVICE_ID, 1, DEVICE_KEY, message.digest), wrapped == 1),
                    ERC1271_MAGIC
                );
            }
        }
    }

    // ==================== Install and removal ====================

    /// @dev App grants are installed by their first operation, in Kernel's enable mode: the
    ///      operation carries the modules and the root's approval of them.
    function testTheGrantInstallsWithItsFirstOperation() public {
        KernelInstall[] memory grant = _grant(APP_ID, true);

        _submit(_enablingOp(fresh, APP_ID, grant, grant, _record(50)));

        assertEq(recorder.callCount(), 1);
        assertEq(recorder.lastCaller(), fresh);
        IKernelV4Validation.ValidationInfo memory info = _validationInfo(fresh, APP_ID);
        assertTrue(info.installed);
        assertEq(info.signer, address(webAuthnSigner));
        assertEq(info.policies.length, GRANT_POLICIES);
        assertEq(info.policies[0], address(callPolicy));
        assertEq(info.policies[1], address(timestampPolicy));
        assertEq(info.policies[2], address(rateLimitPolicy));
        assertEq(info.policies[3], address(signaturePolicy));
        assertEq(uint8(signaturePolicy.status(bytes32(APP_ID), fresh)), uint8(Status.Live));

        // Installed: the next operation carries no approval, and the key signs no message.
        vm.warp(block.timestamp + INTERVAL);
        _submit(_grantOp(fresh, APP_ID, GRANT_POLICIES, _record(51)));
        assertEq(recorder.callCount(), 2);
        Message memory message = _message(fresh, Form.TypedDataSign);
        assertEq(
            _ask(fresh, message, _throughPermission(APP_ID, GRANT_POLICIES, SESSION_KEY, message.digest), false),
            ERC1271_INVALID
        );
    }

    /// @dev The root approves the grant's exact modules: an operation that leaves the policy out of
    ///      an approved grant installs nothing.
    function testAnApprovedGrantCannotBeInstalledWithoutThePolicy() public {
        PackedUserOperation memory op =
            _enablingOp(fresh, APP_ID, _grant(APP_ID, true), _grant(APP_ID, false), _record(50));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _submit(op);
        assertFalse(_validationInfo(fresh, APP_ID).installed);
    }

    /// @dev Revoking a grant uninstalls its policies, last first, then its signer.
    function testRevokingTheGrantRemovesThePolicyWithIt() public {
        KernelInstall[] memory grant = _grant(APP_ID, true);
        address[] memory targets = new address[](grant.length);
        bytes[] memory data = new bytes[](grant.length);
        for (uint256 i = 0; i < grant.length; i++) {
            // The signer is the grant's last module and the last one removed.
            KernelInstall memory install = grant[i == grant.length - 1 ? i : grant.length - 2 - i];
            targets[i] = account;
            data[i] = abi.encodeCall(
                IKernelV4Validation.uninstallModule,
                (install.moduleType, install.module, abi.encode(install.moduleData, install.internalData))
            );
        }
        PackedUserOperation memory removal = _op(account, _rootNonce(0, false), "", _batch(targets, data));
        removal.signature = _webAuthnSignature(ROOT_KEY, _signingHash(removal));
        _submit(removal);

        IKernelV4Validation.ValidationInfo memory info = _validationInfo(account, APP_ID);
        assertFalse(info.installed);
        assertEq(info.signer, address(0));
        assertEq(info.policies.length, 0);
        assertEq(uint8(signaturePolicy.status(bytes32(APP_ID), account)), uint8(Status.Deprecated));

        bytes memory removed = abi.encodeWithSelector(IKernelV4Validation.InvalidVid.selector, _validationId(APP_ID));
        PackedUserOperation memory op = _grantOp(account, APP_ID, GRANT_POLICIES, _record(50));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", removed));
        _submit(op);
        Message memory message = _message(account, Form.PersonalSign);
        bytes memory signature =
            _signed(message, _throughPermission(APP_ID, GRANT_POLICIES, SESSION_KEY, message.digest), false);
        vm.expectRevert(removed);
        IKernelV4Validation(account).isValidSignature(message.hash, signature);
    }

    // ==================== Gas ====================

    /// @dev What SignaturePolicy adds, measured on the same state with and without it. To an
    ///      operation: one more policy for Kernel to read and call (a cold address, a cold storage
    ///      read) and an empty signature slot in its calldata. To the grant's install: one more
    ///      module (its status, the account's count of its installs and Kernel's record of it are
    ///      new storage), which the first operation also carries in its calldata, or the root's
    ///      own operation when the root installs the grant. The count is already there when the
    ///      account holds another grant.
    function testThePolicyAddsLittleGasToAnOperationAndToTheGrantsInstall() public {
        _logAddedGas(
            "operation",
            _grantOp(account, UNGUARDED_ID, GRANT_POLICIES - 1, _record(50)),
            _grantOp(account, APP_ID, GRANT_POLICIES, _record(50)),
            12_000
        );

        KernelInstall[] memory unguarded = _grant(APP_ID, false);
        KernelInstall[] memory grant = _grant(APP_ID, true);
        _logAddedGas(
            "install, the account's first grant",
            _enablingOp(fresh, APP_ID, unguarded, unguarded, _record(50)),
            _enablingOp(fresh, APP_ID, grant, grant, _record(50)),
            90_000
        );

        _logAddedGas(
            "install by the root, the account's first grant",
            _rootInstallOp(fresh, unguarded),
            _rootInstallOp(fresh, grant),
            80_000
        );

        unguarded = _grant(LATER_ID, false);
        grant = _grant(LATER_ID, true);
        _logAddedGas(
            "install, a later grant",
            _enablingOp(account, LATER_ID, unguarded, unguarded, _record(50)),
            _enablingOp(account, LATER_ID, grant, grant, _record(50)),
            70_000
        );
    }

    // ==================== Helpers ====================

    /// @dev An app grant as `toWalletPermissionPolicies` orders it: CallPolicy, TimestampPolicy,
    ///      RateLimitPolicy, then SignaturePolicy with no caller listed, and the session key's
    ///      WebAuthnSigner.
    function _grant(bytes4 id, bool refusesSignatures) private view returns (KernelInstall[] memory installs) {
        installs = new KernelInstall[](refusesSignatures ? GRANT_POLICIES + 1 : GRANT_POLICIES);
        installs[0] = _policyInstall(id, address(callPolicy), _callRules());
        installs[1] = _policyInstall(id, address(timestampPolicy), abi.encode(validAfter, validUntil));
        installs[2] = _policyInstall(id, address(rateLimitPolicy), abi.encodePacked(INTERVAL, COUNT, validAfter));
        if (refusesSignatures) {
            installs[3] = _policyInstall(id, address(signaturePolicy), abi.encode(new address[](0)));
        }
        installs[installs.length - 1] = _signerInstall(id, address(webAuthnSigner), _webAuthnInstallData(SESSION_KEY));
    }

    /// @dev `record(amount, recipient)` with `amount <= 100`, and no value.
    function _callRules() private view returns (bytes memory) {
        bytes32[] memory params = new bytes32[](1);
        params[0] = bytes32(uint256(100));
        ParamRule[] memory rules = new ParamRule[](1);
        rules[0] = ParamRule({condition: ParamCondition.LESS_THAN_OR_EQUAL, offset: 0, params: params});
        Permission[] memory permissions = new Permission[](1);
        permissions[0] = Permission({
            callType: CallType.wrap(0x00),
            target: address(recorder),
            selector: CallRecorder.record.selector,
            valueLimit: 0,
            rules: rules
        });
        return abi.encode(permissions);
    }

    function _record(uint256 amount) private view returns (bytes memory) {
        return _single(address(recorder), 0, abi.encodeCall(CallRecorder.record, (amount, address(0xbeef))));
    }

    /// @dev The session key's operation at its permission's next nonce.
    function _grantOp(address sender, bytes4 id, uint256 policies, bytes memory callData)
        private
        view
        returns (PackedUserOperation memory op)
    {
        uint256 nonce = _permissionNonce(id, 0, false);
        op = _op(sender, ENTRY_POINT.getNonce(sender, uint192(nonce >> 64)), "", callData);
        op.signature = _permissionSignature(policies, _webAuthnSignature(SESSION_KEY, _signingHash(op)));
    }

    /// @dev The session key's first operation, in enable mode: it installs `installs` under the
    ///      root's approval of `approved`, signed over Kernel's `InstallPackages` at the account's
    ///      install nonce.
    function _enablingOp(
        address sender,
        bytes4 id,
        KernelInstall[] memory approved,
        KernelInstall[] memory installs,
        bytes memory callData
    ) private view returns (PackedUserOperation memory op) {
        op = _op(sender, ENABLE_MODE << 248 | _permissionNonce(id, 0, false), "", callData);
        uint256 installNonce = IKernelV4Validation(sender).nonce(0);
        op.signature = abi.encode(
            installNonce,
            installs,
            _webAuthnSignature(ROOT_KEY, _installDigest(sender, installNonce, approved)),
            _permissionSignature(installs.length - 1, _webAuthnSignature(SESSION_KEY, _signingHash(op)))
        );
    }

    /// @dev The root's own operation installing a grant, as the account's call to itself.
    function _rootInstallOp(address sender, KernelInstall[] memory installs)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(
            sender,
            ENTRY_POINT.getNonce(sender, 0),
            "",
            _single(sender, 0, abi.encodeCall(IKernelV4Validation.installModule, (installs)))
        );
        op.signature = _webAuthnSignature(ROOT_KEY, _signingHash(op));
    }

    function _installDigest(address owner, uint256 installNonce, KernelInstall[] memory installs)
        private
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

    /// @dev Kernel's own EIP-712 domain, as `eip712Domain()` reports it for `owner`.
    function _domainSeparator(address owner) private view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Kernel"), keccak256("0.4.0"), block.chainid, owner));
    }

    function _typedDataHash(bytes32 domainSeparator, bytes32 structHash) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, structHash));
    }

    /// @dev A message for `owner` in one of Kernel's nested EIP-712 forms (ERC-7739): a personal
    ///      message, or a token permit as its spender would present it to the token.
    function _message(address owner, Form form) private view returns (Message memory message) {
        if (form == Form.PersonalSign) {
            message.hash = keccak256("\x19Ethereum Signed Message:\n14Sign in to app");
            message.digest =
                _typedDataHash(_domainSeparator(owner), keccak256(abi.encode(PERSONAL_SIGN_TYPEHASH, message.hash)));
            return message;
        }
        bytes memory contentsType = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)";
        bytes32 contents =
            keccak256(abi.encode(keccak256(contentsType), owner, SPENDER, type(uint256).max, 0, type(uint256).max));
        bytes32 tokenDomain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("USD Coin"), keccak256("2"), block.chainid, TOKEN));
        message.hash = _typedDataHash(tokenDomain, contents);
        message.digest = _typedDataHash(
            tokenDomain,
            form == Form.TypedDataSign
                ? keccak256(
                    abi.encode(
                        keccak256(
                            abi.encodePacked(
                                "TypedDataSign(Permit contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)",
                                contentsType
                            )
                        ),
                        contents,
                        keccak256("Kernel"),
                        keccak256("0.4.0"),
                        block.chainid,
                        owner,
                        bytes32(0)
                    )
                )
                : keccak256(
                    abi.encode(
                        keccak256(
                            abi.encodePacked(
                                "TypedDataSign(Permit contents,string name,string version,address verifyingContract,bytes32 salt)",
                                contentsType
                            )
                        ),
                        contents,
                        keccak256("Kernel"),
                        keccak256("0.4.0"),
                        owner,
                        bytes32(0)
                    )
                )
        );
        message.trailer = abi.encodePacked(tokenDomain, contents, contentsType, uint16(contentsType.length));
    }

    /// @dev A permission's signature as Kernel routes it: type 0x02, the permission's id, then an
    ///      empty slot for each policy and the key's assertion.
    function _throughPermission(bytes4 id, uint256 policies, uint256 key, bytes32 digest)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(bytes1(0x02), id, _permissionSignature(policies, _webAuthnSignature(key, digest)));
    }

    function _throughRoot(uint256 key, bytes32 digest) private pure returns (bytes memory) {
        return abi.encodePacked(bytes1(0x00), _webAuthnSignature(key, digest));
    }

    /// @dev The key's signature and the message's trailer, inside an ERC-6492 wrapper when
    ///      `wrapped`: Kernel takes the signature out and ignores the deployment beside it.
    function _signed(Message memory message, bytes memory keySignature, bool wrapped)
        private
        pure
        returns (bytes memory signature)
    {
        signature = bytes.concat(keySignature, message.trailer);
        if (wrapped) signature = bytes.concat(abi.encode(address(0xfac7), hex"", signature), ERC6492_SUFFIX);
    }

    function _ask(address owner, Message memory message, bytes memory keySignature, bool wrapped)
        private
        view
        returns (bytes4)
    {
        return IKernelV4Validation(owner).isValidSignature(message.hash, _signed(message, keySignature, wrapped));
    }

    function _validationId(bytes4 id) private pure returns (bytes21) {
        return bytes21(abi.encodePacked(bytes1(0x02), id));
    }

    function _validationInfo(address owner, bytes4 id)
        private
        view
        returns (IKernelV4Validation.ValidationInfo memory)
    {
        return IKernelV4Validation(owner).validationInfo(_validationId(id));
    }

    /// @dev Logs, and bounds, what the operation with SignaturePolicy takes over the one without.
    function _logAddedGas(
        string memory label,
        PackedUserOperation memory without,
        PackedUserOperation memory withPolicy,
        uint256 bound
    ) private {
        uint256 initial = vm.snapshotState();
        uint256 plain = _submissionGas(without);
        vm.revertToState(initial);
        // The same operation costs the same again: the revert restored cold accesses too.
        assertEq(_submissionGas(without), plain);
        vm.revertToState(initial);
        uint256 execution = _submissionGas(withPolicy) - plain;
        vm.revertToState(initial);
        uint256 callData = _calldataGas(withPolicy) - _calldataGas(without);

        emit log_named_uint(string.concat(label, ": execution gas added"), execution);
        emit log_named_uint(string.concat(label, ": calldata gas added"), callData);
        emit log_named_uint(
            string.concat(label, ": calldata bytes added"), _handleOps(withPolicy).length - _handleOps(without).length
        );
        assertLt(execution + callData, bound);
    }

    /// @dev The gas `handleOps` itself used, as the EVM counted it for that call.
    function _submissionGas(PackedUserOperation memory op) private returns (uint256) {
        _submit(op);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _calldataGas(PackedUserOperation memory op) private view returns (uint256 gas) {
        bytes memory data = _handleOps(op);
        for (uint256 i = 0; i < data.length; i++) {
            gas += data[i] == 0 ? 4 : 16;
        }
    }

    function _handleOps(PackedUserOperation memory op) private view returns (bytes memory) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        return abi.encodeCall(IEntryPoint.handleOps, (ops, payable(submitter)));
    }
}
