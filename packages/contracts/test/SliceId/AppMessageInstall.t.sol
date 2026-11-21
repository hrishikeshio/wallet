// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DenySignaturePolicy} from "../../src/policies/DenySignaturePolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {KernelV4Harness} from "../utils/KernelV4Harness.sol";

interface IKernelV4Install {
    error InstallSignatureVerificationFailed();

    struct ValidationInfo {
        uint32 nonce;
        bool installed;
        address scopedExecutionHook;
        address signer;
        address[] policies;
    }

    function installModule(bool replayable, uint256 nonce, KernelInstall[] calldata packages, bytes calldata signature)
        external
        payable;
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
    function nonce(uint192 key) external view returns (uint256);
    function validationInfo(bytes21 validationId) external view returns (ValidationInfo memory);
}

/// @dev What an app would hold had Slice ID's root window signed its `InstallPackages`, Kernel's
///      approval of an install addressed to the account: the root's approval of Kernel's ERC-7739
///      envelope (`TypedDataSign`) of the message, the form the window signs every app message in
///      (`buildSliceIdKernelApplicationTypedData`). Only Kernel's `isValidSignature` opens that
///      envelope. Kernel's install approval (`installModule`, and enable mode alike) asks the root
///      validator about the raw install digest instead (`_verifyInstallSignatureRaw` in
///      zerodevapp/kernel c960b42), so the envelope installs nothing. The window refuses such a
///      message all the same (`getAppTypedDataRefusal` in apps/id/lib/rootCeremony.ts); the root's
///      own approval of the same install is the comparison.
contract AppMessageInstallTest is KernelV4Harness {
    bytes4 private constant ID = 0xa77ac401;
    uint256 private constant ROOT_KEY = 0xA11CE;
    /// @dev The key the app would add, as a permission that passes every operation.
    uint256 private constant APP_KEY = 0xBAD;
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    /// @dev `InstallPackages` and the type it references, sorted as EIP-712 encodes them under
    ///      `TypedDataSign`.
    bytes private constant CONTENTS_TYPE =
        "Install(uint256 moduleType,address module,bytes moduleData,bytes internalData)InstallPackages(uint256 nonce,Install[] packages)";

    WeightedValidator private rootValidator;
    DenySignaturePolicy private policy;
    WebAuthnSigner private webAuthnSigner;
    address private account;
    KernelInstall[] private installs;
    uint256 private installNonce;
    address private stranger = makeAddr("stranger");

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        policy = new DenySignaturePolicy();
        webAuthnSigner = new WebAuthnSigner();
        KernelInstall[] memory packages = new KernelInstall[](1);
        packages[0] = _rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY));
        account = kernelFactory.deploy(packages, 0);
        installs.push(_policyInstall(ID, address(policy), ""));
        installs.push(_signerInstall(ID, address(webAuthnSigner), _webAuthnInstallData(APP_KEY)));
        installNonce = _kernel().nonce(0);
    }

    function testTheWindowsSignatureOfAnAppsInstallInstallsNothing() public {
        bytes memory approval =
            _passkeyRootMessageSignature(address(rootValidator), account, _envelopeDigest(), ROOT_KEY);
        // The approval alone, and as an app presents it to `isValidSignature`.
        bytes[2] memory forms = [approval, bytes.concat(approval, _trailer())];
        for (uint256 i = 0; i < forms.length; i++) {
            vm.expectRevert(IKernelV4Install.InstallSignatureVerificationFailed.selector);
            vm.prank(stranger);
            _kernel().installModule(false, installNonce, installs, forms[i]);
        }
        assertFalse(_installed());
        // What the signature is: the account's ERC-1271 signature of the message, as a contract
        // that asks `isValidSignature` takes it.
        assertEq(
            _kernel().isValidSignature(_installDigest(account, installNonce, installs), _erc1271(approval)),
            ERC1271_MAGIC
        );
    }

    function testTheRootsOwnApprovalInstallsTheKey() public {
        vm.prank(stranger);
        _kernel()
            .installModule(
                false,
                installNonce,
                installs,
                _passkeyRootMessageSignature(
                    address(rootValidator), account, _installDigest(account, installNonce, installs), ROOT_KEY
                )
            );
        assertTrue(_installed());
    }

    /// @dev The hash the window has the passkey approve for the app's message: Kernel's
    ///      `TypedDataSign` of `InstallPackages`, under the message's own domain (the account's).
    function _envelopeDigest() private view returns (bytes32) {
        return _typedDataHash(
            _domainSeparator(account),
            keccak256(
                abi.encode(
                    keccak256(
                        abi.encodePacked(
                            "TypedDataSign(InstallPackages contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)",
                            CONTENTS_TYPE
                        )
                    ),
                    _contents(),
                    keccak256("Kernel"),
                    keccak256("0.4.0"),
                    block.chainid,
                    account,
                    bytes32(0)
                )
            )
        );
    }

    /// @dev `InstallPackages`'s struct hash.
    function _contents() private view returns (bytes32) {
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
        return keccak256(abi.encode(INSTALL_PACKAGES_TYPEHASH, installNonce, keccak256(abi.encodePacked(hashes))));
    }

    /// @dev ERC-7739's explicit trailer: the message's domain, its contents, then its types
    ///      followed by its name.
    function _trailer() private view returns (bytes memory) {
        bytes memory description = bytes.concat(CONTENTS_TYPE, "InstallPackages");
        return abi.encodePacked(_domainSeparator(account), _contents(), description, uint16(description.length));
    }

    /// @dev Through the root (type 0x00), with the trailer.
    function _erc1271(bytes memory approval) private view returns (bytes memory) {
        return bytes.concat(bytes1(0x00), approval, _trailer());
    }

    function _kernel() private view returns (IKernelV4Install) {
        return IKernelV4Install(account);
    }

    function _installed() private view returns (bool) {
        return _kernel().validationInfo(bytes21(abi.encodePacked(bytes1(0x02), ID))).installed;
    }
}
