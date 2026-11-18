// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LibString} from "solady/utils/LibString.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LibZip} from "solady/utils/LibZip.sol";
import {Erc6492BootstrapFactory, KernelInstall} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {DevicePolicy} from "../../src/policies/DevicePolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedValidator} from "../../src/validators/WeightedValidator.sol";
import {DelegationVerifier} from "../../src/verification/DelegationVerifier.sol";
import {IKernelV4Factory, KernelV4Harness} from "../utils/KernelV4Harness.sol";
import {ViemVerificationBytecode} from "../utils/ViemVerificationBytecode.sol";

interface IKernelV4SignIn {
    error InstallSignatureVerificationFailed();
    error InvalidNonce();
    error InvalidVid(bytes21 validationId);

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
    function setNonce(uint192 key, uint64 sequence) external payable;
    function uninstallModule(uint256 moduleType, address module, bytes calldata deInitData) external payable;
    function validationInfo(bytes21 validationId) external view returns (ValidationInfo memory);
}

interface IMulticall3Aggregate {
    struct Call3 {
        address target;
        bool allowFailure;
        bytes callData;
    }

    struct Result {
        bool success;
        bytes returnData;
    }

    function aggregate3(Call3[] calldata calls) external payable returns (Result[] memory);
}

/// @dev A device passkey that signs for the account where the account does not hold it: a
///      sign-in with no transaction. A sign-in is the account's ERC-1271 signature over a grant.
///      The device's own signature is wrapped as ERC-6492 allows, with a preparation call a
///      verifier runs in simulation before it asks the account: where the account has no code,
///      the call creates it; then it hands the account the root's approval of the device
///      (`installModule(true, nonce, packages, signature)`, which Kernel takes from any caller).
///      After it, the device's signature validates. Nothing is sent to the chain.
///
///      The verifiers are the ones Slice uses: the validator a viem client deploys in an
///      `eth_call` (`ViemVerificationBytecode`, each call undone here as an `eth_call` is), and
///      `DelegationVerifier`. Messages are in Kernel's nested `PersonalSign` form; a grant's
///      `TypedDataSign` form differs only in the hash the passkey signs.
///
///      `account` exists from `setUp`, created with its root passkey alone. `fresh` is the same
///      account at another index, with no code.
contract DeviceSignInProofTest is KernelV4Harness {
    bytes4 private constant DEVICE_ID = 0xde71ce02;
    bytes4 private constant OTHER_DEVICE_ID = 0xde71ce03;
    uint256 private constant ROOT_KEY = 0xA11CE;
    uint256 private constant NEW_ROOT_KEY = 0xB0B;
    uint256 private constant DEVICE_KEY = 0xDE71CE02;
    uint256 private constant OTHER_DEVICE_KEY = 0xDE71CE03;
    uint256 private constant INDEX = 1;
    address private constant MULTICALL3 = 0xcA11bde05977b3631167028862bE2a173976CA11;
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;
    bytes32 private constant ERC6492_SUFFIX = 0x6492649264926492649264926492649264926492649264926492649264926492;
    bytes32 private constant PERSONAL_SIGN_TYPEHASH = keccak256("PersonalSign(bytes prefixed)");
    bytes32 private constant ANY_CHAIN_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");
    /// @dev What a sign-in signs here: any 32 bytes stand for a grant's hash.
    bytes32 private constant GRANT = keccak256("a sign-in grant");

    struct Approval {
        uint256 nonce;
        KernelInstall[] installs;
        bytes signature;
    }

    WeightedValidator private rootValidator;
    DevicePolicy private devicePolicy;
    WebAuthnSigner private webAuthnSigner;
    DelegationVerifier private verifier;
    Erc6492BootstrapFactory private helper;
    KernelInstall[] private packages;
    address private account;
    address private fresh;
    address private stranger = makeAddr("stranger");

    function setUp() public {
        _deployKernelV4();
        rootValidator = new WeightedValidator();
        devicePolicy = new DevicePolicy();
        webAuthnSigner = new WebAuthnSigner();
        verifier = new DelegationVerifier();
        helper = new Erc6492BootstrapFactory();
        assertEq(helper.KERNEL_FACTORY(), address(kernelFactory));
        bytes memory multicall = ViemVerificationBytecode.MULTICALL3;
        address deployed;
        assembly ("memory-safe") {
            deployed := create(0, add(multicall, 0x20), mload(multicall))
        }
        vm.etch(MULTICALL3, deployed.code);

        packages.push(_rootInstall(address(rootValidator), _passkeyRootData(ROOT_KEY)));
        account = kernelFactory.deploy(packages, 0);
        fresh = _accountAddress(packages, INDEX);
        vm.deal(account, 1 ether);
    }

    // ==================== 1. A device's signature for the account ====================

    /// @dev Kernel validates an ERC-1271 signature of a device permission (WebAuthnSigner and
    ///      DevicePolicy) in the envelope the wallet SDK already builds for an installed device
    ///      (`signKernelPermissionMessage`): type 0x02, the permission id, then
    ///      `abi.encode(bytes[])` of an empty slot for the policy and the passkey's assertion over
    ///      Kernel's nested hash of the message. No other passkey signs through it.
    function testAnInstalledDeviceSignsForTheAccount() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        vm.prank(stranger);
        _kernel(account).installModule(true, approval.nonce, approval.installs, approval.signature);

        assertEq(
            _kernel(account).isValidSignature(GRANT, _deviceSignature(account, DEVICE_ID, DEVICE_KEY)), ERC1271_MAGIC
        );
        assertEq(
            _kernel(account).isValidSignature(GRANT, _deviceSignature(account, DEVICE_ID, OTHER_DEVICE_KEY)),
            ERC1271_INVALID
        );
        // The root's own signature, for comparison: type 0x00 and its assertion.
        assertEq(
            _kernel(account)
                .isValidSignature(
                    GRANT,
                    abi.encodePacked(
                        bytes1(0x00),
                        _passkeyRootMessageSignature(address(rootValidator), account, _nested(account, GRANT), ROOT_KEY)
                    )
                ),
            ERC1271_MAGIC
        );
        // Kernel takes the signature out of an ERC-6492 wrapper itself and ignores what is beside
        // it, so a wrapped proof still validates once the device is installed.
        assertEq(
            _kernel(account).isValidSignature(GRANT, _proof(account, DEVICE_ID, DEVICE_KEY, approval, account, hex"")),
            ERC1271_MAGIC
        );
    }

    /// @dev Where the account does not hold the device, its signature alone is no signature:
    ///      Kernel reverts with `InvalidVid` and the permission's validation id, rather than
    ///      answer that the signature is invalid. A verifier has to take a revert for "not valid
    ///      yet" and run the preparation.
    function testADeviceTheAccountDoesNotHoldSignsNothingAlone() public {
        bytes memory signature = _deviceSignature(account, DEVICE_ID, DEVICE_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                IKernelV4SignIn.InvalidVid.selector, bytes21(abi.encodePacked(bytes1(0x02), DEVICE_ID))
            )
        );
        _kernel(account).isValidSignature(GRANT, signature);
    }

    // ==================== 2. The preparation call ====================

    /// @dev One call does both, with no new contract: Multicall3's `aggregate3` of
    ///      KernelFactory's `deploy` and the account's `installModule`. Where the account has no
    ///      code it creates it and installs the device. Where the account exists, `deploy`
    ///      answers the address and changes nothing, and the device is installed all the same.
    function testThePreparationDeploysWhereNeededAndInstallsTheDevice() public {
        Approval memory approval = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        assertEq(fresh.code.length, 0);
        vm.prank(stranger);
        (bool created,) = MULTICALL3.call(_prepare(fresh, INDEX, approval));
        assertTrue(created);
        assertGt(fresh.code.length, 0);
        assertTrue(_installed(fresh, DEVICE_ID));

        Approval memory standing = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes32 codeHash = account.codehash;
        vm.prank(stranger);
        (bool prepared,) = MULTICALL3.call(_prepare(account, 0, standing));
        assertTrue(prepared);
        assertEq(account.codehash, codeHash);
        assertTrue(_installed(account, DEVICE_ID));

        // Once spent, the approval installs nothing again: the whole call reverts.
        vm.prank(stranger);
        (bool again,) = MULTICALL3.call(_prepare(account, 0, standing));
        assertFalse(again);
    }

    /// @dev Where the account exists, the account itself can be the preparation's target: the
    ///      approval alone, and a smaller proof.
    function testTheAccountItselfTakesTheApprovalWhereItExists() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory proof = _proof(account, DEVICE_ID, DEVICE_KEY, approval, account, _handIn(approval));
        assertTrue(_viemTakes(account, proof));
        assertTrue(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, approval, account, _handIn(approval)));
        assertFalse(_installed(account, DEVICE_ID));
    }

    // ==================== 3 and 4. The verifiers, in every state ====================

    /// @dev No code: the preparation creates the account and installs the device, and both
    ///      verifiers accept. Nothing stays on the chain.
    function testBothVerifiersAcceptWhereTheAccountHasNoCode() public {
        Approval memory approval = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _prepare(fresh, INDEX, approval);
        assertTrue(_viemTakes(fresh, _proof(fresh, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation)));
        assertTrue(_verifierTakes(fresh, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation));
        assertEq(fresh.code.length, 0);
    }

    /// @dev Code, device not installed: the account first reverts (`InvalidVid`), and each
    ///      verifier then runs the preparation and asks again (the reference validator's retry
    ///      "assuming the prefix is a prepare call", which it also makes after a revert;
    ///      `DelegationVerifier`'s factory call, which counts a revert as invalid).
    function testBothVerifiersAcceptWhereTheAccountExistsWithoutTheDevice() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _prepare(account, 0, approval);
        assertTrue(_viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation)));
        assertTrue(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation));
        assertFalse(_installed(account, DEVICE_ID));
        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), approval.nonce);
    }

    /// @dev Device installed, its approval spent: the preparation would revert, and neither
    ///      verifier runs it, because the account already accepts the signature. The same proof
    ///      keeps verifying after the device installed itself for real.
    function testBothVerifiersAcceptOnceTheDeviceIsInstalled() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _prepare(account, 0, approval);
        vm.prank(stranger);
        _kernel(account).installModule(true, approval.nonce, approval.installs, approval.signature);
        (bool again,) = MULTICALL3.call(preparation);
        assertFalse(again);

        assertTrue(_viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation)));
        assertTrue(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation));
    }

    /// @dev Only the approved passkey signs through its approval: another passkey's assertion in
    ///      the same proof, or the same proof for another message, is refused.
    function testOnlyTheApprovedPasskeySignsThroughItsApproval() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _prepare(account, 0, approval);
        assertFalse(
            _viemTakes(account, _proof(account, DEVICE_ID, OTHER_DEVICE_KEY, approval, MULTICALL3, preparation))
        );
        assertFalse(_verifierTakes(account, DEVICE_ID, OTHER_DEVICE_KEY, approval, MULTICALL3, preparation));
        assertFalse(
            _viemTakesHash(
                account,
                keccak256("another grant"),
                _proof(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation)
            )
        );
    }

    /// @dev An approval another passkey than the chain's root signed installs nothing, so the
    ///      proof fails: here a passkey that never was the root, then the old root after the
    ///      account's root was replaced.
    function testAnApprovalOfAnotherRootIsRefused() public {
        Approval memory forged = _approve(account, NEW_ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory forgedPreparation = _prepare(account, 0, forged);
        assertFalse(_viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, forged, MULTICALL3, forgedPreparation)));
        assertFalse(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, forged, MULTICALL3, forgedPreparation));

        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _prepare(account, 0, approval);
        _submit(_rootCall(account, ROOT_KEY, _rootReplacement(NEW_ROOT_KEY)));
        assertFalse(_viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation)));
        assertFalse(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation));
    }

    /// @dev A burned approval fails where it was burned. Where the account has no code, nothing
    ///      was burned and the same proof still verifies: what a removal cannot end on chain.
    function testABurnedApprovalIsRefusedWhereItWasBurned() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _prepare(account, 0, approval);
        _submit(
            _rootCall(
                account,
                ROOT_KEY,
                _single(account, 0, abi.encodeCall(IKernelV4SignIn.setNonce, (_approvalKey(DEVICE_ID), 1)))
            )
        );
        assertFalse(_viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation)));
        assertFalse(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation));

        Approval memory elsewhere = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory freshPreparation = _prepare(fresh, INDEX, elsewhere);
        assertTrue(_viemTakes(fresh, _proof(fresh, DEVICE_ID, DEVICE_KEY, elsewhere, MULTICALL3, freshPreparation)));
        assertTrue(_verifierTakes(fresh, DEVICE_ID, DEVICE_KEY, elsewhere, MULTICALL3, freshPreparation));
    }

    /// @dev A device installed and then removed: its approval is spent and the account no longer
    ///      holds it, so its proof fails there.
    function testARemovedDevicesProofIsRefusedWhereItWasInstalled() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _prepare(account, 0, approval);
        vm.prank(stranger);
        _kernel(account).installModule(true, approval.nonce, approval.installs, approval.signature);
        for (uint256 i = 0; i < approval.installs.length; i++) {
            vm.prank(account);
            _kernel(account)
                .uninstallModule(
                    approval.installs[i].moduleType,
                    approval.installs[i].module,
                    abi.encode(approval.installs[i].moduleData, approval.installs[i].internalData)
                );
        }
        assertFalse(_installed(account, DEVICE_ID));
        assertFalse(_viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation)));
        assertFalse(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, preparation));
    }

    /// @dev A proof's preparation runs whatever it names. One that installs another device than
    ///      the one that signs proves nothing for the signer.
    function testAPreparationForAnotherDeviceProvesNothing() public {
        Approval memory other = _approve(account, ROOT_KEY, OTHER_DEVICE_ID, OTHER_DEVICE_KEY);
        bytes memory preparation = _prepare(account, 0, other);
        assertFalse(_viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, other, MULTICALL3, preparation)));
        assertFalse(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, other, MULTICALL3, preparation));
    }

    // ==================== Through Slice's helper ====================

    /// @dev The same proofs with the preparation compressed through `Erc6492BootstrapFactory`
    ///      (`deployAndCall`: create the account where it has no code, then hand it the
    ///      approval), in every state both verifiers were asked about above. The helper adds no
    ///      power: what it calls, any caller could.
    function testBothVerifiersAcceptThroughTheHelperInEveryState() public {
        // No code.
        Approval memory approval = _approve(fresh, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _compressed(INDEX, approval);
        assertTrue(_viemTakes(fresh, _proof(fresh, DEVICE_ID, DEVICE_KEY, approval, address(helper), preparation)));
        assertTrue(_verifierTakes(fresh, DEVICE_ID, DEVICE_KEY, approval, address(helper), preparation));
        assertEq(fresh.code.length, 0);

        // Code, device not installed: the creation changes nothing, the approval is handed in.
        Approval memory standing = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory standingPreparation = _compressed(0, standing);
        bytes memory proof = _proof(account, DEVICE_ID, DEVICE_KEY, standing, address(helper), standingPreparation);
        assertTrue(_viemTakes(account, proof));
        assertTrue(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, standing, address(helper), standingPreparation));
        assertFalse(_installed(account, DEVICE_ID));

        // Another passkey's assertion in the same proof.
        assertFalse(
            _viemTakes(
                account, _proof(account, DEVICE_ID, OTHER_DEVICE_KEY, standing, address(helper), standingPreparation)
            )
        );

        // Device installed, approval spent: the preparation would revert, and is not run.
        vm.prank(stranger);
        _kernel(account).installModule(true, standing.nonce, standing.installs, standing.signature);
        (bool again,) = address(helper).call(standingPreparation);
        assertFalse(again);
        assertTrue(_viemTakes(account, proof));
        assertTrue(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, standing, address(helper), standingPreparation));
    }

    /// @dev Through the helper too, an approval of another root, a burned one, and a removed
    ///      device's are refused.
    function testBothVerifiersRefuseThroughTheHelperWhatTheyRefuseWithout() public {
        Approval memory forged = _approve(account, NEW_ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory forgedPreparation = _compressed(0, forged);
        assertFalse(
            _viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, forged, address(helper), forgedPreparation))
        );
        assertFalse(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, forged, address(helper), forgedPreparation));

        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        bytes memory preparation = _compressed(0, approval);
        vm.prank(account);
        _kernel(account).setNonce(_approvalKey(DEVICE_ID), 1);
        assertFalse(_viemTakes(account, _proof(account, DEVICE_ID, DEVICE_KEY, approval, address(helper), preparation)));
        assertFalse(_verifierTakes(account, DEVICE_ID, DEVICE_KEY, approval, address(helper), preparation));
    }

    /// @dev The helper's call is a stranger's call: the account takes the approval from it, as
    ///      from anyone, and nothing else. A call only the account may make reverts through it.
    function testTheHelperCarriesNoAuthority() public {
        bytes memory burn = abi.encodeCall(IKernelV4SignIn.setNonce, (_approvalKey(DEVICE_ID), 1));
        (bool ran,) = address(helper).call(abi.encodeCall(helper.deployAndCall, (packages, 0, burn)));
        assertFalse(ran);
        assertEq(_kernel(account).nonce(_approvalKey(DEVICE_ID)), uint256(_approvalKey(DEVICE_ID)) << 64);
        // The creation it names decides the account it calls: it cannot be pointed elsewhere.
        assertEq(helper.deployAndCall(packages, 0, ""), account);
    }

    /// @dev The proof's size here, with the harness's short assertions: the wallet SDK's real
    ///      ones are measured in its own tests.
    function testSizeOfTheProof() public {
        Approval memory approval = _approve(account, ROOT_KEY, DEVICE_ID, DEVICE_KEY);
        emit log_named_uint("device signature alone", _deviceSignature(account, DEVICE_ID, DEVICE_KEY).length);
        emit log_named_uint(
            "proof, account exists (approval to the account)",
            _proof(account, DEVICE_ID, DEVICE_KEY, approval, account, _handIn(approval)).length
        );
        emit log_named_uint(
            "proof, through the helper (compressed creation and approval)",
            _proof(fresh, DEVICE_ID, DEVICE_KEY, approval, address(helper), _compressed(INDEX, approval)).length
        );
        emit log_named_uint(
            "proof, no code (Multicall3: deploy and approval)",
            _proof(fresh, DEVICE_ID, DEVICE_KEY, approval, MULTICALL3, _prepare(fresh, INDEX, approval)).length
        );
    }

    // ==================== The wallet SDK's encoding ====================

    /// @dev What `@slicekit/wallet` builds as one device's sign-in proof
    ///      (`buildSliceWalletDeviceSignInProof`), in both its layouts, as the helpers below
    ///      build what the verifiers take in this suite: the same literals are asserted in the
    ///      SDK's `deviceSignInProof.test.ts`. The account is the one KernelFactory creates at
    ///      index 0 from a root passkey with key coordinates 3 and 4, alone in WeightedValidator
    ///      under the creation salt (zero). The device (permission id 0xf2fd7058, key coordinates
    ///      1 and 2), the root's packed approval and the device's assertion are placeholders; the
    ///      modules and the helper are at the addresses Slice's manifest pins.
    function testTheWalletSdksSignInProofEncodingIsTheOneTheVerifiersTake() public view {
        address owner = 0xff38d5274Bf98d8D8ec795030d996AA1cAa1Ad2A;
        bytes4 id = 0xf2fd7058;
        string memory manifest = vm.readFile("deployments/addresses.json");
        address[] memory owners = new address[](1);
        uint24[] memory weights = new uint24[](1);
        owners[0] = address(uint160(uint256(keccak256(abi.encode(uint256(3), uint256(4))))));
        weights[0] = 1;
        KernelInstall[] memory creation = new KernelInstall[](1);
        creation[0] = _rootInstall(
            vm.parseJsonAddress(manifest, ".contracts.weightedValidator.address"),
            abi.encode(owners, weights, uint24(1), bytes32(0))
        );
        // The SDK derives the account's address as KernelFactory does.
        assertEq(_accountAddress(creation, 0), owner);

        Approval memory approval;
        approval.nonce = uint256(_approvalKey(id)) << 64;
        approval.installs = new KernelInstall[](2);
        approval.installs[0] = _policyInstall(id, vm.parseJsonAddress(manifest, ".contracts.devicePolicy.address"), "");
        approval.installs[1] = _signerInstall(
            id,
            vm.parseJsonAddress(manifest, ".contracts.webAuthnSigner.address"),
            abi.encode(
                uint256(1), uint256(2), bytes32(0x1111111111111111111111111111111111111111111111111111111111111111)
            )
        );
        approval.signature = _placeholderApproval(0xaa, 5, 6);
        bytes memory signature =
            abi.encodePacked(bytes1(0x02), id, _permissionSignature(1, _placeholderAssertion(0xbb, "grant", 7, 8)));

        // Through the helper: the creation and the hand-in, compressed.
        bytes memory throughHelper = _wrap(
            vm.parseJsonAddress(manifest, ".contracts.erc6492BootstrapFactory.address"),
            _compressedFor(creation, 0, approval),
            signature
        );
        assertEq(throughHelper.length, 1216);
        assertEq(keccak256(throughHelper), 0xac303023cb823807fbe210f213baba9be2508d31301b6f8c36b1bb373b148d79);

        // To the account itself: the hand-in alone.
        bytes memory toTheAccount = _wrap(owner, _handIn(approval), signature);
        assertEq(toTheAccount.length, 1920);
        assertEq(keccak256(toTheAccount), 0x7c2a2eb35a1db029146380f49c9f63d0cf5f6ebd3d85f49856258a7be8d8eadc);
    }

    /// @dev The root passkey's (key coordinates 3 and 4) approval in the weighted modules' packed
    ///      passkey form, signed by no one: its compressed key, r and s, 37 bytes of authenticator
    ///      data and the client data after the challenge.
    function _placeholderApproval(bytes1 fill, uint256 r, uint256 s) private pure returns (bytes memory) {
        bytes memory authenticatorData = new bytes(37);
        for (uint256 i = 0; i < authenticatorData.length; i++) {
            authenticatorData[i] = fill;
        }
        bytes memory tail = bytes(',"origin":"https://id.slice.so","crossOrigin":false}');
        return abi.encodePacked(
            uint8(1),
            uint8(2),
            uint256(3),
            r,
            s,
            uint16(authenticatorData.length),
            authenticatorData,
            uint16(tail.length),
            tail
        );
    }

    /// @dev Bytes in the WebAuthn modules' assertion encoding, signed by no one.
    function _placeholderAssertion(bytes1 fill, string memory challenge, uint256 r, uint256 s)
        private
        pure
        returns (bytes memory)
    {
        bytes memory authenticatorData = new bytes(37);
        for (uint256 i = 0; i < authenticatorData.length; i++) {
            authenticatorData[i] = fill;
        }
        return abi.encode(
            authenticatorData,
            string.concat(
                '{"type":"webauthn.get","challenge":"',
                challenge,
                '","origin":"https://id.slice.so","crossOrigin":false}'
            ),
            uint256(1),
            r,
            s,
            false
        );
    }

    // ==================== The proof ====================

    /// @dev Kernel's nested `PersonalSign` hash of `hash` for `owner`: what the passkey signs.
    function _nested(address owner, bytes32 hash) private view returns (bytes32) {
        return _typedDataHash(_domainSeparator(owner), keccak256(abi.encode(PERSONAL_SIGN_TYPEHASH, hash)));
    }

    function _deviceSignatureOver(address owner, bytes4 id, uint256 key, bytes32 hash)
        private
        view
        returns (bytes memory)
    {
        return
            abi.encodePacked(bytes1(0x02), id, _permissionSignature(1, _webAuthnSignature(key, _nested(owner, hash))));
    }

    function _deviceSignature(address owner, bytes4 id, uint256 key) private view returns (bytes memory) {
        return _deviceSignatureOver(owner, id, key, GRANT);
    }

    /// @dev The approval, handed to the account.
    function _handIn(Approval memory approval) private pure returns (bytes memory) {
        return
            abi.encodeCall(IKernelV4SignIn.installModule, (true, approval.nonce, approval.installs, approval.signature));
    }

    /// @dev Multicall3: create the account (it may exist), then hand it the approval (it must
    ///      take it).
    function _prepare(address owner, uint256 index, Approval memory approval) private view returns (bytes memory) {
        IMulticall3Aggregate.Call3[] memory calls = new IMulticall3Aggregate.Call3[](2);
        calls[0] = IMulticall3Aggregate.Call3({
            target: address(kernelFactory),
            allowFailure: true,
            callData: abi.encodeCall(IKernelV4Factory.deploy, (packages, index))
        });
        calls[1] = IMulticall3Aggregate.Call3({target: owner, allowFailure: false, callData: _handIn(approval)});
        return abi.encodeCall(IMulticall3Aggregate.aggregate3, (calls));
    }

    /// @dev ERC-6492: `abi.encode(target, preparation, signature) ++ magic`.
    function _wrap(address target, bytes memory preparation, bytes memory signature)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(abi.encode(target, preparation, signature), ERC6492_SUFFIX);
    }

    function _proof(address owner, bytes4 id, uint256 key, Approval memory, address target, bytes memory preparation)
        private
        view
        returns (bytes memory)
    {
        return _wrap(target, preparation, _deviceSignature(owner, id, key));
    }

    /// @dev The helper's preparation, compressed as the wallet SDK compresses it (Solady's
    ///      `LibZip.cdCompress`): the account's creation and the approval's hand-in.
    function _compressed(uint256 index, Approval memory approval) private view returns (bytes memory) {
        return _compressedFor(packages, index, approval);
    }

    function _compressedFor(KernelInstall[] memory creation, uint256 index, Approval memory approval)
        private
        view
        returns (bytes memory)
    {
        return LibZip.cdCompress(abi.encodeCall(helper.deployAndCall, (creation, index, _handIn(approval))));
    }

    // ==================== The verifiers ====================

    /// @dev What a viem client's `verifyHash` answers: its validator, created with the signer,
    ///      the hash and the signature, answers one byte; a revert is "not valid". The state is
    ///      put back, as after an `eth_call`.
    function _viemTakesHash(address signer, bytes32 hash, bytes memory signature) private returns (bool valid) {
        uint256 before = vm.snapshotState();
        bytes memory initCode =
            bytes.concat(ViemVerificationBytecode.ERC6492_SIGNATURE_VALIDATOR, abi.encode(signer, hash, signature));
        address answer;
        assembly ("memory-safe") {
            answer := create(0, add(initCode, 0x20), mload(initCode))
        }
        valid = answer != address(0) && answer.code.length == 1 && answer.code[0] == 0x01;
        vm.revertToState(before);
    }

    function _viemTakes(address signer, bytes memory signature) private returns (bool) {
        return _viemTakesHash(signer, GRANT, signature);
    }

    /// @dev `DelegationVerifier` with a grant the account issues: the device signs the grant's
    ///      hash, in the same proof.
    function _verifierTakes(
        address owner,
        bytes4 id,
        uint256 key,
        Approval memory,
        address target,
        bytes memory preparation
    ) private returns (bool valid) {
        DelegationVerifier.Delegation memory grant;
        grant.issuer = string.concat("eip155:", LibString.toString(block.chainid), ":", LibString.toHexString(owner));
        grant.delegate = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:device";
        grant.id = keccak256("grant");
        grant.validUntil = type(uint64).max;
        grant.delegateProfile = "ecdsa-p256-sha256";
        bytes memory signature =
            _wrap(target, preparation, _deviceSignatureOver(owner, id, key, verifier.hashGrant(grant)));
        bool installed = _installed(owner, id);
        uint256 codeSize = owner.code.length;
        valid = verifier.verifyEthereumGrant(grant, owner, signature, false);
        // The verifier's own simulation leaves nothing behind, in a transaction too.
        assertEq(_installed(owner, id), installed);
        assertEq(owner.code.length, codeSize);
    }

    // ==================== The account ====================

    function _device(bytes4 id, uint256 key) private view returns (KernelInstall[] memory installs) {
        installs = new KernelInstall[](2);
        installs[0] = _policyInstall(id, address(devicePolicy), "");
        installs[1] = _signerInstall(id, address(webAuthnSigner), _webAuthnInstallData(key));
    }

    /// @dev The device's own install-nonce key (`getSliceWalletDeviceInstallNonceKey`).
    function _approvalKey(bytes4 id) private pure returns (uint192) {
        return uint192(1) << 184 | uint192(uint32(id)) << 152;
    }

    /// @dev The root's approval of a device for every chain, at the first nonce of its key.
    function _approve(address owner, uint256 rootKey, bytes4 id, uint256 deviceKey)
        private
        view
        returns (Approval memory approval)
    {
        approval.nonce = uint256(_approvalKey(id)) << 64;
        approval.installs = _device(id, deviceKey);
        bytes32[] memory hashes = new bytes32[](approval.installs.length);
        for (uint256 i = 0; i < hashes.length; i++) {
            hashes[i] = keccak256(
                abi.encode(
                    INSTALL_TYPEHASH,
                    approval.installs[i].moduleType,
                    approval.installs[i].module,
                    keccak256(approval.installs[i].moduleData),
                    keccak256(approval.installs[i].internalData)
                )
            );
        }
        approval.signature = _passkeyRootMessageSignature(
            address(rootValidator),
            owner,
            _typedDataHash(
                keccak256(abi.encode(ANY_CHAIN_DOMAIN_TYPEHASH, keccak256("Kernel"), keccak256("0.4.0"), owner)),
                keccak256(abi.encode(INSTALL_PACKAGES_TYPEHASH, approval.nonce, keccak256(abi.encodePacked(hashes))))
            ),
            rootKey
        );
    }

    function _rootCall(address sender, uint256 rootKey, bytes memory callData)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(sender, ENTRY_POINT.getNonce(sender, 0), "", callData);
        op.signature = _passkeyRootSignature(address(rootValidator), op, rootKey);
    }

    function _rootReplacement(uint256 key) private view returns (bytes memory) {
        address[] memory targets = new address[](2);
        bytes[] memory data = new bytes[](2);
        (targets[0], targets[1]) = (address(rootValidator), address(rootValidator));
        data[0] = abi.encodeCall(WeightedValidator.onUninstall, (""));
        data[1] = abi.encodeCall(WeightedValidator.onInstall, (_passkeyRootData(key)));
        return _batch(targets, data);
    }

    function _kernel(address owner) private pure returns (IKernelV4SignIn) {
        return IKernelV4SignIn(owner);
    }

    function _installed(address owner, bytes4 id) private view returns (bool) {
        if (owner.code.length == 0) return false;
        return _kernel(owner).validationInfo(bytes21(abi.encodePacked(bytes1(0x02), id))).installed;
    }
}
