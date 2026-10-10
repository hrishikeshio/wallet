// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Erc6492BootstrapFactory} from "../../src/factories/Erc6492BootstrapFactory.sol";
import {SudoPolicy} from "../../src/kernel-7579-plugins/src/policies/SudoPolicy.sol";
import {WebAuthnSigner} from "../../src/kernel-7579-plugins/src/signers/WebAuthnSigner.sol";
import {WeightedECDSASigner} from "../../src/kernel-7579-plugins/src/signers/WeightedECDSASigner.sol";
import {WebAuthnValidator} from "../../src/kernel-7579-plugins/src/validators/WebAuthnValidator.sol";
import {CallPolicy} from "../../src/kernel-7579-plugins-v3/policies/call-policy/src/CallPolicy.sol";
import {RateLimitPolicy} from "../../src/kernel-7579-plugins-v3/policies/ratelimit/src/RateLimitPolicy.sol";
import {SignaturePolicy} from "../../src/kernel-7579-plugins-v3/policies/signature-caller/src/SignaturePolicy.sol";
import {TimestampPolicy} from "../../src/kernel-7579-plugins-v3/policies/timestamp/src/TimestampPolicy.sol";
import {SlicerRegistryPolicy} from "../../src/policies/SlicerRegistryPolicy.sol";
import {TimelockPolicy} from "../../src/policies/TimelockPolicy.sol";
import {AccountChangeLog} from "../../src/registries/AccountChangeLog.sol";
import {AuthorizationRevocationRegistry} from "../../src/registries/AuthorizationRevocationRegistry.sol";
import {WeightedP256Signer} from "../../src/signers/WeightedP256Signer.sol";

/// @dev Every contract Slice builds from this project's source sits in `deployments/addresses.json`
///      at the CREATE2 address its compiled init code and salt give under the canonical deployer,
///      the address DeploySliceWalletContracts and the local seed deploy it to.
contract ManifestAddressesTest is Test {
    string private deployments;

    function setUp() public {
        deployments = vm.readFile("deployments/addresses.json");
    }

    function testSliceModulesSitAtTheirManifestAddresses() public view {
        _assertManifest(
            "authorizationRevocationRegistry",
            "slice.kernel.authorization-revocation-registry.v1",
            type(AuthorizationRevocationRegistry).creationCode
        );
        _assertManifest(
            "slicerRegistryPolicy", "slice.kernel.slicer-registry-policy.v1", type(SlicerRegistryPolicy).creationCode
        );
        _assertManifest("timelockPolicy", "slice.kernel.timelock-policy.v1", type(TimelockPolicy).creationCode);
        _assertManifest(
            "weightedP256Signer", "slice.kernel.weighted-p256-signer.v1", type(WeightedP256Signer).creationCode
        );
        _assertManifest(
            "erc6492BootstrapFactory",
            "slice.kernel.erc6492-bootstrap-factory.v1",
            type(Erc6492BootstrapFactory).creationCode
        );
        _assertManifest("accountChangeLog", "slice.kernel.account-change-log.v1", type(AccountChangeLog).creationCode);
    }

    function testVendoredZeroDevModulesSitAtTheirManifestAddresses() public view {
        _assertManifest(
            "weightedEcdsaSigner", "slice.kernel.weighted-ecdsa-signer.v1", type(WeightedECDSASigner).creationCode
        );
        _assertManifest(
            "webAuthnRootValidator", "slice.kernel.webauthn-validator.v1", type(WebAuthnValidator).creationCode
        );
        _assertManifest("webAuthnSigner", "slice.kernel.webauthn-signer.v1", type(WebAuthnSigner).creationCode);
        _assertManifest("sudoPolicy", "slice.kernel.sudo-policy.v1", type(SudoPolicy).creationCode);
        _assertManifest("callPolicy", "slice.kernel.call-policy.v1", type(CallPolicy).creationCode);
        _assertManifest("timestampPolicy", "slice.kernel.timestamp-policy.v1", type(TimestampPolicy).creationCode);
        _assertManifest("rateLimitPolicy", "slice.kernel.rate-limit-policy.v1", type(RateLimitPolicy).creationCode);
        _assertManifest(
            "signatureCallerPolicy", "slice.kernel.signature-caller-policy.v1", type(SignaturePolicy).creationCode
        );
    }

    function _assertManifest(string memory key, string memory saltLabel, bytes memory initCode) private view {
        address expected = vm.computeCreate2Address(keccak256(bytes(saltLabel)), keccak256(initCode));
        assertEq(vm.parseJsonAddress(deployments, string.concat(".contracts.", key, ".address")), expected, key);
    }
}
