// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {SliceWebAuthn} from "src/utils/SliceWebAuthn.sol";
import {SliceWebAuthnValidator} from "src/validators/SliceWebAuthnValidator.sol";

/**
 * @title SliceWebAuthnDevelopmentValidator
 * @notice Non-production Slice root validator for staging and local ID origins.
 * @dev This contract deliberately excludes the production Slice ID origin and
 * must never be installed by a production deployment. Local Anvil seeding
 * places its runtime code at the production validator's canonical address so
 * the rest of the account recipe remains identical during development.
 */
contract SliceWebAuthnDevelopmentValidator is SliceWebAuthnValidator {
    bytes32 private constant STAGING_RP_ID_HASH = 0x1101d3a1915cb48b0f41c65e8d06f9990f2fd2318cf332d785b1e23cd85eb58f;
    bytes32 private constant LOCALHOST_RP_ID_HASH = 0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763;
    bytes32 private constant LOOPBACK_IPV4_RP_ID_HASH =
        0x12ca17b49af2289436f303e0166030a21e525d266e209267433801a8fd4071a0;

    bytes private constant STAGING_ORIGIN = "https://staging-id.slice.so";
    bytes private constant LOCALHOST_ORIGIN = "http://localhost";
    bytes private constant LOOPBACK_IPV4_ORIGIN = "http://127.0.0.1";

    /// @inheritdoc SliceWebAuthnValidator
    function _originPolicies() internal pure override returns (SliceWebAuthn.OriginPolicy[] memory policies) {
        policies = new SliceWebAuthn.OriginPolicy[](3);
        policies[0] =
            SliceWebAuthn.OriginPolicy({origin: STAGING_ORIGIN, rpIdHash: STAGING_RP_ID_HASH, allowPort: false});
        policies[1] =
            SliceWebAuthn.OriginPolicy({origin: LOCALHOST_ORIGIN, rpIdHash: LOCALHOST_RP_ID_HASH, allowPort: true});
        policies[2] = SliceWebAuthn.OriginPolicy({
            origin: LOOPBACK_IPV4_ORIGIN, rpIdHash: LOOPBACK_IPV4_RP_ID_HASH, allowPort: true
        });
    }
}
