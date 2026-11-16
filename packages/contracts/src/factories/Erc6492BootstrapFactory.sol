// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LibZip} from "solady/utils/LibZip.sol";

struct KernelInstall {
    uint256 moduleType;
    address module;
    bytes moduleData;
    bytes internalData;
}

interface IKernelFactoryDeploy {
    function deploy(KernelInstall[] calldata packages, uint256 nonce) external payable returns (address account);
}

/// @title Erc6492BootstrapFactory
/// @author jacopo.eth
/// @notice Expands a compressed ERC-6492 preparation for a Kernel v4 account:
/// its creation, or its creation followed by one call to it.
/// @dev Stateless and verification-only: no storage, no owner, nothing to
/// upgrade. It does nothing a caller could not do with plain calls, and its
/// own calls carry no authority: no account gives this address any power.
/// ERC-4337 deployment goes through Slice's staked Staker; verification calls
/// KernelFactory directly, which needs no stake or approval on the verifying
/// chain and derives the same account.
contract Erc6492BootstrapFactory {
    address public constant KERNEL_FACTORY = 0x3D6D678742e276b6388fD06c1B8Ecd19e2d64C2d;

    /// @notice Creates the account where it has no code, then makes one call to it.
    /// @dev For a preparation that must do more than deploy: a device passkey's
    /// signature validates only once the account was handed the root's approval
    /// of it (Kernel's `installModule` with a signature, which checks no
    /// caller). KernelFactory answers an existing account's address and changes
    /// nothing. A failed call reverts with the account's own error, so a
    /// verifier's simulation fails as the plain calls would.
    function deployAndCall(KernelInstall[] calldata packages, uint256 nonce, bytes calldata data)
        external
        returns (address account)
    {
        account = IKernelFactoryDeploy(KERNEL_FACTORY).deploy(packages, nonce);
        (bool success, bytes memory result) = account.call(data);
        if (!success) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
    }

    /// @notice Mirrors and forwards the canonical Kernel v4 deployment call.
    /// @dev Unnamed arguments preserve KernelFactory's selector without decoding
    /// or re-encoding its calldata after LibZip expands it.
    function deploy(KernelInstall[] calldata, uint256) external payable returns (address account) {
        (bool success, bytes memory result) = KERNEL_FACTORY.call{value: msg.value}(msg.data);
        if (!success) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
        account = abi.decode(result, (address));
    }

    /// @dev Solady compression negates the first four bytes, so compressed calls
    /// enter here, decompress, and delegate back into deploy(Install[],uint256).
    fallback() external payable {
        LibZip.cdFallback();
    }

    receive() external payable {}
}
