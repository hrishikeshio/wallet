// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";

/// @dev Each exact copy under src/ is its provenance header followed by the
/// upstream file, unchanged. The pins are the SHA-256 of the upstream files,
/// which anyone can reproduce:
///
///   curl -sL https://raw.githubusercontent.com/<repository>/<commit>/<path> | shasum -a 256
contract UpstreamSourcesTest is Test {
    string private constant KERNEL_COMMIT = "c960b42d2ed4adb0d5328f6e762962debdf8e57a";
    string private constant ACCOUNT_ABSTRACTION_COMMIT = "86fcd84cf7263fe384d61d078ee747b16e69a496";

    function testKernelFilesAreUnchanged() public view {
        _assertKernelFile("src/Staker.sol", 0x3c25c7b57ce9d54ce06da2e76e7be4bfd02e4e4ae0d95a846d1cfe53eaf80774);
        _assertKernelFile("src/types/Constants.sol", 0xd5f6721fa5a06b549370c7bad6fdf9681f0065d15251f9461b7e4ff11cf0a589);
        _assertKernelFile("src/types/Types.sol", 0x0fda8a90b37c0e6ec3304eea1f3ae6f27df6a33c4d6ef16ebfbe947402005f7b);
        _assertKernelFile("src/types/Error.sol", 0x960bc19b6d667b854446c365bdf88460a47e4bac13e155e69ef37fb29837dd89);
        _assertKernelFile("src/types/Events.sol", 0xfa0c0baacc5e7ade52cf662b44dbe71d9c0ed13f5db528b8242e365f9852f421);
        _assertKernelFile(
            "src/interfaces/IERC7579Modules.sol", 0xf67c12ec4a940b2b280bad90b4253231d6e4f64a14f5daecad948632abb1f8d0
        );
    }

    function testAccountAbstractionFilesAreUnchanged() public view {
        _assertAccountAbstractionFile(
            "IEntryPoint.sol", 0x2c16a292138cd8e9e8c1cc845bdf23ca117e3f1f34092340ef2bf92969a7b550
        );
        _assertAccountAbstractionFile(
            "IStakeManager.sol", 0x0543d1407b61cf2a304d4f76ed57a30e1036dbd9981c27885847f6d0be898804
        );
        _assertAccountAbstractionFile(
            "IAggregator.sol", 0xf2986a91e9b3c694241af5803d6657c985af962620a0646e4fdaea95ddc4d35e
        );
        _assertAccountAbstractionFile(
            "INonceManager.sol", 0x46717d66cbde8176989a4a320f6d8a937fddae42abc772a8e22abe22c62f57b5
        );
        _assertAccountAbstractionFile(
            "ISenderCreator.sol", 0xa1448e8754f7a1e9f2fd97cba36a951b55c6ab422164250913904bd587c905a2
        );
        _assertAccountAbstractionFile(
            "PackedUserOperation.sol", 0x1383f58064023ed6806e4a6cb056f276d7507763de616d4c78f5747cbcd24528
        );
    }

    /// @dev Kernel files keep their upstream paths, so the relative imports
    /// between them resolve unchanged.
    function _assertKernelFile(string memory path, bytes32 upstreamSha256) private view {
        _assertVendored(
            path,
            string.concat(
                "// Vendored from zerodevapp/kernel at commit\n// ",
                KERNEL_COMMIT,
                ":\n// https://github.com/zerodevapp/kernel/blob/",
                KERNEL_COMMIT,
                "/",
                path,
                "\n// No source modifications below this header.\n\n"
            ),
            upstreamSha256
        );
    }

    /// @dev The ERC-4337 interfaces Kernel's commit selects, under
    /// src/account-abstraction/interfaces/ (remapped as `account-abstraction/`).
    function _assertAccountAbstractionFile(string memory name, bytes32 upstreamSha256) private view {
        _assertVendored(
            string.concat("src/account-abstraction/interfaces/", name),
            string.concat(
                "// Vendored from the eth-infinitism/account-abstraction dependency pinned by\n// zerodevapp/kernel commit ",
                KERNEL_COMMIT,
                ":\n// https://github.com/eth-infinitism/account-abstraction/blob/",
                ACCOUNT_ABSTRACTION_COMMIT,
                "/contracts/interfaces/",
                name,
                "\n// No source modifications below this header.\n\n"
            ),
            upstreamSha256
        );
    }

    function _assertVendored(string memory path, string memory header, bytes32 upstreamSha256) private view {
        bytes memory source = vm.readFileBinary(path);
        bytes memory expectedHeader = bytes(header);
        assertGt(source.length, expectedHeader.length, path);
        bytes memory actualHeader = new bytes(expectedHeader.length);
        bytes memory upstream = new bytes(source.length - expectedHeader.length);
        for (uint256 i = 0; i < source.length; i++) {
            if (i < actualHeader.length) actualHeader[i] = source[i];
            else upstream[i - actualHeader.length] = source[i];
        }
        assertEq(string(actualHeader), header, path);
        assertEq(sha256(upstream), upstreamSha256, path);
    }
}
