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
    /// @dev zerodevapp/kernel-7579-plugins PR #61 (feat/batch2): the Trail of Bits
    /// remediation snapshot of the plugin modules.
    string private constant KERNEL_7579_PLUGINS_COMMIT = "a868ce8b83ec7022bed7e959453a17a12b2d4c4d";
    /// @dev A kernel-7579-plugins master commit carrying the per-module projects that ZeroDev's
    /// CallPolicy (v0.0.4), RateLimitPolicy and TimestampPolicy come from. Upstream did not change
    /// the three files again before removing those projects (88a4d4c3), and has published no
    /// later source of CallPolicy or TimestampPolicy.
    string private constant KERNEL_7579_PLUGINS_V3_COMMIT = "00746ff559ada1c730d0a860287c3f3b0dec31e4";
    /// @dev zerodevapp/kernel release/v3.1: the SDK base those policies build on, at the commit
    /// CallPolicy's and RateLimitPolicy's projects pin (`lib/kernel_v3`). TimestampPolicy's pins
    /// a later one (49842d56) and compiles to the same bytecode on either.
    string private constant KERNEL_V3_COMMIT = "379417c7d4932537ec0781fe83d97239244bd11a";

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

    function testKernel7579PluginsFilesAreUnchanged() public view {
        _assertKernel7579PluginsFile(
            "src/base/PolicyBase.sol", 0x79ce029083018d41608e2d2892950469b691f21ac145cccc377a351ff7c32357
        );
        _assertKernel7579PluginsFile(
            "src/base/SignerBase.sol", 0x6f9759f2524a7009c3423653090cc263b7e0fbda2205c5b943cdb385dc290bb6
        );
        _assertKernel7579PluginsFile(
            "src/base/WeightedThresholdBase.sol", 0x2217e87b94c99597cdbca20a6c16a35ea6374f080826014c9c11562020b8cc9f
        );
        _assertKernel7579PluginsFile(
            "src/interfaces/IERC7579Modules.sol", 0xe44059684e308c3e714e415eb35d5d213044026c18352d0bad44663fbda34540
        );
        _assertKernel7579PluginsFile(
            "src/policies/SudoPolicy.sol", 0x4a36389a815bd2c0a9c6a6cef17bc6c76e16e66a172608333180d7b780424cfe
        );
        _assertKernel7579PluginsFile(
            "src/signers/WebAuthnSigner.sol", 0x77d1e06a40001ffa5d048341df7cb965833ceb56477858cb6624b37ed7839dcb
        );
        _assertKernel7579PluginsFile(
            "src/signers/WeightedECDSASigner.sol", 0x35e33121d877ac232d8bf118dd2be4e7fc798d68e8c56634e68ede0d1801d5c7
        );
        _assertKernel7579PluginsFile(
            "src/types/Constants.sol", 0x12b590203b12c62e557fb4f2a767a8ef8b9ded4677e693e7529d9678d927f067
        );
        _assertKernel7579PluginsFile(
            "src/types/Types.sol", 0x4c62845ad61a0bbfaddbcf6da5e12593976630f1d30c21f4e687fa1ae350d44f
        );
        _assertKernel7579PluginsFile(
            "src/utils/P256Validation.sol", 0xf3faa9d03988ccd24960fed36e2f2790e0ad9d77655479d52af93cb928a01b8c
        );
        _assertKernel7579PluginsFile(
            "src/utils/WebAuthnValidation.sol", 0x34e03ffded516bc727867f36e09bbe2af6b0d257f1afbb36ca8d723af0388eb8
        );
        _assertKernel7579PluginsFile(
            "src/validators/WebAuthnValidator.sol", 0x130ed8a834c68393bdb9d62a681930a77be084b59cd944cc509ed94fb67e0311
        );
    }

    function testKernel7579PluginsV3FilesAreUnchanged() public view {
        _assertKernel7579PluginsV3File(
            "policies/call-policy/src/CallPolicy.sol",
            0xedab8e71ef0d9acce5faeb25f95a46a7059cc562f89da6cd64c1f216d227c880
        );
        _assertKernel7579PluginsV3File(
            "policies/ratelimit/src/RateLimitPolicy.sol",
            0xf888d1d548869ecc276cde7350cd54a90095b3181cc62b9dc9086bd691cda4bb
        );
        _assertKernel7579PluginsV3File(
            "policies/timestamp/src/TimestampPolicy.sol",
            0x32b3d66e4ea46914ef9962738db1746e21623af22b6822724b87e0e5b9e57563
        );
    }

    function testKernelV3FilesAreUnchanged() public view {
        _assertKernelV3File(
            "src/interfaces/IERC7579Account.sol", 0x183a3dd10d0f5822d339025d4cf49137f0dc16470ef78bb81cf4206e0b1966ad
        );
        _assertKernelV3File(
            "src/interfaces/IERC7579Modules.sol", 0xeda06155fdde6be768d47d751c039a52875645998cf18fd12d77744dcbdfb51b
        );
        _assertKernelV3File(
            "src/interfaces/PackedUserOperation.sol", 0xda71298af29edd1d470f4ab120e6725b82bef18c30c71ef08a28980af9ef7c0f
        );
        _assertKernelV3File(
            "src/sdk/moduleBase/PolicyBase.sol", 0xe79dc69086b2c890698f80c2d17410309fe0d4fadfa97f014f133d832baab989
        );
        _assertKernelV3File(
            "src/types/Constants.sol", 0x35b0606f528a213b18548d091f9a421a79032db8f28637428552f8bf59fffed5
        );
        _assertKernelV3File("src/types/Structs.sol", 0x35c0621c2972e74f14cb39fb106c672bfab5d782a017707038d18a1aaa115c54);
        _assertKernelV3File("src/types/Types.sol", 0xa30b6879f631fc1b90f5b33e937e6df15fbf054117f92cc37bfdeba375df16e2);
        _assertKernelV3File("src/utils/ExecLib.sol", 0xb1b5dde23c1116fba0a743995a123c45447790541b5c745105366596d0863a71);
    }

    function testAccountAbstractionFilesAreUnchanged() public view {
        _assertAccountAbstractionFile(
            "core/Helpers.sol", 0x928900c23f3ed648d2ac6995ddbfbf100f3da05e812a9d7fc1171b1372965abc
        );
        _assertAccountAbstractionFile(
            "core/UserOperationLib.sol", 0x2dbf6820f4b1ca4ce9783c6c1770fe393b2a5fcb13630262bb2fe91d36a55617
        );
        _assertAccountAbstractionFile(
            "interfaces/IAccountExecute.sol", 0x2fe4601d013ae48c9960aba8918843abe0ff11391a71c7d1d167f5f0aff72a20
        );
        _assertAccountAbstractionFile(
            "interfaces/IEntryPoint.sol", 0x2c16a292138cd8e9e8c1cc845bdf23ca117e3f1f34092340ef2bf92969a7b550
        );
        _assertAccountAbstractionFile(
            "interfaces/IStakeManager.sol", 0x0543d1407b61cf2a304d4f76ed57a30e1036dbd9981c27885847f6d0be898804
        );
        _assertAccountAbstractionFile(
            "interfaces/IAggregator.sol", 0xf2986a91e9b3c694241af5803d6657c985af962620a0646e4fdaea95ddc4d35e
        );
        _assertAccountAbstractionFile(
            "interfaces/INonceManager.sol", 0x46717d66cbde8176989a4a320f6d8a937fddae42abc772a8e22abe22c62f57b5
        );
        _assertAccountAbstractionFile(
            "interfaces/ISenderCreator.sol", 0xa1448e8754f7a1e9f2fd97cba36a951b55c6ab422164250913904bd587c905a2
        );
        _assertAccountAbstractionFile(
            "interfaces/PackedUserOperation.sol", 0x1383f58064023ed6806e4a6cb056f276d7507763de616d4c78f5747cbcd24528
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

    /// @dev kernel-7579-plugins files keep their upstream paths under
    /// src/kernel-7579-plugins/, where context remappings resolve their `src/`
    /// imports inside that tree.
    function _assertKernel7579PluginsFile(string memory path, bytes32 upstreamSha256) private view {
        _assertVendored(
            string.concat("src/kernel-7579-plugins/", path),
            string.concat(
                "// Vendored from zerodevapp/kernel-7579-plugins at commit\n// ",
                KERNEL_7579_PLUGINS_COMMIT,
                " (PR #61):\n// https://github.com/zerodevapp/kernel-7579-plugins/blob/",
                KERNEL_7579_PLUGINS_COMMIT,
                "/",
                path,
                "\n// No source modifications below this header.\n\n"
            ),
            upstreamSha256
        );
    }

    /// @dev CallPolicy, RateLimitPolicy and TimestampPolicy keep their upstream per-project paths
    /// under src/kernel-7579-plugins-v3/, where a context remapping resolves their `kernel/`
    /// imports to the Kernel v3.1 SDK files in src/kernel-v3/.
    function _assertKernel7579PluginsV3File(string memory path, bytes32 upstreamSha256) private view {
        _assertVendored(
            string.concat("src/kernel-7579-plugins-v3/", path),
            string.concat(
                "// Vendored from zerodevapp/kernel-7579-plugins at commit\n// ",
                KERNEL_7579_PLUGINS_V3_COMMIT,
                ":\n// https://github.com/zerodevapp/kernel-7579-plugins/blob/",
                KERNEL_7579_PLUGINS_V3_COMMIT,
                "/",
                path,
                "\n// No source modifications below this header.\n\n"
            ),
            upstreamSha256
        );
    }

    function _assertKernelV3File(string memory path, bytes32 upstreamSha256) private view {
        _assertVendored(
            string.concat("src/kernel-v3/", path),
            string.concat(
                "// Vendored from zerodevapp/kernel at commit\n// ",
                KERNEL_V3_COMMIT,
                " (release/v3.1):\n// https://github.com/zerodevapp/kernel/blob/",
                KERNEL_V3_COMMIT,
                "/",
                path,
                "\n// No source modifications below this header.\n\n"
            ),
            upstreamSha256
        );
    }

    /// @dev The ERC-4337 files Kernel's commit selects, at their paths under contracts/ in
    /// src/account-abstraction/ (remapped as `account-abstraction/`).
    function _assertAccountAbstractionFile(string memory path, bytes32 upstreamSha256) private view {
        _assertVendored(
            string.concat("src/account-abstraction/", path),
            string.concat(
                "// Vendored from the eth-infinitism/account-abstraction dependency pinned by\n// zerodevapp/kernel commit ",
                KERNEL_COMMIT,
                ":\n// https://github.com/eth-infinitism/account-abstraction/blob/",
                ACCOUNT_ABSTRACTION_COMMIT,
                "/contracts/",
                path,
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
