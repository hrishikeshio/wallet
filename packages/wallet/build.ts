import { readdirSync } from "node:fs"
import { dependencies } from "./package.json"
import { buildPackage } from "./tooling/build"
import { bundleDeclarationTypes } from "./tooling/build-declarations"

await buildPackage({
  bundleDeclarations: bundleDeclarationTypes,
  entrypoints: [
    "./src/index.ts",
    "./src/assets.ts",
    "./src/portfolio/index.ts",
    "./src/protocol/index.ts",
    "./src/protocol/kernel.ts",
    "./src/protocol/policy.ts",
    "./src/protocol/utils.ts",
    "./src/execution.ts",
    "./src/ceremonyRoutes.ts",
    "./src/frame.ts",
    "./src/permissions.ts",
    "./src/provider.ts",
    "./src/recovery.ts",
    "./src/recoveryRuntime/index.ts",
    "./src/server.ts",
    "./src/testing.ts",
    "./src/serviceOrigins/production.ts"
  ],
  // Every module reaches Slice's services through the one published
  // `./service-origins` entry: the source-only build of that subpath selects
  // the app's environment, so modules import it by name, never relatively.
  external: [...Object.keys(dependencies), "@slicekit/wallet/service-origins"],
  root: "./src",
  sourcemap: "none",
  splitting: true,
  target: "browser"
})

const outputFiles = readdirSync("./dist/esm")
if (!outputFiles.some((filename) => /^chunk-.+\.js$/.test(filename))) {
  throw new Error("Wallet build did not emit shared ESM chunks.")
}
