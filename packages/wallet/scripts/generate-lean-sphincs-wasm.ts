#!/usr/bin/env bun

import { readFileSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"

// Embeds leanVM's signer (`lean-sphincs/signer.wasm`) in a module, so the
// generic leanSPHINCS functions load it the same way in every runtime.
const wasmPath = resolve(import.meta.dir, "../lean-sphincs/signer.wasm")
const outputPath = resolve(
  import.meta.dir,
  "../src/protocol/leanSphincsWasm.ts"
)
const checkOnly = process.argv.includes("--check")

const formatted = `// Auto-generated from lean-sphincs/signer.wasm by scripts/generate-lean-sphincs-wasm.ts.
// Do not edit manually.

/** leanVM's signer (\`lean-sphincs/signer.wasm\`), base64-encoded. */
export const leanSphincsSignerWasm =
  "${readFileSync(wasmPath).toString("base64")}"
`

if (checkOnly) {
  if (readFileSync(outputPath, "utf8") !== formatted) {
    throw new Error(
      "The embedded leanSPHINCS signer is stale. Run bun run generate:lean-sphincs."
    )
  }
} else {
  writeFileSync(outputPath, formatted)
}
