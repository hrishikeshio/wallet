/**
 * leanVM's signer: its WebAssembly module where a runtime imports it as one
 * (Workers among them), its file's path in Bun.
 */
declare const signer: WebAssembly.Module | string
export default signer
