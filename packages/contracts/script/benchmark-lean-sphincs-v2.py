#!/usr/bin/env python3
"""Mine the canonical positive verifier and EntryPoint fixtures on local Osaka Anvil."""
from argparse import ArgumentParser
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import ProxyHandler, Request, build_opener
import gzip
import json
import os
import shutil
import socket
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
POSITIVE = {"lean-only": "leanSphincsOnly", "one-device": "oneDevice",
            "creation": "oneDeviceCreatingTheAccount"}
SELECTOR = "024ad318"
PAIRED_RUNTIME = "0x84356c1543d77c07d22f2b6face3dbb1bd7a20f042aac4838f1747c18ee6bf3b"
USER_OP_EVENT = "UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"
CONSTRUCTOR_VERIFIERS = {
    "P256KeyVerifier": "0x9081FB14d46a9502Dc06705524dA1881080eD6fb",
    "CompositeKeyVerifier": "0xDFe90F3f030a9DD289DfdbE4a7431B7b56313E3E",
}


def artifact(root, name):
    return json.loads((root / "out" / f"{name}.sol" / f"{name}.json").read_bytes())


def replace_once(text, before, after):
    if text.count(before) != 1:
        raise ValueError("The wallet benchmark fixture changed")
    return text.replace(before, after)


def capture_user_ops(out, tools, paired):
    for name in ("src", "test", "script", "dependencies", "deployments"):
        shutil.copytree(ROOT / name, out / name)
    shutil.copy2(ROOT / "remappings.txt", out)
    cfg = (ROOT / "foundry.toml").read_text(encoding="utf-8")
    (out / "foundry.toml").write_text(replace_once(
        cfg, "fs_permissions = [", 'fs_permissions = [\n  { access = "read-write", path = "./captures" },'),
        encoding="utf-8", newline="\n")
    captures = out / "captures"
    captures.mkdir()
    path = out / "test/Gas/CompositeKeyGas.t.sol"
    source = path.read_text(encoding="utf-8")
    source = replace_once(source, "contract CompositeKeyGasTest is", "contract ReceiptCaptureTest is")
    source = replace_once(source, "vm.etch(LEAN, type(LeanSphincsVerifier).runtimeCode);",
                          'vm.etch(LEAN, vm.envBytes("WALLET_COMPARISON_RUNTIME"));')
    init = '        leanB = _leanSphincsKey(keccak256("device B"));'
    source = replace_once(source, init, init + '\n        vm.dumpState(string.concat("captures/", vm.envString("WALLET_CASE"), ".setup.json"));')
    start = source.index("        op.signature = sign(op);", source.index("    function _measure("))
    end = source.index("\n    }", start)
    # Capture the three existing signed operations and check the honest call, without its gas-estimation twin.
    source = source[:start] + """        op.signature = sign(op);
        string memory path = string.concat("captures/", vm.envString("WALLET_CASE"));
        vm.writeFile(string.concat(path, ".data"), vm.toString(_handleOps(op)));
        vm.writeFile(string.concat(path, ".sender"), vm.toString(submitter));
        vm.writeFile(string.concat(path, ".target"), vm.toString(address(ENTRY_POINT)));
        vm.writeFile(string.concat(path, ".verifier"), vm.toString(LEAN));
        vm.dumpState(string.concat(path, ".state.json"));
        (bool taken,, uint256 transaction) = _run(op);
        assertTrue(taken, "operation was taken");
        measured.transaction = transaction;""" + source[end:]
    path = path.with_name("ReceiptCapture.t.sol")
    path.write_text(source, encoding="utf-8", newline="\n")
    for key, test in POSITIVE.items():
        env = dict(os.environ, WALLET_COMPARISON_RUNTIME=paired, WALLET_CASE=key)
        subprocess.run([tools.forge, "test", "--use", tools.solc, "--offline", "--isolate",
                        "--threads", "1", "--match-path", "test/Gas/ReceiptCapture.t.sol",
                        "--match-test", r"^test_" + test + r"\("], cwd=out, env=env, check=True)
    return captures


@contextmanager
def node(anvil, trace=False):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    opener = build_opener(ProxyHandler({}))
    url = f"http://127.0.0.1:{port}"

    def rpc(method, *params):
        body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
        with opener.open(Request(url, data=body, headers={"Content-Type": "application/json"}), timeout=20) as stream:
            response = json.load(stream)
        if "error" in response:
            raise ValueError(f"{method}: {response['error']}")
        return response["result"]

    process = subprocess.Popen(
        [anvil, "--host", "127.0.0.1", "--port", str(port), "--chain-id", "31337", "--hardfork", "osaka",
         "--accounts", "1", "--mnemonic-random", "12", "--quiet", *(["--steps-tracing"] if trace else [])],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError("Local Anvil failed to start")
            try:
                available = rpc("eth_chainId") == hex(31337)
            except OSError:
                available = False
            if available:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Local Anvil did not start")
        yield rpc
    finally:
        process.terminate()
        process.wait(timeout=10)


def mine(rpc, tx):
    tx_hash = rpc("eth_sendTransaction", tx)
    for _ in range(100):
        receipt = rpc("eth_getTransactionReceipt", tx_hash)
        if receipt is not None:
            if int(receipt["status"], 16) != 1:
                raise ValueError("Positive transaction reverted")
            return receipt
        time.sleep(0.1)
    raise RuntimeError("Local receipt unavailable")


def metric(data):
    raw = bytes.fromhex(data[2:])
    tokens = 4 * len(raw) - 3 * raw.count(0)
    return dict(calldata_bytes=len(raw), calldata_sha256=sha256(raw).hexdigest(),
                intrinsic=21000 + 4*tokens, calldata_floor=21000 + 10*tokens)


def keccak(cast, value):
    return subprocess.check_output([cast, "keccak", value], text=True).strip().lower()


def pack(case):
    key, message, sig = [bytes.fromhex(case[name][2:]) for name in ("publicKey", "message", "signature")]
    assert (len(key), len(message), len(sig)) == (32, 32, 7740)

    def word(x):
        return x.to_bytes(32, "big")

    proof = bytes.fromhex(SELECTOR) + word(96) + message + word(160) + word(32) + key
    return "0x" + (proof + word(len(sig)) + sig + bytes(-len(sig) % 32)).hex()


def direct_receipts(variants, tools):
    vec = ROOT / "test/fixtures"
    official = json.loads((vec / "leanSphincs.json").read_bytes())["cases"]
    generated = json.loads((vec / "leanSphincsRandom.json").read_bytes())["cases"]
    cases = {case["name"]: pack(case) for case in official if case["valid"]}
    cases.update({f"leanVM-{i}": pack(case) for i, case in enumerate(generated)})
    assert len(cases) == 35
    results = {}
    with node(tools.anvil, True) as rpc:
        sender, = rpc("eth_accounts")
        for name, compiled in variants.items():
            assert compiled["methodIdentifiers"]["verify(bytes,bytes32,bytes)"] == SELECTOR
            init = compiled["bytecode"]["object"]
            runtime = compiled["deployedBytecode"]["object"]
            deploy = mine(rpc, {"from": sender, "gas": hex(8_000_000), "data": init})
            address = deploy["contractAddress"]
            assert rpc("eth_getCode", address, "latest") == runtime
            results[name] = rows = {"runtime_bytes": (len(runtime) - 2) // 2,
                "runtime_keccak": keccak(tools.cast, runtime),
                "init_keccak": keccak(tools.cast, init), "deployment_gas": int(deploy["gasUsed"], 16),
                "calls": {}}
            for label, data in cases.items():
                tx = {"from": sender, "to": address, "gas": hex(1_000_000), "data": data}
                assert rpc("eth_call", tx, "latest") == "0x" + SELECTOR + "00" * 28
                receipt = mine(rpc, tx)
                rows["calls"][label] = call = metric(data) | {"billed": int(receipt["gasUsed"], 16)}
                if label == "verify_valid_known_answer":
                    trace = rpc("debug_traceTransaction", receipt["transactionHash"],
                                {"disableMemory": True, "disableStack": True, "disableStorage": True})
                    end = trace["structLogs"][-1]
                    assert not trace["failed"] and end["op"] == "RETURN" and end["depth"] == 1
                    integer = lambda value: int(value, 0) if isinstance(value, str) else value
                    used = int(tx["gas"], 16) - integer(end["gas"]) + integer(end["gasCost"])
                    assert call["billed"] == max(used, call["calldata_floor"])
                    call["execution"] = used - call["intrinsic"]
    return results


def userop_receipts(captures, variants, tools):
    results = {}
    event_topic = keccak(tools.cast, USER_OP_EVENT)
    for name in POSITIVE:
        def captured(field):
            return (captures / f"{name}.{field}").read_text().strip()

        prestate = json.loads(captured("setup.json"))
        for address, values in json.loads(captured("state.json")).items():
            prestate[address] = values | {"storage": prestate.get(address, {}).get("storage", {}) | values["storage"]}
        sender, target, verifier, data = (captured(key) for key in ("sender", "target", "verifier", "data"))
        results[name] = metric(data) | {"calldata_keccak": keccak(tools.cast, data), "calls": {}}
        with node(tools.anvil) as rpc:
            packed = bytes.fromhex(rpc("anvil_dumpState")[2:])
            compressed = packed.startswith(b"\x1f\x8b")
            state = json.loads(gzip.decompress(packed) if compressed else packed)
            if isinstance(next(iter(state["accounts"].values()))["nonce"], int):
                prestate = {a: v | {"nonce": int(v["nonce"], 16)} for a,v in prestate.items()}
            state["accounts"].update(prestate)
            raw = json.dumps(state).encode()
            assert rpc("anvil_loadState","0x" + (gzip.compress(raw) if compressed else raw).hex())
            assert rpc("eth_getCode",verifier,"latest") == variants["paired"]["deployedBytecode"]["object"]
            # The upstream constructor's two etches are outside the setup and test snapshots.
            for contract, address in CONSTRUCTOR_VERIFIERS.items():
                runtime = artifact(captures.parent, contract)["deployedBytecode"]["object"]
                rpc("anvil_setCode", address, runtime)
            rpc("anvil_setBalance", sender, hex(10**20))
            rpc("anvil_impersonateAccount", sender)
            snapshot = rpc("evm_snapshot")
            for variant, compiled in variants.items():
                runtime = compiled["deployedBytecode"]["object"]
                rpc("anvil_setCode", verifier, runtime)
                assert rpc("eth_getCode", verifier, "latest") == runtime
                receipt = mine(rpc, {"from": sender, "to": target, "data": data, "gas": hex(8_000_000)})
                event, = [entry for entry in receipt["logs"] if entry["topics"][0].lower() == event_topic]
                fields = bytes.fromhex(event["data"][2:])
                assert len(fields) == 128 and int.from_bytes(fields[32:64], "big") == 1
                results[name]["calls"][variant] = {"billed": int(receipt["gasUsed"], 16),
                    "actual_gas": int.from_bytes(fields[96:128], "big")}
                assert rpc("evm_revert", snapshot)
                snapshot = rpc("evm_snapshot")
    return results


def main():
    parser = ArgumentParser(description=__doc__)
    for name in ("forge", "solc", "anvil", "cast", "paired", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    tools = parser.parse_args()
    for key, value in vars(tools).items():
        setattr(tools, key, value.resolve())
    variants = {"original": artifact(ROOT, "LeanSphincsVerifier"), "paired": json.loads(tools.paired.read_bytes()),
                "generated": artifact(ROOT, "LeanSphincsVerifierV2")}
    if keccak(tools.cast, variants["paired"]["deployedBytecode"]["object"]) != PAIRED_RUNTIME:
        parser.error("--paired must be the fa62164 verifier built with the documented settings")
    with TemporaryDirectory(prefix="lean-sphincs-v2-gas-") as path:
        captures = capture_user_ops(Path(path), tools, variants["paired"]["deployedBytecode"]["object"])
        result = {"direct": direct_receipts(variants, tools), "entrypoint": userop_receipts(captures, variants, tools)}
    tools.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
