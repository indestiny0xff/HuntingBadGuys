"""Reverser agent: function ranking, on-demand decompilation and decoding tools."""

from __future__ import annotations

import base64

import pytest

from app import blobs
from app.llm import agents as agents_mod
from app.llm import context as ctx
from app.llm.tools import Toolbox
from app.services import deobf_svc, disasm_svc

SECRET = b"http://c2.evil-example.test/gate.php?id=1"


def test_index_ranks_entry_and_behaviour_above_boilerplate():
    funcs = [
        {
            "name": "sym.imp.connect",
            "addr": 0x1000,
            "size": 6,
            "minaddr": 0x1000,
            "maxaddr": 0x1006,
        },
        {"name": "fcn.helper", "addr": 0x2000, "size": 1800, "minaddr": 0x2000, "maxaddr": 0x2708},
        {"name": "fcn.net", "addr": 0x3000, "size": 120, "minaddr": 0x3000, "maxaddr": 0x3078},
        {"name": "entry0", "addr": 0x4000, "size": 40, "minaddr": 0x4000, "maxaddr": 0x4028},
        {
            "name": "fcn.dec",
            "addr": 0x5000,
            "size": 90,
            "minaddr": 0x5000,
            "maxaddr": 0x505A,
            "indegree": 14,
            "cc": 3,
        },
    ]
    xrefs = [
        {"from": 0x3010, "addr": 0x1000, "type": "CALL", "refname": "sym.imp.connect"},
        {"from": 0x3020, "addr": 0x9000, "type": "STRN", "refname": "str.http"},
        {"from": 0x4010, "addr": 0x3000, "type": "CALL", "refname": "fcn.net"},
    ]
    strings = [{"vaddr": 0x9000, "string": "http://c2.test/a"}]
    index = disasm_svc._build_index(funcs, xrefs, strings, 0x4000)
    names = [f["name"] for f in index]
    assert names[0] == "entry0" and names[-1] == "sym.imp.connect"
    assert names.index("fcn.net") < names.index("fcn.helper")
    net = next(f for f in index if f["name"] == "fcn.net")
    assert net["calls"] == ["connect"] and net["strings"] == ["http://c2.test/a"]
    assert next(f for f in index if f["name"] == "fcn.dec").get("decoder") is True
    assert index[-1]["score"] < 0  # import stubs are never decompiled up front


def test_decoding_steps_and_hidden_strings():
    key = 0x5A
    blob = b"\x00" * 300 + bytes(b ^ key for b in SECRET) + b"\x00" * 50
    hits = deobf_svc.xor_scan(blob)
    assert hits and hits[0]["key_hex"] == "5a" and SECRET.decode() in hits[0]["text"]

    out = deobf_svc.decode(blob[300 : 300 + len(SECRET)], [{"op": "xor", "key_hex": "5a"}])
    assert SECRET.decode() in out["strings"]

    layered = base64.b64encode(deobf_svc._rc4(b"k3y", SECRET))
    out = deobf_svc.decode(layered, [{"op": "base64"}, {"op": "rc4", "key": "k3y"}])
    assert SECRET.decode() in out["strings"]

    assert deobf_svc.base64_strings([base64.b64encode(SECRET).decode()])[0]["text"].startswith(
        "http://"
    )
    with pytest.raises(ValueError):
        deobf_svc.decode(b"abc", [{"op": "nope"}])

    fn = {
        "name": "fcn.cfg",
        "ops": [
            {"addr": "0x10", "op": f"mov byte [rbp - {i}], {hex(c)}"}
            for i, c in enumerate(b"mutex_A1")
        ]
        + [
            {"addr": "0x40", "op": "xor al, byte [rdx]"},
            {"addr": "0x44", "op": "jne 0x40"},
        ],
    }
    assert deobf_svc.stack_strings([fn])[0]["text"] == "mutex_A1"
    assert deobf_svc.xor_loops([fn]) == ["fcn.cfg"]
    assert (
        deobf_svc.xor_loops([{"name": "z", "ops": [{"addr": "0x1", "op": "xor eax, eax"}]}]) == []
    )


def _stored(data: bytes) -> dict:
    from app.services import efa_svc

    return {
        "path": "/a.bin",
        "file_type": "binary",
        **efa_svc._build_hex_dump(data),
        "strings_ascii": [base64.b64encode(SECRET).decode()],
        "disasm": {
            "arch": "x86",
            "bits": 64,
            "functions": [
                {
                    "name": "entry0",
                    "addr": "0x00004000",
                    "size": 40,
                    "ops": [],
                    "pseudo": "void entry0(void) { fcn_net(); }",
                }
            ],
            "index": [
                {
                    "name": "entry0",
                    "addr": "0x00004000",
                    "size": 40,
                    "calls": ["fcn.net"],
                    "strings": [],
                    "score": 100,
                },
                {
                    "name": "fcn.net",
                    "addr": "0x00003000",
                    "size": 120,
                    "calls": ["connect"],
                    "strings": ["http://c2.test/a"],
                    "score": 20,
                },
            ],
            "function_total": 2,
        },
    }


async def test_agent_tools_decompile_on_request_and_decode(monkeypatch):
    data = b"\x7fELF" + b"\x00" * 60 + bytes(b ^ 0x21 for b in SECRET) + b"\x00" * 30
    entry = _stored(data)
    result = {"_id": "rv1", "target": "evil.test", "efa": [await blobs.put("rv1", entry)]}
    box = Toolbox([result], list(agents_mod.get("binary-reverser").tools))
    base = {"result_id": "rv1", "path": "/a.bin"}

    digest = ctx.file_digest(await blobs.get("rv1", "/a.bin"), None, 60_000)
    assert digest["function_index"][0].startswith(
        "0x00004000 entry0 (40b, decompiled) calls: fcn.net"
    )
    assert "http://c2.test/a" in digest["function_index"][1]

    out, err = await box.call("list_functions", {**base, "references": "connect"})
    assert not err and "fcn.net" in out and "entry0" not in out

    calls = []

    async def fake_function(hex_dump, addr, name="", size=0, data=None):
        calls.append(addr)
        return {
            "name": name,
            "addr": f"0x{addr:08x}",
            "size": size,
            "ops": [],
            "pseudo": "connect(s);",
        }

    monkeypatch.setattr(disasm_svc, "analyse_function", fake_function)
    out, err = await box.call("get_function", {**base, "function": "0x3000"})
    assert not err and "connect(s);" in out and "entry0" in out  # code and its caller
    await box.call("get_function", {**base, "function": "fcn.net"})
    assert calls == [0x3000]  # decompiled once, then served from the stored analysis
    stored = await blobs.get("rv1", "/a.bin")
    assert len(stored["disasm"]["functions"]) == 2

    out, err = await box.call("find_hidden_strings", base)
    assert not err and '"key_hex":"21"' in out and "c2.evil-example.test" in out

    out, err = await box.call(
        "decode_bytes",
        {**base, "offset": "64", "length": len(SECRET), "steps": [{"op": "xor", "value": 0x21}]},
    )
    assert not err and SECRET.decode() in out
    out, err = await box.call("read_bytes", {**base, "offset": "0", "length": 4})
    assert not err and "7f454c46" in out
    out, err = await box.call("decode_bytes", {**base, "steps": [{"op": "bogus"}]})
    assert err and "Valid ops" in out


def test_reverser_profile_gets_more_tool_rounds():
    agent = agents_mod.get("binary-reverser")
    assert agent.max_steps == 40 and "decode_bytes" in agent.tools


def test_ciphers_formula_and_key_recovery():
    import os
    import struct

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    msg = b"config: " + SECRET + b" ; User-Agent: Mozilla/5.0 (X11) padpadpad" * 2
    key, nonce, iv = os.urandom(32), os.urandom(12), os.urandom(16)
    packed = Cipher(algorithms.ChaCha20(key, struct.pack("<I", 7) + nonce), None).encryptor()
    step = {"op": "chacha20", "key_hex": key.hex(), "nonce_hex": nonce.hex(), "value": 7}
    assert deobf_svc.apply_step(packed.update(msg), step) == msg

    block = msg[:96]
    enc = Cipher(algorithms.AES(key[:16]), modes.CBC(iv)).encryptor().update(block)
    step = {"op": "aes", "key_hex": key[:16].hex(), "iv_hex": iv.hex()}
    assert deobf_svc.apply_step(enc, step) == block

    # Published vectors: Salsa20 (ECRYPT set 1, vector 0) and XTEA.
    step = {"op": "salsa20", "key_hex": "80" + "00" * 31, "nonce_hex": "00" * 8}
    assert deobf_svc.apply_step(b"\0" * 8, step).hex() == "e3be8fdd8beca2e3"
    step = {"op": "xtea", "key_hex": bytes(range(16)).hex(), "mode": "be"}
    assert deobf_svc.apply_step(bytes.fromhex("497df3d072612cb5"), step) == b"ABCDEFGH"

    custom = bytes(((b ^ 0x37) + i) & 0xFF for i, b in enumerate(msg))
    assert deobf_svc.apply_step(custom, {"op": "expr", "expr": "(b - i) ^ 0x37"}) == msg
    for bad in ("__import__('os')", "b.real", "2**99", "print(1)", "b if i else 1", "[b]"):
        with pytest.raises(ValueError):
            deobf_svc.apply_step(b"a", {"op": "expr", "expr": bad})
    assert deobf_svc.apply_step(b"a", {"op": "expr", "expr": "b << 999999 << 999999 >> 1"})

    xor_key = b"\x13\x37\xc0\xde\x42"
    blob = os.urandom(50_000) + bytes(b ^ xor_key[i % 5] for i, b in enumerate(msg))
    assert any(k["key_hex"] == xor_key.hex() for k in deobf_svc.find_xor_key(blob))
    assert deobf_svc.find_xor_key(blob, b"c2.evil-example.test")[0]["key_hex"] == xor_key.hex()

    found = deobf_svc.crypto_constants(
        bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),
        [],
        [{"name": "fcn.t", "addr": "0x1", "pseudo": "sum += 0x9e3779b9;"}],
    )
    assert found["tables"][0]["algorithm"] == "AES S-box"
    assert found["functions"][0]["uses"] == ["TEA / XTEA delta"]


async def test_upx_file_is_restored_before_disassembly(monkeypatch):
    seen = {}
    monkeypatch.setattr(disasm_svc, "r2_available", lambda: True)
    monkeypatch.setattr(deobf_svc, "unpack_upx", lambda data, tmp: b"\x7fELF" + b"R" * 400)
    monkeypatch.setattr(
        disasm_svc, "_run_r2_sync", lambda data: seen.update(n=len(data)) or {"functions": []}
    )
    out = await disasm_svc.analyse("", "elf", b"\x7fELF" + b"UPX!" + b"\x00" * 60)
    assert seen["n"] == 404 and out["unpacked"] == {"packer": "UPX", "packed_size": 68, "size": 404}
    assert not deobf_svc.looks_upx(b"MZ" + b"\x00" * 64)  # not UPX: left alone
