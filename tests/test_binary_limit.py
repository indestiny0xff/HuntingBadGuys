"""Size limit for executables sent to file analysis and reversing."""

from __future__ import annotations

import httpx

from app import blobs
from app.config import settings
from app.services import disasm_svc, efa_svc

MB = 1024 * 1024
_RealClient = httpx.AsyncClient


def _client(body: bytes) -> httpx.AsyncClient:
    return _RealClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body)))


def test_default_limit_is_100_mb():
    assert settings.max_binary_mb == 100 and efa_svc.binary_cap() == 100 * MB


async def test_executable_is_downloaded_whole_and_text_is_capped(monkeypatch):
    exe = b"MZ" + b"\x00" * (3 * MB)
    async with _client(exe) as c:  # recognised by its first bytes, no extension
        status, data, _, cut = await efa_svc._download(c, "http://x.test/payload", "")
    assert (status, len(data), cut) == (200, len(exe), False)

    text = b"a" * (3 * MB)
    async with _client(text) as c:
        _, data, _, cut = await efa_svc._download(c, "http://x.test/big.js", ".js")
    assert len(data) == efa_svc._FETCH_CAP and cut

    monkeypatch.setattr(settings, "max_binary_mb", 1)
    async with _client(exe) as c:
        _, data, _, cut = await efa_svc._download(c, "http://x.test/a.exe", ".exe")
    assert len(data) == MB and cut


async def test_known_size_above_the_limit_is_skipped(monkeypatch):
    monkeypatch.setattr(settings, "max_binary_mb", 5)
    out = await efa_svc.analyse("http://x.test/a.exe", "/a.exe", None, 6 * MB)
    assert out["file_type"] == "skipped" and "5 MB limit" in out["error"]


async def test_large_binary_keeps_a_hex_preview_and_the_whole_file(monkeypatch):
    exe = b"\x7fELF" + bytes(range(256)) * (3 * MB // 256)
    monkeypatch.setattr(efa_svc.httpx, "AsyncClient", lambda **kw: _client(exe))
    entry = await efa_svc.analyse("http://x.test/a.elf", "/a.elf", None, None)
    assert entry["file_type"] == "elf" and entry["hex_size"] == len(exe)
    assert entry["hex_truncated"] and entry["_raw"] == exe
    preview = disasm_svc._hex_dump_to_bytes(entry["hex_dump"])
    assert preview == exe[: efa_svc._HEX_PREVIEW_BYTES]

    entry["path"] = "/a.elf"
    lean = await blobs.put("r-big", entry)
    stored = await blobs.get("r-big", "/a.elf")
    assert "_raw" not in stored and "_raw" not in lean and stored["raw_stored"] is True
    assert await blobs.get_raw("r-big", "/a.elf") == exe
    await blobs.delete("r-big", "/a.elf")
    assert await blobs.get_raw("r-big", "/a.elf") is None


async def test_small_binary_has_no_separate_copy(monkeypatch):
    exe = b"MZ" + b"\x90" * 4096
    monkeypatch.setattr(efa_svc.httpx, "AsyncClient", lambda **kw: _client(exe))
    entry = await efa_svc.analyse("http://x.test/a.exe", "/a.exe", None, None)
    assert "_raw" not in entry and "hex_truncated" not in entry
    assert disasm_svc._hex_dump_to_bytes(entry["hex_dump"]) == exe


async def test_disassembler_gets_the_whole_file(monkeypatch):
    seen = {}
    monkeypatch.setattr(disasm_svc, "r2_available", lambda: True)
    monkeypatch.setattr(
        disasm_svc, "_run_r2_sync", lambda data: seen.setdefault("n", len(data)) and {}
    )
    await disasm_svc.analyse("", "elf", b"\x7fELF" + b"\x00" * 5000)
    assert seen["n"] == 5004
