"""A UPX-packed executable is restored before analysis; the original is kept."""

from __future__ import annotations

import hashlib

from app import blobs
from app.services import deobf_svc, efa_svc

_GO_MARK = b"\xff Go buildinf:"
RESTORED = b"\x7fELF" + bytes(6000) + _GO_MARK + b" plain text of the real program " + bytes(300)
PACKED = b"\x7fELF" + bytes(200) + b"UPX!" + bytes(900)


def _fake_upx(monkeypatch, result):
    calls = []

    def unpack(data, tmp_dir, timeout=60):
        calls.append(data)
        return result

    monkeypatch.setattr(deobf_svc, "unpack_upx", unpack)
    return calls


async def test_packed_file_is_analysed_as_the_restored_program(monkeypatch):
    calls = _fake_upx(monkeypatch, RESTORED)
    entry = await efa_svc.analyse_bytes(PACKED, "/a.bin")
    assert calls == [PACKED]
    assert entry["file_type"] == "elf" and entry["is_go"] is True  # seen only once unpacked
    assert entry["unpacked"] == {
        "packer": "UPX",
        "packed_size": len(PACKED),
        "packed_sha256": hashlib.sha256(PACKED).hexdigest(),
        "size": len(RESTORED),
        "sha256": hashlib.sha256(RESTORED).hexdigest(),
    }
    assert entry["_raw"] == RESTORED and entry["_packed_raw"] == PACKED
    assert entry["size_fetched"] == len(RESTORED)
    assert "packed" not in entry


async def test_file_that_cannot_be_restored_is_flagged_and_kept_as_it_is(monkeypatch):
    _fake_upx(monkeypatch, None)
    entry = await efa_svc.analyse_bytes(PACKED, "/a.bin")
    assert entry["packed"]["packer"] == "UPX" and entry["packed"]["restored"] is False
    assert "unpacked" not in entry and "_packed_raw" not in entry
    assert entry["size_fetched"] == len(PACKED)


async def test_only_executables_are_tried(monkeypatch):
    calls = _fake_upx(monkeypatch, RESTORED)
    text = await efa_svc.analyse_bytes(b"this text mentions UPX! and UPX0 " * 20, "/notes.txt")
    plain = await efa_svc.analyse_bytes(b"\x7fELF" + bytes(3000), "/plain.bin")
    assert calls == []
    assert "unpacked" not in text and "packed" not in text and "unpacked" not in plain


async def test_the_packed_original_is_stored_beside_the_file_and_removed_with_it(monkeypatch):
    _fake_upx(monkeypatch, RESTORED)
    entry = await efa_svc.analyse_bytes(PACKED, "/a.bin")
    entry["path"] = "/a.bin"
    lean = await blobs.put("rid-upx", entry)
    assert lean["unpacked"]["packed_stored"] is True
    assert "_packed_raw" not in lean and "_raw" not in lean
    assert await blobs.get_raw("rid-upx", "/a.bin") == RESTORED  # what the tools read
    assert await blobs.get_packed("rid-upx", "/a.bin") == PACKED
    # A tool result stored later keeps both copies.
    full = await blobs.get("rid-upx", "/a.bin")
    full["go"] = {"status": "ok"}
    await blobs.put("rid-upx", full)
    assert await blobs.get_packed("rid-upx", "/a.bin") == PACKED
    await blobs.delete("rid-upx", "/a.bin")
    assert await blobs.get_packed("rid-upx", "/a.bin") is None
    assert await blobs.get_raw("rid-upx", "/a.bin") is None


def test_unpacking_only_decompresses():
    """upx is started with -d (decompress) on a copy, never anything else."""
    import inspect

    source = inspect.getsource(deobf_svc.unpack_upx)
    assert '["upx", "-d", "-q", "-o", restored, packed]' in source
    assert source.count("subprocess.run(") == 1 and "shell=True" not in source
