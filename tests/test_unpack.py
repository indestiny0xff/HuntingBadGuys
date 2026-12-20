"""Installers and archives are unpacked by tools that read them: the sample is
never started, and nothing a package holds can leave its folder."""

from __future__ import annotations

import os
import sys

import pytest

from app import blobs, state
from app.llm.tools import ALL_TOOLS, Toolbox
from app.routes import extraction
from app.services import efa_svc, unpack_svc

OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def test_kinds_are_recognised_from_the_content():
    pe = b"MZ" + b"\x00" * 5000
    assert unpack_svc.kind(pe + b"NullsoftInst" + b"\x00" * 40) == "nsis"
    assert unpack_svc.kind(pe + b"Inno Setup Setup Data (6.2.0)") == "inno"
    assert unpack_svc.kind(pe + b"7z\xbc\xaf\x27\x1c" + b"\x00" * 40) == "sfx"
    assert unpack_svc.kind(pe) == ""  # an ordinary program
    assert unpack_svc.kind(OLE + b"\x00" * 600, "setup.msi") == "msi"
    assert unpack_svc.kind(OLE + b"\x00" * 100 + unpack_svc._MSI_CLSID) == "msi"
    assert unpack_svc.kind(OLE + b"\x00" * 600, "letter.doc") == ""  # a document
    assert unpack_svc.kind(b"MSCF\x00\x00\x00\x00") == "cab"
    assert unpack_svc.kind(b"7z\xbc\xaf\x27\x1c\x00\x04") == "7z"
    assert unpack_svc.kind(b"") == ""


def test_only_reading_tools_are_started():
    """The command is an argument list for 7-Zip, innoextract or msiextract,
    in extract mode: never the sample, never a shell."""
    for package in unpack_svc.LABELS:
        cmd = unpack_svc.command(package, "/work/sample.bin", "/work/out", "pw")
        assert isinstance(cmd, list) and cmd[0] in ("7z", "innoextract", "msiextract"), cmd
        assert cmd[0] != "/work/sample.bin" and cmd[-1] == "/work/sample.bin"
        assert "/work/out" in " ".join(cmd)
    assert unpack_svc.command("nsis", "s", "o")[1] == "x"
    assert "-p" in unpack_svc.command("zip", "s", "o", "")  # never waits for a password
    import inspect

    source = inspect.getsource(unpack_svc)
    assert "shell=True" not in source and "os.system" not in source
    assert "os.chmod(sample, 0o400)" in source


@pytest.mark.skipif(sys.platform == "win32", reason="links need privileges on Windows")
def test_links_and_outside_files_are_not_read_back(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "real.exe").write_bytes(b"MZ" + b"\x00" * 100)
    (out / "sub").mkdir()
    (out / "sub" / "note.txt").write_bytes(b"hello")
    secret = tmp_path / "secret.txt"
    secret.write_text("outside")
    os.symlink(secret, out / "link.txt")
    os.symlink(tmp_path, out / "dirlink")
    files, payloads, truncated = unpack_svc.harvest(str(out), 1024 * 1024)
    assert [f["name"] for f in files] == ["real.exe", "sub/note.txt"]
    assert not truncated and len(payloads) == 2
    assert all(b"outside" not in content for _, content in payloads)


def test_harvest_ranks_programs_first_and_cleans_names(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    for index in range(unpack_svc._MAX_ANALYSED + 5):
        (out / f"data{index:02d}.xyz").write_bytes(b"data")
    (out / "payload.bin").write_bytes(b"MZ\x90\x00" + b"\x00" * 60)
    (out / "big.exe").write_bytes(b"MZ" + b"\x00" * 5000)
    files, payloads, _ = unpack_svc.harvest(str(out), 1000)
    names = [files[i]["name"] for i, _ in payloads]
    assert "payload.bin" in names and len(payloads) == unpack_svc._MAX_ANALYSED
    assert "big.exe" not in names  # larger than the analysis limit: listed only
    assert {"name", "size", "sha256"} <= set(files[0])
    assert unpack_svc._clean("..\\..\\a<b>!c.exe") == "a_b__c.exe"
    assert unpack_svc._clean("../..") == "file"


async def test_disabled_and_unknown_files_are_refused(monkeypatch):
    out = await unpack_svc.extract(b"plain text, nothing to unpack")
    assert out["status"] == "error"
    monkeypatch.setattr(unpack_svc.settings, "unpack_enabled", False)
    out = await unpack_svc.extract(b"MSCF\x00\x00\x00\x00")
    assert out["status"] == "disabled"


async def test_analysis_flags_an_installer_and_keeps_the_file():
    data = b"MSCF\x00\x00\x00\x00" + b"\x00" * 200
    entry = await efa_svc.analyse_bytes(data, "/files.cab")
    assert entry["is_installer"] == "cab" and entry["_raw"] == data


@pytest.fixture
async def package_result():
    uid, rid = "u-unpack", "r-unpack"
    data = b"MSCF\x00\x00\x00\x00" + b"\x00" * 200
    entry = {
        "path": "/setup.cab",
        "file_type": "binary",
        "is_installer": "cab",
        "uploaded": True,
        "import_id": "imp-1",
        "shared": True,
        "_raw": data,
    }
    lean = await blobs.put(rid, entry)
    result = {"_id": rid, "target": "setup.cab", "kind": "file", "efa": [lean]}
    state._stores.setdefault(uid, {})[rid] = result
    yield uid, result
    state._stores.pop(uid, None)
    await blobs.delete(rid)


def _fake_extract(monkeypatch):
    async def extract(data, name="", password="", package=""):
        return {
            "status": "ok",
            "kind": "cab",
            "label": "Cabinet archive",
            "tool": "7-Zip",
            "files": [
                {"name": "sub/loader.js", "size": 30, "sha256": "a" * 64},
                {"name": "readme.xyz", "size": 4, "sha256": "b" * 64},
            ],
            "total_files": 2,
            "total_size": 34,
            "truncated": False,
            "note": "",
            "_payloads": [(0, b"var u='http://gate.example.test/a';")],
        }

    monkeypatch.setattr(unpack_svc, "extract", extract)


async def test_unpacked_files_join_the_result(package_result, monkeypatch):
    uid, result = package_result
    _fake_extract(monkeypatch)
    out = await extraction.run_file_tool("extract", uid, result, "r-unpack", "/setup.cab")
    assert out["status"] == "ok" and "_payloads" not in out
    paths = [e["path"] for e in result["efa"]]
    assert paths == ["/setup.cab", "/setup.cab!sub/loader.js"]
    child = result["efa"][1]
    assert child["embedded_in"] == "/setup.cab" and child["uploaded"] and child["shared"]
    assert child["import_id"] == "imp-1"  # follows its import: shown, shared, deleted with it
    parent = result["efa"][0]["installer"]
    assert parent["files"][0]["entry_path"] == "/setup.cab!sub/loader.js"
    assert "entry_path" not in parent["files"][1]  # listed, not analysed


async def test_the_agent_can_unpack_and_read_what_came_out(package_result, monkeypatch):
    uid, result = package_result
    _fake_extract(monkeypatch)
    box = Toolbox([result], list(ALL_TOOLS), owner=uid)
    args = {"result_id": "r-unpack", "path": "/setup.cab"}
    out, err = await box.call("get_file_analysis", args)
    assert not err and "not unpacked yet" in out and "run_file_tool 'extract'" in out
    out, err = await box.call("run_file_tool", {**args, "tool": "extract"})
    assert not err and "/setup.cab!sub/loader.js" in out
    out, err = await box.call(
        "get_file_analysis", {"result_id": "r-unpack", "path": "/setup.cab!sub/loader.js"}
    )
    assert not err and "loader.js" in out
    out, err = await box.call("run_file_tool", {**args, "tool": "extract"})
    assert err and "already ran" in out


def test_image_installs_the_reading_tools_only():
    with open("Dockerfile", encoding="utf-8") as fh:
        docker = fh.read()
    assert "7zip innoextract msitools" in docker
    assert "wine" not in docker.lower()  # nothing that could run a Windows installer
