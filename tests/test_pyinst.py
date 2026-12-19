"""Python reversing: detection, unpacking, decompiler choice, write jail."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest

from app.config import settings
from app.services import pyinst_svc

BUNDLE = b"\x7fELF" + b"\0" * 5000 + pyinst_svc._COOKIE + b"\0" * 80
PYC38 = (3413).to_bytes(2, "little") + b"\r\n" + b"\0" * 12 + b"\xe3" + b"\0" * 40


def test_detection():
    assert pyinst_svc.is_pyinstaller(BUNDLE)
    assert not pyinst_svc.is_pyinstaller(b"MZ" + b"\0" * 6000)
    assert not pyinst_svc.is_pyinstaller(pyinst_svc._COOKIE)  # far too small
    assert pyinst_svc.is_pyc(PYC38)
    assert not pyinst_svc.is_pyc(b"hello world, this is plain text\r\n" * 3)
    assert not pyinst_svc.is_pyc(b"")


class FakeTools:
    def __init__(self, version="3.8", files=None, log_extra=""):
        self.calls: list[list[str]] = []
        self.version = version
        self.log_extra = log_extra
        self.files = files or {
            "sample.pyc": b"entry",
            "pyiboot01_bootstrap.pyc": b"boot",
            "struct.pyc": b"std",
            "libpython3.so": b"\0" * 10,
            "PYZ.pyz": b"z",
            "PYZ.pyz_extracted/stealer/__init__.pyc": b"own",
            "PYZ.pyz_extracted/stealer/grab.pyc": b"own",
            "PYZ.pyz_extracted/requests/api.pyc": b"lib",
            "PYZ.pyz_extracted/json/decoder.pyc": b"std",
        }

    def run(self, args, cwd, timeout):
        self.calls.append(list(args))
        tool = args[0]
        if tool == pyinst_svc.UNPACK:
            root = pathlib.Path(args[1] + "_extracted")
            for rel, content in self.files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            log = (
                f"[+] Pyinstaller version: 2.1+\n[+] Python version: {self.version}\n"
                "[+] Possible entry point: pyiboot01_bootstrap.pyc\n"
                "[+] Possible entry point: sample.pyc\n"
                f"{self.log_extra}[+] Successfully extracted pyinstaller archive\n"
            )
            return 0, log, ""
        name = pathlib.Path(args[1]).name
        if tool == pyinst_svc.UNCOMPYLE:
            return 0, f"# uncompyle6\nprint('{name}')\n# okay decompiling {name}\n", ""
        if tool == pyinst_svc.PYCDC:
            if name == "grab.pyc":
                return 0, f"# Source Generated\nprint('{name}')\n", "Unsupported opcode: X\n"
            if name == "__init__.pyc":
                return 1, "", "Error: bad magic"
            return 0, f"# Source Generated\nprint('{name}')\n", ""
        if tool == pyinst_svc.PYCDAS:
            return 0, "[Code]\n  LOAD_CONST\n", ""
        return 1, "", "unexpected"


@pytest.fixture
def tools(monkeypatch):
    def install(**kwargs):
        fake = FakeTools(**kwargs)
        monkeypatch.setattr(pyinst_svc, "_run", fake.run)
        monkeypatch.setattr(pyinst_svc.shutil, "which", lambda name: f"/usr/local/bin/{name}")
        monkeypatch.setattr(settings, "pyinst_enabled", True)
        return fake

    return install


async def test_old_python_goes_to_uncompyle6(tools):
    fake = tools(version="3.8")
    result = await pyinst_svc.analyse(BUNDLE)
    assert result["status"] == "ok" and result["kind"] == "pyinstaller"
    assert result["python_version"] == "3.8" and result["entry_points"] == ["sample.pyc"]
    by_path = {m["path"]: m for m in result["modules"]}
    # The entry script and the program's own package, not the bootstrap or libraries.
    assert set(by_path) == {"sample.pyc", "stealer/__init__.pyc", "stealer/grab.pyc"}
    assert by_path["sample.pyc"]["group"] == "entry"
    assert all(m["tool"] == "uncompyle6" and not m["partial"] for m in result["modules"])
    assert result["libraries"] == ["json/decoder.pyc", "requests/api.pyc"]
    assert [f["path"] for f in result["files"]] == ["libpython3.so"]
    assert not any(c[0] == pyinst_svc.PYCDC for c in fake.calls)


async def test_recent_python_uses_pycdc_and_says_what_is_incomplete(tools):
    fake = tools(version="3.12")
    result = await pyinst_svc.analyse(BUNDLE)
    by_path = {m["path"]: m for m in result["modules"]}
    assert not any(c[0] == pyinst_svc.UNCOMPYLE for c in fake.calls)
    assert by_path["sample.pyc"]["tool"] == "pycdc" and not by_path["sample.pyc"]["partial"]
    assert by_path["stealer/grab.pyc"]["partial"]
    assert by_path["stealer/grab.pyc"]["warnings"] == ["Unsupported opcode: X"]
    # pycdc failed on this one: the bytecode listing is shown instead.
    assert by_path["stealer/__init__.pyc"]["tool"] == "pycdas"
    assert by_path["stealer/__init__.pyc"]["bytecode"]


async def test_one_library_module_on_request(tools):
    tools(version="3.12")
    result = await pyinst_svc.analyse(BUNDLE, "requests/api.pyc")
    assert result["status"] == "ok"
    assert result["module"]["path"] == "requests/api.pyc" and result["module"]["group"] == "library"
    assert (await pyinst_svc.analyse(BUNDLE, "nope/missing.pyc"))["status"] == "error"
    for bad in ("../../etc/passwd.pyc", "/abs/path.pyc", "a.py", "x;rm.pyc", ""):
        assert (await pyinst_svc.analyse(BUNDLE, bad))["status"] == "error"


async def test_protector_is_named(tools):
    files = {
        "sample.pyc": b"..__pyarmor__(__name__, __file__, b'...')",
        "pyarmor_runtime_000000/pyarmor_runtime.so": b"\0",
    }
    tools(version="3.11", files=files)
    result = await pyinst_svc.analyse(BUNDLE)
    assert result["protections"] == ["PyArmor"]


async def test_plain_pyc_and_refusals(tools, monkeypatch):
    tools()
    result = await pyinst_svc.analyse(PYC38)
    assert result["status"] == "ok" and result["kind"] == "pyc"
    assert result["modules"][0]["tool"] == "uncompyle6"
    assert (await pyinst_svc.analyse(b"MZ" + b"\0" * 9000))["status"] == "error"
    monkeypatch.setattr(pyinst_svc.shutil, "which", lambda name: None)
    assert (await pyinst_svc.analyse(BUNDLE))["status"] == "not_available"
    monkeypatch.setattr(settings, "pyinst_enabled", False)
    assert (await pyinst_svc.analyse(BUNDLE))["status"] == "disabled"


async def test_unpacker_failure_is_reported(tools, monkeypatch):
    fake = tools()
    monkeypatch.setattr(
        pyinst_svc, "_run", lambda args, cwd, timeout: (1, "", "[!] Error: Unsupported pyinstaller")
    )
    result = await pyinst_svc.analyse(BUNDLE)
    assert result["status"] == "error" and "Unsupported pyinstaller" in result["error"]
    assert fake.calls == []


def test_grouping():
    assert pyinst_svc._group("json/decoder.pyc") == "stdlib"
    assert pyinst_svc._group("requests/api.pyc") == "library"
    assert pyinst_svc._group("stealer/grab.pyc") == "program"
    assert pyinst_svc._group("config.pyc") == "program"


def test_write_jail_refuses_writes_outside_its_folder(tmp_path):
    jail = pathlib.Path(__file__).parent.parent / "docker" / "pyjail.py"
    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "outside.txt"
    mods = tmp_path / "mods"
    mods.mkdir()
    (mods / "probe.py").write_text(
        "import os, sys\n"
        "target = sys.argv[1]\n"
        "results = []\n"
        "for label, fn in [\n"
        "    ('abs', lambda: open(target, 'w')),\n"
        "    ('dotdot', lambda: open(os.path.join('..', 'escape.txt'), 'wb')),\n"
        "    ('mkdir', lambda: os.makedirs(os.path.join(os.path.dirname(target), 'd', 'e'))),\n"
        "    ('inside', lambda: open('ok.txt', 'w').write('x')),\n"
        "    ('read', lambda: open(sys.argv[0] if os.path.exists(sys.argv[0]) else __file__).read(1)),\n"
        "]:\n"
        "    try:\n"
        "        fn(); results.append(label + '=allowed')\n"
        "    except PermissionError:\n"
        "        results.append(label + '=refused')\n"
        "print(' '.join(results))\n",
        encoding="utf-8",
    )
    env = {**os.environ, "PYTHONPATH": str(mods)}
    proc = subprocess.run(
        [sys.executable, str(jail), str(work), "probe", str(outside)],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split() == [
        "abs=refused",
        "dotdot=refused",
        "mkdir=refused",
        "inside=allowed",
        "read=allowed",
    ]
    assert not outside.exists() and not (tmp_path / "escape.txt").exists()
    assert (work / "ok.txt").read_text() == "x"


def test_lean_entry_drops_python_sources():
    from app import blobs

    entry = {
        "path": "/a.exe",
        "file_type": "pe",
        "is_pyinstaller": True,
        "python": {
            "status": "ok",
            "modules": [{"path": "a.pyc", "source": "print(1)", "tool": "pycdc"}],
        },
    }
    lean = blobs.lean_entry(entry)
    assert lean["python"]["modules"] == [{"path": "a.pyc", "tool": "pycdc"}]
