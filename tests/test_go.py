"""Go reversing with GoReSym: detection, the never-run rule, result shape."""

from __future__ import annotations

import json
import pathlib
import re

import pytest

from app.config import settings
from app.services import go_svc

ROOT = pathlib.Path(__file__).resolve().parent.parent

_RAW = {
    "Version": "1.22.3",
    "BuildId": "abc/def",
    "Arch": "amd64",
    "OS": "linux",
    "TabMeta": {"VA": 1, "Version": "1.20"},
    "BuildInfo": {
        "GoVersion": "go1.22.3",
        "Path": "example.test/stealer",
        "Main": {"Path": "example.test/stealer", "Version": "(devel)"},
        "Deps": [
            {"Path": "github.com/acme/tgbot", "Version": "v1.2.3", "Sum": "h1:x", "Replace": None}
        ],
        "Settings": [{"Key": "vcs.revision", "Value": "0123456789abcdef"}],
    },
    "UserFunctions": [
        {"Start": 4198400, "End": 4198500, "PackageName": "main", "FullName": "main.main"},
        {
            "Start": 4198600,
            "End": 4198700,
            "PackageName": "example.test/stealer/grab",
            "FullName": "example.test/stealer/grab.Cookies",
        },
        {
            "Start": 4198800,
            "End": 4198900,
            "PackageName": "github.com/acme/tgbot",
            "FullName": "github.com/acme/tgbot.Send",
        },
        {
            "Start": 4199000,
            "End": 4199100,
            "PackageName": "internal/cpu",
            "FullName": "internal/cpu.Init",
        },
    ],
    "StdFunctions": [
        {"Start": 1, "End": 2, "PackageName": "net/http", "FullName": "net/http.Get"},
        {"Start": 3, "End": 4, "PackageName": "net/http", "FullName": "net/http.Post"},
        {"Start": 5, "End": 6, "PackageName": "os/exec", "FullName": "os/exec.Command"},
    ],
    "Types": [
        {
            "VA": 100,
            "Str": "grab.Config",
            "Kind": "Struct",
            "Reconstructed": "type grab.Config struct { Token string }",
        },
        {"VA": 200, "Str": "*fs.PathError", "Kind": "Pointer", "Reconstructed": "type ..."},
    ],
    "Interfaces": [{"VA": 300, "Str": "io.Writer", "Kind": "Interface", "Reconstructed": "i"}],
    "Files": ["/home/dev/stealer/main.go", "/usr/local/go/src/runtime/proc.go"],
    "Strings": [{"Str": "https://api.telegram.example/bot", "Start": 500}],
}


def _elf(marker: bytes = b"\xff Go buildinf:") -> bytes:
    return b"\x7fELF" + bytes(5000) + marker + bytes(200)


def test_detection_needs_an_executable_with_go_marks():
    assert go_svc.is_go(_elf())
    assert go_svc.is_go(b"MZ" + bytes(5000) + b".gopclntab" + bytes(10))
    assert not go_svc.is_go(_elf(b"nothing here"))
    assert not go_svc.is_go(b"text " + bytes(5000) + b"\xff Go buildinf:")  # not an executable
    assert not go_svc.is_go(b"\x7fELF" + b"runtime.goexit")  # too small to be a program


def test_result_shape_groups_the_code_and_counts_the_standard_library():
    out = go_svc._shape(_RAW, 1234)
    assert out["status"] == "ok" and out["go_version"] == "1.22.3"
    assert out["module"] == "example.test/stealer" and out["os"] == "linux"
    assert out["dependencies"][0] == {
        "path": "github.com/acme/tgbot",
        "version": "v1.2.3",
        "sum": "h1:x",
        "replaced_by": "",
    }
    groups = {f["name"]: f["group"] for f in out["go_symbols"]["functions"]}
    assert groups == {
        "main.main": "main",
        "example.test/stealer/grab.Cookies": "main",
        "github.com/acme/tgbot.Send": "dependency",
    }
    assert out["go_symbols"]["functions"][0]["start"].startswith("0x")
    assert out["main_function_count"] == 2 and out["std_function_count"] == 4
    assert {"name": "internal/cpu", "functions": 1} in out["std_packages"]
    assert {"name": "net/http", "functions": 2} in out["std_packages"]
    kinds = {t["name"]: t["group"] for t in out["go_symbols"]["types"]}
    assert kinds == {"grab.Config": "main", "*fs.PathError": "other"}
    assert out["go_symbols"]["interfaces"][0]["group"] == "other"  # io.Writer
    assert out["go_symbols"]["strings"][0]["text"].startswith("https://api.telegram")
    assert not out["names_look_obfuscated"]


def test_obfuscated_names_are_flagged():
    raw = {
        "Version": "1.22",
        "TabMeta": {"Version": "1.20"},
        "UserFunctions": [{"Start": 1, "End": 2, "PackageName": "a1B2c3", "FullName": "a1B2c3.x"}],
    }
    assert go_svc._shape(raw, 1)["names_look_obfuscated"]


def test_search_finds_functions_types_and_strings():
    out = go_svc._shape(_RAW, 1)
    found = go_svc.search(out, "grab")
    assert [f["name"] for f in found["functions"]] == ["example.test/stealer/grab.Cookies"]
    assert found["types"][0]["name"] == "grab.Config"
    assert go_svc.search(out, "telegram")["strings"]
    assert go_svc.search(out, "main.go")["files"] == ["/home/dev/stealer/main.go"]


@pytest.fixture
def fake_tool(monkeypatch):
    """GoReSym replaced by a script: records its command line, writes JSON."""
    calls: list[dict] = []

    def install(payload, code: int = 0):
        def run(args, **kw):
            calls.append({"args": args, "env": kw.get("env"), "stdin": kw.get("stdin")})
            kw["stdout"].write(json.dumps(payload).encode())

            class Proc:
                returncode = code
                stderr = b""

            return Proc()

        monkeypatch.setattr(go_svc.shutil, "which", lambda name: "/usr/local/bin/" + name)
        monkeypatch.setattr(go_svc.subprocess, "run", run)
        return calls

    return install


async def test_the_tool_is_given_the_file_to_read_and_nothing_else(fake_tool, monkeypatch):
    monkeypatch.setenv("HUNTER_JWT_SECRET", "x" * 40)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    calls = fake_tool(_RAW)
    out = await go_svc.analyse(_elf())
    assert out["status"] == "ok" and out["function_count"] == 3
    (call,) = calls
    assert call["args"][0] == "GoReSym" and call["args"][-1].endswith("sample.bin")
    assert set(call["args"][1:-1]) == {"-t", "-d", "-p", "-strings"}
    assert "HUNTER_JWT_SECRET" not in call["env"] and "HTTPS_PROXY" not in call["env"]
    assert call["stdin"] == go_svc.subprocess.DEVNULL


async def test_refusals(fake_tool, monkeypatch):
    fake_tool({"error": "Failed to parse file: no valid pclntab found"}, code=1)
    out = await go_svc.analyse(_elf())
    assert out["status"] == "error" and "Not a Go program" in out["error"]
    assert (await go_svc.analyse(b"plain text"))["status"] == "error"
    monkeypatch.setattr(settings, "go_enabled", False)
    assert (await go_svc.analyse(_elf()))["status"] == "disabled"
    monkeypatch.setattr(settings, "go_enabled", True)
    monkeypatch.setattr(go_svc.shutil, "which", lambda name: None)
    assert (await go_svc.analyse(_elf()))["status"] == "not_available"


def test_the_service_never_runs_the_sample():
    """Only GoReSym is started, and the sample is written read-only."""
    source = (ROOT / "app/services/go_svc.py").read_text(encoding="utf-8")
    assert source.count("subprocess.run(") == 1 and "[GORESYM," in source
    assert "os.chmod(sample, 0o400)" in source
    assert "shell=True" not in source


def test_lean_entry_drops_the_long_lists():
    from app import blobs

    entry = {"path": "/a", "file_type": "elf", "is_go": True, "go": go_svc._shape(_RAW, 1)}
    lean = blobs.lean_entry(entry)
    assert "go_symbols" not in lean["go"]
    assert lean["go"]["module"] == "example.test/stealer" and lean["go"]["packages"]


def test_the_image_checks_the_download():
    docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^ARG GORESYM_VERSION=\d+\.\d+\.\d+$", docker, re.M)
    assert re.search(r"^ARG GORESYM_SHA256=[0-9a-f]{64}$", docker, re.M)
    assert 'echo "${GORESYM_SHA256}  /tmp/goresym.zip" | sha256sum -c -' in docker


def test_agent_gets_a_summary_without_the_long_lists():
    from app.llm import context as ctx

    entry = {"path": "/a", "file_type": "elf", "is_go": True}
    assert "not recovered yet" in ctx.file_brief(entry)["go"]["note"]
    entry["go"] = go_svc._shape(_RAW, 1)
    summary = ctx.file_brief(entry)["go"]
    assert summary["module"] == "example.test/stealer"
    assert "github.com/acme/tgbot v1.2.3" in summary["dependencies"]
    assert "main.main" in summary["own_functions"] and "os/exec" in summary["standard_library_used"]
    assert "go_symbols" not in summary
