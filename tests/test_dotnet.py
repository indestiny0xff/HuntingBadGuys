""".NET reversing: detection, the static-only rule, result shape."""

from __future__ import annotations

import os
import pathlib
import struct

import pytest

from app.config import settings
from app.services import dotnet_svc


def _pe(clr: bool, pe32plus: bool = False) -> bytes:
    """A minimal PE header, with or without a CLR data directory."""
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    opt = 0x80 + 24
    struct.pack_into("<H", data, opt, 0x20B if pe32plus else 0x10B)
    dirs = opt + (112 if pe32plus else 96)
    struct.pack_into("<I", data, dirs - 4, 16)
    if clr:
        struct.pack_into("<II", data, dirs + 14 * 8, 0x2008, 0x48)
    return bytes(data)


def test_detects_a_managed_pe():
    assert dotnet_svc.is_dotnet(_pe(True))
    assert dotnet_svc.is_dotnet(_pe(True, pe32plus=True))
    assert not dotnet_svc.is_dotnet(_pe(False))
    assert not dotnet_svc.is_dotnet(b"MZ" + b"\0" * 20)
    assert not dotnet_svc.is_dotnet(b"\x7fELF" + b"\0" * 600)
    assert not dotnet_svc.is_dotnet(b"")


class FakeTools:
    """Stands in for the three command-line tools."""

    def __init__(self, obfuscator="Unknown Obfuscator", slayer_ok=True, de4dot_ok=True):
        self.calls: list[list[str]] = []
        self.obfuscator = obfuscator
        self.slayer_ok = slayer_ok
        self.de4dot_ok = de4dot_ok

    def run(self, args, cwd, timeout):
        self.calls.append(list(args))
        tool = args[0]
        if tool == dotnet_svc.DE4DOT and "-d" in args:
            return 0, f"de4dot v3\n\nDetected {self.obfuscator} ({args[-1]})\n"
        if tool == dotnet_svc.SLAYER:
            if not self.slayer_ok:
                return 1, "[ERROR] Failed to load assembly."
            base, ext = os.path.splitext(args[1])
            pathlib.Path(f"{base}_Slayed{ext}").write_bytes(b"cleaned-by-slayer")
            return 0, "[INFO] 12 Strings decrypted.\n[INFO] Saved to: x\n"
        if tool == dotnet_svc.DE4DOT:
            if not self.de4dot_ok:
                return 1, "ERROR: could not clean"
            pathlib.Path(args[args.index("-o") + 1]).write_bytes(b"cleaned-by-de4dot")
            return 0, "Cleaning x\nDecrypted 4 strings\nRenaming all obfuscated symbols\n"
        if tool == dotnet_svc.ILSPY and "--list-resources" in args:
            return 0, "Demo.Resources.resources\n"
        if tool == dotnet_svc.ILSPY:
            out = pathlib.Path(args[args.index("-o") + 1])
            (out / "Demo").mkdir()
            (out / "Demo" / "Program.cs").write_text("namespace Demo;\nclass Program {}\n")
            (out / "Properties").mkdir()
            (out / "Properties" / "AssemblyInfo.cs").write_text("// attributes\n")
            (out / "Demo.csproj").write_text(
                "<Project><PropertyGroup><AssemblyName>Demo</AssemblyName>"
                "<TargetFramework>net48</TargetFramework></PropertyGroup>"
                '<ItemGroup><Reference Include="System.Net.Http, Version=4.0.0.0" /></ItemGroup>'
                "</Project>"
            )
            return 0, ""
        return 1, "unexpected"


@pytest.fixture
def tools(monkeypatch):
    def install(**kwargs):
        fake = FakeTools(**kwargs)
        monkeypatch.setattr(dotnet_svc, "_run", fake.run)
        monkeypatch.setattr(dotnet_svc.shutil, "which", lambda name: f"/usr/local/bin/{name}")
        monkeypatch.setattr(settings, "dotnet_enabled", True)
        return fake

    return install


async def test_clean_file_is_decompiled_without_deobfuscation(tools):
    fake = tools()
    result = await dotnet_svc.analyse(_pe(True))
    assert result["status"] == "ok"
    assert result["obfuscator"] == "" and not result["deobfuscated"]
    assert result["assembly"] == "Demo" and result["target_framework"] == "net48"
    assert result["references"] == ["System.Net.Http"]
    assert result["resources"] == ["Demo.Resources.resources"]
    assert [c["path"] for c in result["classes"]] == [
        "Demo/Program.cs",
        "Properties/AssemblyInfo.cs",
    ]
    assert "class Program" in result["classes"][0]["source"]
    assert not any(c[0] == dotnet_svc.SLAYER for c in fake.calls)
    assert sum(1 for c in fake.calls if c[0] == dotnet_svc.DE4DOT) == 1  # detection only


async def test_reactor_goes_to_the_slayer_and_others_to_de4dot(tools):
    fake = tools(obfuscator=".NET Reactor")
    result = await dotnet_svc.analyse(_pe(True))
    assert result["deobfuscator"] == ".NET Reactor Slayer"
    assert result["deobfuscation_notes"] == ["12 Strings decrypted."]
    ilspy = next(c for c in fake.calls if c[0] == dotnet_svc.ILSPY and "-p" in c)
    assert ilspy[-1].endswith("_Slayed.bin")

    fake = tools(obfuscator="SmartAssembly 6.9")
    result = await dotnet_svc.analyse(_pe(True))
    assert result["obfuscator"] == "SmartAssembly 6.9"
    assert result["deobfuscator"] == "de4dot" and result["deobfuscated"]
    assert "Decrypted 4 strings" in result["deobfuscation_notes"]


async def test_the_sample_is_never_given_to_a_dynamic_decrypter(tools):
    fake = tools(obfuscator="Babel .NET")
    await dotnet_svc.analyse(_pe(True))
    clean = next(c for c in fake.calls if c[0] == dotnet_svc.DE4DOT and "-o" in c)
    assert clean[clean.index("--default-strtyp") + 1] == "static"
    flat = " ".join(" ".join(c) for c in fake.calls)
    for forbidden in ("delegate", "emulate", "--strtok", "--default-strtok"):
        assert forbidden not in flat
    # The image builds Reactor Slayer with the step that loads the sample removed.
    dockerfile = (pathlib.Path(__file__).parent.parent / "Dockerfile").read_text(encoding="utf-8")
    assert "s/Info.UsesReflection = LoadAssembly();/Info.UsesReflection = false;/" in dockerfile
    assert "grep -q 'Info.UsesReflection = LoadAssembly();'" in dockerfile


async def test_failed_cleaning_falls_back(tools):
    fake = tools(obfuscator=".NET Reactor", slayer_ok=False)
    result = await dotnet_svc.analyse(_pe(True))
    assert result["deobfuscator"] == "de4dot"
    assert any(".NET Reactor Slayer" in e for e in result["deobfuscation_errors"])

    fake = tools(obfuscator=".NET Reactor", slayer_ok=False, de4dot_ok=False)
    result = await dotnet_svc.analyse(_pe(True))
    assert result["status"] == "ok" and not result["deobfuscated"]
    assert len(result["deobfuscation_errors"]) == 2
    assert fake.calls[-2][-1].endswith("sample.bin")  # the original was decompiled


async def test_refusals(tools, monkeypatch):
    tools()
    assert (await dotnet_svc.analyse(_pe(False)))["status"] == "error"
    monkeypatch.setattr(settings, "dotnet_enabled", False)
    assert (await dotnet_svc.analyse(_pe(True)))["status"] == "disabled"
    monkeypatch.setattr(settings, "dotnet_enabled", True)
    monkeypatch.setattr(dotnet_svc.shutil, "which", lambda name: None)
    assert (await dotnet_svc.analyse(_pe(True)))["status"] == "not_available"


def test_tools_get_a_bare_environment(monkeypatch):
    monkeypatch.setenv("HUNTER_JWT_SECRET", "x" * 40)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    env = dotnet_svc._env("/tmp/work")
    assert "HUNTER_JWT_SECRET" not in env and "HTTPS_PROXY" not in env
    assert env["HOME"] == "/tmp/work"


def test_lean_entry_drops_the_sources():
    from app import blobs

    entry = {
        "path": "/a.exe",
        "file_type": "pe",
        "is_dotnet": True,
        "dotnet": {
            "status": "ok",
            "classes": [{"path": "A.cs", "source": "class A {}", "lines": 1}],
        },
    }
    lean = blobs.lean_entry(entry)
    assert lean["is_dotnet"] and lean["dotnet"]["classes"] == [{"path": "A.cs", "lines": 1}]
