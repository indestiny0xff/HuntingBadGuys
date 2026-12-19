""".NET reversing: detect a managed file, deobfuscate it, decompile it to C#.

Three command-line tools from the Docker image are used:

- ``de4dot`` detects the obfuscator and cleans most of them;
- ``NETReactorSlayer.CLI`` cleans .NET Reactor;
- ``ilspycmd`` (ILSpy) decompiles the result to C#.

A sample is never executed. de4dot runs with the static string decrypter only
and is never given a decrypter method, and the Reactor Slayer in the image is
built with the step that loads the sample into the runtime removed (see the
Dockerfile). Strings or values that only the sample's own code could decrypt
therefore stay encrypted, and the result says so.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any

from ..config import settings

log = logging.getLogger(__name__)

ILSPY = "ilspycmd"
DE4DOT = "de4dot"
SLAYER = "NETReactorSlayer.CLI"

_MAX_CLASSES = 400  # decompiled files kept
_MAX_SRC_BYTES = 200_000  # characters kept per file
_MAX_TOTAL_BYTES = 12_000_000  # characters kept for one assembly
_MAX_OUTPUT_FILE = 150 * 1024 * 1024  # a tool may not write a larger file
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_DETECTED = re.compile(r"^Detected (.+?) \(", re.M)
_UNKNOWN = "Unknown Obfuscator"


def available() -> bool:
    return shutil.which(ILSPY) is not None


def tools() -> dict[str, bool]:
    return {name: shutil.which(name) is not None for name in (ILSPY, DE4DOT, SLAYER)}


# ── Detection ────────────────────────────────────────────────────────────────


def is_dotnet(data: bytes) -> bool:
    """True for a PE file with a CLR header (a managed EXE or DLL)."""
    try:
        if len(data) < 0x100 or data[:2] != b"MZ":
            return False
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if pe <= 0 or pe + 24 > len(data) or data[pe : pe + 4] != b"PE\0\0":
            return False
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x10B:  # PE32
            dirs = opt + 96
        elif magic == 0x20B:  # PE32+
            dirs = opt + 112
        else:
            return False
        count = struct.unpack_from("<I", data, dirs - 4)[0]
        if count <= 14 or dirs + 15 * 8 > len(data):
            return False
        rva, size = struct.unpack_from("<II", data, dirs + 14 * 8)
        return rva != 0 and size != 0
    except struct.error:
        return False


# ── Running a tool ───────────────────────────────────────────────────────────


def _limits() -> None:
    """Applied in the child before the tool starts: no huge output file, no
    core dump. (The address space is not capped: the .NET runtime reserves
    far more than it uses and would not start.)"""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_FSIZE, (_MAX_OUTPUT_FILE, _MAX_OUTPUT_FILE))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass


def _env(home: str) -> dict[str, str]:
    """A small environment for the tools: no proxy or secret of the server."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": home,
        "TMPDIR": home,
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1",
        "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1",
        "DOTNET_BUNDLE_EXTRACT_BASE_DIR": os.path.join(home, ".bundle"),
        "DOTNET_gcHeapHardLimit": hex(int(settings.dotnet_memory_mb) * 1024 * 1024),
        "TERM": "dumb",
    }
    if os.environ.get("DOTNET_ROOT"):
        env["DOTNET_ROOT"] = os.environ["DOTNET_ROOT"]
    return env


def _run(args: list[str], cwd: str, timeout: int) -> tuple[int, str]:
    """Run one tool. Returns (exit code, cleaned output); -1 on a timeout."""
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            env=_env(cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            preexec_fn=_limits if os.name == "posix" else None,
        )
    except subprocess.TimeoutExpired:
        return -1, f"timed out after {timeout}s"
    except OSError as exc:
        return -2, str(exc)
    text = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", "replace")
    return proc.returncode, _ANSI.sub("", text)


# ── Deobfuscation ────────────────────────────────────────────────────────────


def _detect(sample: str, cwd: str, timeout: int) -> str:
    """Obfuscator name reported by de4dot, '' when none or unknown."""
    if not shutil.which(DE4DOT):
        return ""
    code, out = _run([DE4DOT, "-d", sample], cwd, timeout)
    match = _DETECTED.search(out)
    if code != 0 or not match:
        return ""
    name = match.group(1).strip()
    return "" if name == _UNKNOWN else name


def _slayer_notes(out: str) -> list[str]:
    notes = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("[INFO]") and "Modules loaded" not in line and "Saved to" not in line:
            notes.append(line[6:].strip())
    return notes[:20]


def _de4dot_notes(out: str) -> list[str]:
    keep = ("Decrypted", "Removed", "Renaming", "Restored", "Dumping", "Inlined", "Fixed")
    return [ln.strip() for ln in out.splitlines() if ln.strip().startswith(keep)][:20]


def _clean(sample: str, obfuscator: str, cwd: str, timeout: int) -> dict[str, Any]:
    """Deobfuscate `sample`. Returns the tool used, its notes and the path of
    the cleaned file ('' when nothing was produced)."""
    attempts: list[str] = []
    if "reactor" in obfuscator.lower() and shutil.which(SLAYER):
        attempts.append(SLAYER)
    if shutil.which(DE4DOT):
        attempts.append(DE4DOT)
    errors: list[str] = []
    for tool in attempts:
        if tool == SLAYER:
            code, out = _run([SLAYER, sample, "--no-pause", "True"], cwd, timeout)
            base, ext = os.path.splitext(sample)
            cleaned = f"{base}_Slayed{ext}"
            notes = _slayer_notes(out)
            label = ".NET Reactor Slayer"
        else:
            cleaned = os.path.join(cwd, "cleaned.bin")
            # Static string decrypter only: the other types call the sample's code.
            code, out = _run(
                [DE4DOT, "--default-strtyp", "static", "-f", sample, "-o", cleaned], cwd, timeout
            )
            notes = _de4dot_notes(out)
            label = "de4dot"
        if code == 0 and os.path.isfile(cleaned) and os.path.getsize(cleaned) > 0:
            return {"tool": label, "notes": notes, "path": cleaned, "errors": errors}
        errors.append(f"{label}: {_tail(out)}")
    return {"tool": "", "notes": [], "path": "", "errors": errors}


def _tail(text: str, lines: int = 3) -> str:
    kept = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return " | ".join(kept[-lines:])[:400]


# ── Decompilation ────────────────────────────────────────────────────────────

_REF = re.compile(r'<(?:Reference|PackageReference)\s+Include="([^"]+)"')
_TFM = re.compile(r"<TargetFramework(?:Version)?>([^<]+)<")
_ASM = re.compile(r"<AssemblyName>([^<]+)<")


def _collect(outdir: str) -> dict[str, Any]:
    classes: list[dict[str, Any]] = []
    total = 0
    kept_chars = 0
    info: dict[str, Any] = {"assembly": "", "target_framework": "", "references": []}
    for root, _, files in os.walk(outdir):
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, outdir).replace(os.sep, "/")
            if fname.endswith(".csproj"):
                try:
                    with open(fpath, encoding="utf-8", errors="replace") as fh:
                        proj = fh.read(400_000)
                except OSError:
                    continue
                info["references"] = sorted({m.split(",")[0] for m in _REF.findall(proj)})[:200]
                tfm = _TFM.search(proj)
                asm = _ASM.search(proj)
                info["target_framework"] = tfm.group(1) if tfm else ""
                info["assembly"] = asm.group(1) if asm else ""
                continue
            if not fname.endswith(".cs"):
                continue
            total += 1
            if len(classes) >= _MAX_CLASSES or kept_chars >= _MAX_TOTAL_BYTES:
                continue
            try:
                with open(fpath, encoding="utf-8", errors="replace") as fh:
                    src = fh.read(_MAX_SRC_BYTES)
            except OSError:
                continue
            kept_chars += len(src)
            classes.append({"path": rel, "source": src, "lines": src.count("\n") + 1})
    # Top-level files first, the generated assembly attributes last.
    classes.sort(
        key=lambda c: (c["path"].startswith("Properties/"), c["path"].count("/"), c["path"])
    )
    info.update({"total_classes": total, "classes": classes})
    return info


def _resources(sample: str, cwd: str, timeout: int) -> list[str]:
    code, out = _run([ILSPY, "--list-resources", sample], cwd, timeout)
    if code != 0:
        return []
    return [ln.strip()[:200] for ln in out.splitlines() if ln.strip()][:200]


def _analyse_sync(data: bytes, timeout: int) -> dict[str, Any]:
    work = tempfile.mkdtemp(prefix="dotnet_")
    try:
        sample = os.path.join(work, "sample.bin")
        with open(sample, "wb") as fh:
            fh.write(data)
        os.chmod(sample, 0o600)  # never executable

        step = max(30, timeout // 3)
        obfuscator = _detect(sample, work, min(step, 120))
        deob: dict[str, Any] = {"tool": "", "notes": [], "errors": []}
        target = sample
        if obfuscator:
            deob = _clean(sample, obfuscator, work, step)
            target = deob.pop("path") or sample

        outdir = os.path.join(work, "src")
        os.mkdir(outdir)
        code, out = _run([ILSPY, "-p", "-o", outdir, target], work, step)
        result = _collect(outdir)
        if code == -1 and not result["classes"]:
            return {"status": "timeout", "error": f"ILSpy {out} (HUNTER_DOTNET_TIMEOUT)"}
        if not result["classes"]:
            if target != sample:
                # The cleaned file could not be decompiled: fall back to the original.
                shutil.rmtree(outdir, ignore_errors=True)
                os.mkdir(outdir)
                code, out = _run([ILSPY, "-p", "-o", outdir, sample], work, step)
                result = _collect(outdir)
                deob["errors"].append("the cleaned file could not be decompiled, original shown")
                deob["tool"] = ""
                target = sample
            if not result["classes"]:
                return {"status": "error", "error": _tail(out) or "ILSpy produced no source"}

        result.update(
            {
                "status": "ok",
                "obfuscator": obfuscator,
                "deobfuscated": bool(deob["tool"]),
                "deobfuscator": deob["tool"],
                "deobfuscation_notes": deob["notes"],
                "deobfuscation_errors": deob["errors"],
                "static_only": True,
                "resources": _resources(target, work, min(step, 60)),
                "size": len(data),
                "cleaned_size": os.path.getsize(target) if target != sample else None,
                "truncated": result["total_classes"] > len(result["classes"]),
            }
        )
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


async def analyse(data: bytes) -> dict[str, Any]:
    """Deobfuscate when needed, then decompile a .NET file to C#."""
    if not settings.dotnet_enabled:
        return {"status": "disabled", "error": ".NET analysis is disabled on this instance"}
    if not is_dotnet(data):
        return {"status": "error", "error": "Not a .NET file (no CLR header)"}
    if not available():
        return {"status": "not_available", "error": "ilspycmd not found in PATH"}
    timeout = max(60, int(settings.dotnet_timeout))
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_analyse_sync, data, timeout), timeout=timeout + 60
        )
    except TimeoutError:
        return {"status": "timeout", "error": f"timed out after {timeout}s (HUNTER_DOTNET_TIMEOUT)"}
    except Exception as exc:
        log.warning(".NET analysis failed: %r", exc)
        return {"status": "error", "error": str(exc)[:300]}
