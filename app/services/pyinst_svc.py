"""Python reversing: unpack a PyInstaller program and decompile its bytecode.

Three command-line tools from the Docker image are used, each in its own
environment (they are GPL-3.0 programs, never imported by the application):

- ``pyinstxtractor-ng`` unpacks the executable (and decrypts an archive whose
  key is stored in the file, as PyInstaller did before version 6);
- ``uncompyle6`` decompiles bytecode up to Python 3.8;
- ``pycdc`` decompiles newer bytecode, ``pycdas`` lists the bytecode itself.

Nothing is executed: unpacking reads an archive and the decompilers read
bytecode. The unpacker writes files named by the sample, so the image starts
it through ``docker/pyjail.py``, which refuses any write outside the working
folder.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

from ..config import settings

log = logging.getLogger(__name__)

UNPACK = "pyinstxtractor-ng"
UNCOMPYLE = "uncompyle6"
PYCDC = "pycdc"
PYCDAS = "pycdas"

_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
_MAX_AUTO = 60  # modules decompiled without being asked
_MAX_SRC = 200_000  # characters kept per module
_MAX_LISTED = 1500  # library and file names kept
_MAX_OUTPUT_FILE = 300 * 1024 * 1024
_MAX_MEMORY = 3 * 1024 * 1024 * 1024
_STEP = 45  # seconds for one decompiler run
_BOOTSTRAP = re.compile(r"^(pyiboot\d*_|pyimod\d*_|pyi_rth_|struct$)")
_MODULE_PATH = re.compile(r"^[A-Za-z0-9_./\- ]{1,300}\.pyc$")

# Packages that are not the program itself. The standard library comes from
# the interpreter; the rest are packages commonly bundled by PyInstaller.
_THIRD_PARTY = frozenset(
    [
        "setuptools",
        "pkg_resources",
        "_distutils_hack",
        "distutils",
        "pip",
        "wheel",
        "packaging",
        "importlib_metadata",
        "importlib_resources",
        "zipp",
        "jaraco",
        "more_itertools",
        "platformdirs",
        "typing_extensions",
        "six",
        "attr",
        "attrs",
        "requests",
        "urllib3",
        "certifi",
        "idna",
        "charset_normalizer",
        "chardet",
        "httpx",
        "httpcore",
        "h11",
        "h2",
        "anyio",
        "sniffio",
        "aiohttp",
        "aiosignal",
        "yarl",
        "multidict",
        "frozenlist",
        "async_timeout",
        "websockets",
        "websocket",
        "socks",
        "sockshandler",
        "cryptography",
        "Crypto",
        "Cryptodome",
        "nacl",
        "bcrypt",
        "rsa",
        "pyasn1",
        "pyasn1_modules",
        "jwt",
        "OpenSSL",
        "cffi",
        "_cffi_backend",
        "pycparser",
        "numpy",
        "pandas",
        "PIL",
        "cv2",
        "psutil",
        "win32api",
        "win32con",
        "win32com",
        "win32ctypes",
        "pywintypes",
        "pythoncom",
        "pywin32_system32",
        "win32",
        "comtypes",
        "wmi",
        "yaml",
        "simplejson",
        "ujson",
        "orjson",
        "bs4",
        "soupsieve",
        "lxml",
        "html5lib",
        "colorama",
        "tqdm",
        "click",
        "rich",
        "pygments",
        "markdown_it",
        "mdurl",
        "jinja2",
        "markupsafe",
        "flask",
        "werkzeug",
        "itsdangerous",
        "discord",
        "telegram",
        "telebot",
        "pyrogram",
        "telethon",
        "pynput",
        "pyautogui",
        "pyscreeze",
        "pytweening",
        "pymsgbox",
        "mouseinfo",
        "pyperclip",
        "keyboard",
        "mouse",
        "browser_cookie3",
        "pycryptodome",
        "paramiko",
        "scp",
        "dns",
        "dateutil",
        "pytz",
        "tzdata",
        "google",
        "protobuf",
        "grpc",
        "boto3",
        "botocore",
        "s3transfer",
        "jmespath",
        "pydantic",
        "pydantic_core",
        "annotated_types",
        "sqlalchemy",
        "pymysql",
        "psycopg2",
        "redis",
        "pymongo",
        "bson",
        "gridfs",
        "selenium",
        "trio",
        "outcome",
        "wsproto",
        "sortedcontainers",
        "cloudscraper",
        "requests_toolbelt",
        "pyparsing",
        "tomli",
        "tomllib_w",
        "dotenv",
        "mss",
        "screeninfo",
        "zmq",
        "tornado",
        "xdis",
        "spark_parser",
        "uncompyle6",
        "pyinstaller",
        "PyInstaller",
        "altgraph",
    ]
)
_STDLIB = frozenset(getattr(sys, "stdlib_module_names", ())) | {
    "asynchat",
    "asyncore",
    "distutils",
    "imp",
    "smtpd",
    "_bootlocale",
    "sre_compile",
    "sre_constants",
    "sre_parse",
}
_PROTECTIONS = (("PyArmor", (b"__pyarmor__", b"pyarmor_runtime", b"PY000", b"pytransform")),)


def available() -> bool:
    return shutil.which(UNPACK) is not None and bool(shutil.which(PYCDC) or shutil.which(UNCOMPYLE))


def tools() -> dict[str, bool]:
    return {name: shutil.which(name) is not None for name in (UNPACK, UNCOMPYLE, PYCDC, PYCDAS)}


# ── Detection ────────────────────────────────────────────────────────────────


def is_pyinstaller(data: bytes) -> bool:
    """True when the file carries a PyInstaller archive (its cookie)."""
    return len(data) > 4096 and data.rfind(_COOKIE) != -1


def is_pyc(data: bytes) -> bool:
    """True for compiled Python bytecode (a .pyc header followed by a code object)."""
    if len(data) < 20 or data[2:4] != b"\r\n":
        return False
    magic = int.from_bytes(data[:2], "little")
    if not (3000 <= magic <= 4200 or 20000 <= magic <= 63000):
        return False
    # The marshalled code object follows an 8, 12 or 16 byte header.
    return any(data[offset : offset + 1] in (b"c", b"\xe3") for offset in (8, 12, 16))


# ── Running a tool ───────────────────────────────────────────────────────────


def _limits() -> None:
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_FSIZE, (_MAX_OUTPUT_FILE, _MAX_OUTPUT_FILE))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (_MAX_MEMORY, _MAX_MEMORY))
    except Exception:
        pass


def _run(args: list[str], cwd: str, timeout: int) -> tuple[int, str, str]:
    """Run one tool with a bare environment. Returns (code, stdout, stderr);
    code -1 on a timeout, -2 when the tool could not start."""
    env = {"PATH": os.environ.get("PATH", ""), "HOME": cwd, "TMPDIR": cwd, "PYTHONUTF8": "1"}
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            preexec_fn=_limits if os.name == "posix" else None,
        )
    except subprocess.TimeoutExpired:
        return -1, "", f"timed out after {timeout}s"
    except OSError as exc:
        return -2, "", str(exc)
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", "replace"),
        proc.stderr.decode("utf-8", "replace"),
    )


# ── Decompiling one module ───────────────────────────────────────────────────


def _version_tuple(version: str) -> tuple[int, int]:
    match = re.match(r"(\d+)\.(\d+)", version or "")
    return (int(match.group(1)), int(match.group(2))) if match else (0, 0)


def _decompile(pyc: str, cwd: str, version: str = "") -> dict[str, Any]:
    """Source of one .pyc: uncompyle6 when the version allows, else pycdc,
    else the bytecode listing. `partial` marks a source the tool warned about."""
    ver = _version_tuple(version)
    if shutil.which(UNCOMPYLE) and (ver == (0, 0) or ver <= (3, 8)):
        code, out, _ = _run([UNCOMPYLE, pyc], cwd, _STEP)
        if code == 0 and "# okay decompiling" in out:
            return {"tool": "uncompyle6", "partial": False, "source": out[:_MAX_SRC]}
    if shutil.which(PYCDC):
        code, out, err = _run([PYCDC, pyc], cwd, _STEP)
        body = [ln for ln in out.splitlines() if ln.strip() and not ln.startswith("#")]
        if code == 0 and body:
            warnings = sorted({ln.strip()[:160] for ln in err.splitlines() if ln.strip()})
            partial = bool(warnings) or "WARNING: Decompyle incomplete" in out
            return {
                "tool": "pycdc",
                "partial": partial,
                "warnings": warnings[:8],
                "source": out[:_MAX_SRC],
            }
    if shutil.which(PYCDAS):
        code, out, _ = _run([PYCDAS, pyc], cwd, _STEP)
        if code == 0 and out.strip():
            return {"tool": "pycdas", "partial": True, "bytecode": True, "source": out[:_MAX_SRC]}
    return {"tool": "", "partial": True, "source": "", "error": "could not be decompiled"}


def _protections(blob: bytes) -> list[str]:
    return [name for name, marks in _PROTECTIONS if any(mark in blob for mark in marks)]


# ── PyInstaller bundle ───────────────────────────────────────────────────────


def _group(module: str) -> str:
    top = module.split("/", 1)[0].removesuffix(".pyc")
    if top in _STDLIB or (top.startswith("_") and top.lstrip("_") in _STDLIB):
        return "stdlib"
    if top in _THIRD_PARTY:
        return "library"
    return "program"


def _parse_log(text: str) -> dict[str, Any]:
    def find(pattern: str) -> str:
        match = re.search(pattern, text)
        return match.group(1).strip() if match else ""

    return {
        "python_version": find(r"Python version: ([\d.]+)"),
        "pyinstaller_version": find(r"Pyinstaller version: (.+)"),
        "entry_points": re.findall(r"Possible entry point: (\S+)", text),
        "encrypted": bool(re.search(r"Encrypted: Yes|encrypted", text)),
        "warnings": [
            ln.strip()[4:].strip()[:200] for ln in text.splitlines() if ln.strip().startswith("[!]")
        ][:20],
        "ok": "Successfully extracted" in text,
    }


def _unpack(sample: str, work: str, timeout: int) -> tuple[dict[str, Any], str]:
    code, out, err = _run([UNPACK, sample], work, timeout)
    info = _parse_log(out + "\n" + err)
    extracted = sample + "_extracted"
    if not os.path.isdir(extracted):
        reason = (
            "timed out" if code == -1 else (err.strip().splitlines() or ["no archive found"])[-1]
        )
        info["error"] = f"pyinstxtractor-ng: {reason[:300]}"
        return info, ""
    return info, extracted


def _walk(extracted: str) -> tuple[list[str], list[dict[str, Any]]]:
    """(.pyc paths relative to the extraction folder, the other files)."""
    pycs: list[str] = []
    others: list[dict[str, Any]] = []
    for root, _, files in os.walk(extracted):
        for fname in files:
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, extracted).replace(os.sep, "/")
            if fname.endswith(".pyc"):
                pycs.append(rel)
            elif len(others) < _MAX_LISTED and not fname.endswith(".pyz"):
                try:
                    others.append({"path": rel, "size": os.path.getsize(full)})
                except OSError:
                    pass
    return sorted(pycs), sorted(others, key=lambda f: f["path"])


def _module_name(rel: str) -> str:
    """'PYZ.pyz_extracted/pkg/mod.pyc' -> 'pkg/mod.pyc'."""
    parts = rel.split("/")
    return "/".join(parts[1:]) if parts[0].endswith("_extracted") and len(parts) > 1 else rel


def _read(path: str, limit: int = 4_000_000) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def _one(extracted: str, rel: str, name: str, group: str, work: str, version: str) -> dict:
    full = os.path.join(extracted, rel)
    result = _decompile(full, work, version)
    src = result.get("source", "")
    return {
        "path": name,
        "group": group,
        "size": os.path.getsize(full) if os.path.isfile(full) else 0,
        "lines": src.count("\n") + 1 if src else 0,
        **result,
    }


def _bundle_sync(data: bytes, timeout: int, module: str | None) -> dict[str, Any]:
    work = tempfile.mkdtemp(prefix="pyinst_")
    deadline = time.monotonic() + timeout
    try:
        sample = os.path.join(work, "sample.bin")
        with open(sample, "wb") as fh:
            fh.write(data)
        os.chmod(sample, 0o600)  # never executable
        info, extracted = _unpack(sample, work, max(30, timeout // 2))
        if not extracted:
            return {"status": "error", **info}
        pycs, others = _walk(extracted)
        version = info["python_version"]
        by_name = {_module_name(rel): rel for rel in pycs}

        if module is not None:  # one module asked for by name
            rel = by_name.get(module)
            if rel is None:
                return {"status": "error", "error": "No such module in this program"}
            return {
                "status": "ok",
                "module": _one(extracted, rel, module, _group(module), work, version),
            }

        entry_names = [
            e for e in info["entry_points"] if not _BOOTSTRAP.match(e.removesuffix(".pyc"))
        ]
        top_level = [rel for rel in pycs if "/" not in rel]
        wanted: list[tuple[str, str]] = []  # (name, group)
        for rel in top_level:
            base = rel.removesuffix(".pyc")
            if rel in entry_names:
                wanted.append((rel, "entry"))
            elif not _BOOTSTRAP.match(base) and _group(rel) == "program":
                wanted.append((rel, "program"))
        libraries: list[str] = []
        for name in sorted(by_name):
            if by_name[name] in top_level:
                continue
            if _group(name) == "program":
                wanted.append((name, "program"))
            else:
                libraries.append(name)

        modules: list[dict[str, Any]] = []
        skipped: list[str] = []
        protections: set[str] = set()
        for name, group in wanted:
            rel = by_name[name]
            protections.update(_protections(_read(os.path.join(extracted, rel))))
            if len(modules) >= _MAX_AUTO or time.monotonic() > deadline:
                skipped.append(name)
                continue
            modules.append(_one(extracted, rel, name, group, work, version))
        for other in others:
            base = other["path"].rsplit("/", 1)[-1].lower()
            if base.startswith(("pytransform", "pyarmor_runtime")):
                protections.add("PyArmor")

        return {
            "status": "ok",
            "kind": "pyinstaller",
            "python_version": version,
            "pyinstaller_version": info["pyinstaller_version"],
            "entry_points": entry_names,
            "encrypted": info["encrypted"],
            "protections": sorted(protections),
            "warnings": info["warnings"],
            "modules": modules,
            "not_decompiled": skipped[:_MAX_LISTED],
            "libraries": libraries[:_MAX_LISTED],
            "library_count": len(libraries),
            "files": others,
            "total_modules": len(pycs),
            "size": len(data),
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _pyc_sync(data: bytes) -> dict[str, Any]:
    work = tempfile.mkdtemp(prefix="pyc_")
    try:
        sample = os.path.join(work, "module.pyc")
        with open(sample, "wb") as fh:
            fh.write(data)
        os.chmod(sample, 0o600)
        result = _decompile(sample, work)
        src = result.get("source", "")
        module = {
            "path": "module.pyc",
            "group": "entry",
            "size": len(data),
            "lines": src.count("\n") + 1 if src else 0,
            **result,
        }
        version = re.search(r"\(Python ([\d.]+)\)|bytecode version base ([\d.]+)", src)
        return {
            "status": "ok" if src else "error",
            "kind": "pyc",
            "python_version": (version.group(1) or version.group(2)) if version else "",
            "pyinstaller_version": "",
            "entry_points": ["module.pyc"],
            "encrypted": False,
            "protections": _protections(data),
            "warnings": [],
            "modules": [module] if src else [],
            "not_decompiled": [],
            "libraries": [],
            "library_count": 0,
            "files": [],
            "total_modules": 1,
            "size": len(data),
            **({} if src else {"error": "The bytecode could not be read by any decompiler"}),
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


async def analyse(data: bytes, module: str | None = None) -> dict[str, Any]:
    """Unpack and decompile a PyInstaller program or a .pyc file. With
    `module`, decompile only that module of the bundle (a library, usually)."""
    if not settings.pyinst_enabled:
        return {"status": "disabled", "error": "Python analysis is disabled on this instance"}
    bundle = is_pyinstaller(data)
    if not bundle and not is_pyc(data):
        return {"status": "error", "error": "Not a PyInstaller program or a .pyc file"}
    if module is not None and (not bundle or not _MODULE_PATH.match(module) or ".." in module):
        return {"status": "error", "error": "Invalid module name"}
    if not (shutil.which(PYCDC) or shutil.which(UNCOMPYLE)) or (
        bundle and not shutil.which(UNPACK)
    ):
        return {"status": "not_available", "error": "Python reversing tools not found in PATH"}
    timeout = max(60, int(settings.pyinst_timeout))
    try:
        work = (
            asyncio.to_thread(_bundle_sync, data, timeout, module)
            if bundle
            else asyncio.to_thread(_pyc_sync, data)
        )
        return await asyncio.wait_for(work, timeout=timeout + 90)
    except TimeoutError:
        return {"status": "timeout", "error": f"timed out after {timeout}s (HUNTER_PYINST_TIMEOUT)"}
    except Exception as exc:
        log.warning("Python analysis failed: %r", exc)
        return {"status": "error", "error": str(exc)[:300]}
