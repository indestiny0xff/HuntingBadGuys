"""Unpacking installers and archives: NSIS, Inno Setup, MSI, CAB,
self-extracting programs, 7z, tar and compressed files.

The idea, and the list of formats, come from Universal Extractor 2
(https://github.com/Bioruebe/UniExtract2). That program is a Windows
interface in front of many extractors, and for some formats it starts the
installer itself, so it cannot be used here. What runs here are the open
engines it relies on for these formats, which only read the file:

- 7-Zip (``7z x``) for NSIS, CAB, self-extracting programs and archives;
- innoextract for Inno Setup;
- msiextract (msitools) for MSI packages.

The sample is never executed. It is written read-only in a folder of its own,
the tool runs with a bare environment, limits and a timeout, the folder it
writes to is watched while it works (size and number of files), and only
regular files that really sit inside that folder are read back: links and
anything that points outside are ignored.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import shutil
import stat
import subprocess
import tempfile
import time
from typing import Any

from ..config import settings

log = logging.getLogger(__name__)

SEVENZIP = "7z"
INNOEXTRACT = "innoextract"
MSIEXTRACT = "msiextract"

_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
# CLSID of the root storage of an MSI package ({000C1084-0000-0000-C000-000000000046}).
_MSI_CLSID = b"\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
_SEVENZ = b"7z\xbc\xaf\x27\x1c"
_SCAN = 16 * 1024 * 1024  # how far the installer marks are looked for

LABELS = {
    "nsis": "NSIS installer",
    "inno": "Inno Setup installer",
    "msi": "Windows Installer package (MSI)",
    "cab": "Cabinet archive",
    "sfx": "Self-extracting archive",
    "7z": "7z archive",
    "zip": "Zip archive",
    "tar": "Tar archive",
    "gzip": "Gzip file",
    "xz": "XZ file",
    "bzip2": "Bzip2 file",
}
_TOOL = {"inno": "innoextract", "msi": "msiextract"}  # the others: 7-Zip

_MAX_FILES = 5000  # files one package may hold before the tool is stopped
_MAX_LISTED = 600  # files described in the result
_MAX_ANALYSED = 30  # files handed back for analysis
_INTERESTING_EXT = frozenset(
    [
        "exe",
        "dll",
        "sys",
        "scr",
        "com",
        "cpl",
        "ocx",
        "msi",
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "wsh",
        "hta",
        "lnk",
        "jar",
        "class",
        "py",
        "pyc",
        "sh",
        "elf",
        "so",
        "bin",
        "dat",
        "doc",
        "docm",
        "docx",
        "xls",
        "xlsm",
        "xlsx",
        "ppt",
        "pptm",
        "rtf",
        "pdf",
        "nsi",
        "iss",
        "inf",
        "reg",
        "url",
        "xml",
        "json",
        "ini",
        "cfg",
        "conf",
        "txt",
    ]
)
_EXEC_MAGIC = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa")


def kind(data: bytes, name: str = "") -> str:
    """Which kind of package this is, or '' when there is nothing to unpack."""
    if not data:
        return ""
    head = data[:8]
    lower = name.lower()
    if head.startswith(b"MZ"):
        body = data[:_SCAN]
        if b"Inno Setup Setup Data" in body or b"Inno Setup Messages" in body:
            return "inno"
        if b"NullsoftInst" in body or b"Nullsoft.NSIS" in body:
            return "nsis"
        # A program that carries an archive after its code.
        tail = data[4096:_SCAN]
        if _SEVENZ in tail or b"Rar!\x1a\x07" in tail or b"MSCF\x00\x00\x00\x00" in tail:
            return "sfx"
        return ""
    if head == _OLE:
        if lower.endswith((".msi", ".msp", ".msm")) or _MSI_CLSID in data[:_SCAN]:
            return "msi"
        return ""
    if head.startswith(b"MSCF"):
        return "cab"
    if head.startswith(_SEVENZ):
        return "7z"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"BZh") and data[3:4].isdigit():
        return "bzip2"
    if data[257:262] == b"ustar":
        return "tar"
    return ""


def available(package: str) -> bool:
    tool = {"inno": INNOEXTRACT, "msi": MSIEXTRACT}.get(package, SEVENZIP)
    return shutil.which(tool) is not None


def _env(home: str) -> dict[str, str]:
    """A small environment for the tool: no proxy or secret of the server."""
    return {"PATH": os.environ.get("PATH", ""), "HOME": home, "TMPDIR": home, "TERM": "dumb"}


def _limits() -> None:  # pragma: no cover - runs in the child process
    import resource

    cap = max(1, int(settings.unpack_max_mb)) * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    cpu = max(10, int(settings.unpack_timeout))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 5))


def command(package: str, sample: str, out_dir: str, password: str = "") -> list[str]:
    """The one command started for a package. Always an argument list, and
    always a tool that reads the file: nothing here starts the sample."""
    if package == "inno":
        return [INNOEXTRACT, "--silent", "--extract", "--output-dir", out_dir, sample]
    if package == "msi":
        return [MSIEXTRACT, "--directory", out_dir, sample]
    # -p is always given so 7-Zip never waits for one on a protected archive.
    return [SEVENZIP, "x", "-y", "-bd", "-bso0", "-bsp0", f"-p{password}", f"-o{out_dir}", sample]


def _usage(folder: str) -> tuple[int, int]:
    """(bytes, files) written under a folder so far, links not followed."""
    total = count = 0
    for root, _dirs, files in os.walk(folder, followlinks=False):
        for name in files:
            try:
                info = os.lstat(os.path.join(root, name))
            except OSError:
                continue
            count += 1
            total += info.st_size
    return total, count


def _run(cmd: list[str], cwd: str, out_dir: str, timeout: int) -> tuple[int, str]:
    """Start the tool and watch what it writes. Returns (exit code, note):
    -1 timeout, -2 could not start, -3 stopped because it wrote too much."""
    cap = max(1, int(settings.unpack_max_mb)) * 1024 * 1024
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=_env(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            preexec_fn=_limits if os.name == "posix" else None,
        )
    except OSError as exc:
        return -2, str(exc)
    deadline = time.monotonic() + timeout
    note = ""
    code: int | None = None
    while True:
        try:
            code = proc.wait(timeout=0.4)
            break
        except subprocess.TimeoutExpired:
            pass
        size, count = _usage(out_dir)
        if size > cap or count > _MAX_FILES:
            note = (
                f"stopped: the package unpacks to more than {settings.unpack_max_mb} MB "
                f"or {_MAX_FILES} files (HUNTER_UNPACK_MAX_MB)"
            )
            code = -3
        elif time.monotonic() > deadline:
            note = f"timed out after {timeout}s (HUNTER_UNPACK_TIMEOUT)"
            code = -1
        if code is not None:
            proc.kill()
            proc.wait()
            break
    err = b""
    if proc.stderr is not None:
        err = proc.stderr.read()[-600:]
        proc.stderr.close()
    return code, note or err.decode("utf-8", "replace").strip()


def _clean(rel: str) -> str:
    """A member name safe to show and to use in a path of the result."""
    parts = []
    for part in rel.replace("\\", "/").split("/"):
        part = "".join(ch if ch.isprintable() and ch not in '<>:"|?*!' else "_" for ch in part)
        part = part.strip(". ")[:120]
        if part and part not in (".", ".."):
            parts.append(part)
    return "/".join(parts[:12]) or "file"


def _interest(name: str, head: bytes) -> int:
    """Lower is more worth analysing: programs first, then scripts and documents."""
    if any(head.startswith(m) for m in _EXEC_MAGIC):
        return 0
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in _INTERESTING_EXT:
        return 1
    return 2


def harvest(
    out_dir: str, file_cap: int
) -> tuple[list[dict[str, Any]], list[tuple[int, bytes]], bool]:
    """Read back what the tool wrote: (files, payloads, truncated). Only
    regular files inside ``out_dir`` count; a link is never followed."""
    root = os.path.realpath(out_dir)
    found: list[tuple[str, str, int]] = []
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
        for name in names:
            full = os.path.join(base, name)
            try:
                info = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue  # a link, a device, a pipe: not content
            if os.path.commonpath([root, os.path.realpath(full)]) != root:
                continue
            found.append((os.path.relpath(full, root).replace(os.sep, "/"), full, info.st_size))
    found.sort(key=lambda item: item[0].lower())
    truncated = len(found) > _MAX_LISTED
    files: list[dict[str, Any]] = []
    ranked: list[tuple[int, int, int]] = []
    seen: set[str] = set()
    for rel, full, size in found[:_MAX_LISTED]:
        name = _clean(rel)
        while name in seen:
            name += "_"
        seen.add(name)
        digest = hashlib.sha256()
        head = b""
        try:
            with open(full, "rb") as fh:
                head = fh.read(8)
                digest.update(head)
                while chunk := fh.read(1024 * 1024):
                    digest.update(chunk)
        except OSError:
            continue
        files.append({"name": name, "size": size, "sha256": digest.hexdigest(), "_full": full})
        if 0 < size <= file_cap:
            ranked.append((_interest(name, head), size, len(files) - 1))
    payloads: list[tuple[int, bytes]] = []
    for _rank, _size, index in sorted(ranked)[:_MAX_ANALYSED]:
        try:
            with open(files[index]["_full"], "rb") as fh:
                payloads.append((index, fh.read()))
        except OSError:
            continue
    for item in files:
        item.pop("_full", None)
    return files, sorted(payloads), truncated


def _extract(data: bytes, package: str, password: str, timeout: int, file_cap: int) -> dict:
    os.makedirs(settings.unpack_tmp_dir, exist_ok=True)
    work = tempfile.mkdtemp(prefix="unpack-", dir=settings.unpack_tmp_dir)
    try:
        sample = os.path.join(work, "sample.bin")
        with open(sample, "wb") as fh:
            fh.write(data)
        os.chmod(sample, 0o400)  # read, never run
        out_dir = os.path.join(work, "out")
        os.mkdir(out_dir)
        code, note = _run(command(package, sample, out_dir, password), work, out_dir, timeout)
        files, payloads, truncated = harvest(out_dir, file_cap)
        if code == -2:
            return {"status": "not_available", "error": f"{_TOOL.get(package, '7-Zip')}: {note}"}
        if not files:
            wrong = "password" in note.lower() or "encrypted" in note.lower()
            return {
                "status": "error",
                "error": "Wrong password, or the archive is encrypted"
                if wrong
                else (note[:300] or "Nothing could be unpacked from this file"),
            }
        return {
            "status": "ok",
            "kind": package,
            "label": LABELS.get(package, package),
            "tool": _TOOL.get(package, "7-Zip"),
            "files": files,
            "total_files": len(files),
            "total_size": sum(int(f["size"]) for f in files),
            # The tool stopped early (limit, timeout, damaged or partly
            # protected package): what was written before is still shown.
            "truncated": truncated or code != 0,
            "note": ""
            if code == 0
            else (note[:300] or "the tool stopped before the end: the list may be incomplete"),
            "size": len(data),
            "_payloads": payloads,
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


async def extract(
    data: bytes, name: str = "", password: str = "", package: str = ""
) -> dict[str, Any]:
    """Unpack an installer or an archive. The result lists every file found
    (name, size, hash); ``_payloads`` holds the content of the ones worth
    analysing, as (index in ``files``, bytes). The sample is not executed."""
    if not settings.unpack_enabled:
        return {"status": "disabled", "error": "Unpacking is disabled on this instance"}
    package = kind(data, name) or (package if package in LABELS else "")
    if not package:
        return {"status": "error", "error": "Not an installer or an archive this tool can unpack"}
    if not available(package):
        return {
            "status": "not_available",
            "error": f"{_TOOL.get(package, '7-Zip')} is not installed on this server",
        }
    from . import efa_svc

    timeout = max(10, int(settings.unpack_timeout))
    try:
        return await asyncio.to_thread(
            _extract, data, package, password[:200], timeout, efa_svc.binary_cap()
        )
    except Exception as exc:  # a tool failure must not break the request
        log.warning("unpack failed: %s", exc)
        return {"status": "error", "error": str(exc)[:300]}
