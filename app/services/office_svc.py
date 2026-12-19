"""Office documents: macros, indicators, embedded objects and links (oletools).

The document is parsed by ``office_worker.py`` in its own process, with a bare
environment, memory, time and file-size limits, and a working folder that is
deleted afterwards. oletools only reads the file's structures: no macro is
run, no link is followed, nothing is rendered.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from ..config import settings

log = logging.getLogger(__name__)

_WORKER = str(Path(__file__).with_name("office_worker.py"))
_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OOXML_DIRS = ("word/", "xl/", "ppt/", "visio/")
_VBA_EXT = (".vba", ".bas", ".vbs", ".cls", ".frm")
_PASSWORD = re.compile(r"^[^\x00-\x1f\x7f]{1,128}$")
_MAX_OUTPUT = 40 * 1024 * 1024


def kind(data: bytes, ext: str = "") -> str:
    """'ole', 'rtf', 'ooxml', 'slk' or 'xml' for a document oletools can read;
    '' otherwise."""
    head = data[:8]
    if head == _OLE:
        return "ole"
    if data[:5].lower() in (b"{\\rtf", b"{\\rt1") or data[:4] == b"{\\rt":
        return "rtf"
    if head[:4] == b"PK\x03\x04":
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()[:3000]
        except Exception:
            return ""
        if "[Content_Types].xml" in names and any(n.startswith(_OOXML_DIRS) for n in names):
            return "ooxml"
        return ""
    if data[:4] == b"ID;P" and ext in (".slk", ".csv", ".xls", ""):
        return "slk"
    if b"<?mso-application" in data[:400] or b"schemas-microsoft-com:office:word" in data[:2000]:
        return "xml"
    if ext in _VBA_EXT and b"\x00" not in data[:4000]:
        return "vba"  # macro source kept as text: olevba reads it as it is
    return ""


def available() -> bool:
    try:
        import oletools  # noqa: F401
    except Exception:
        return False
    return True


def _limits() -> None:  # pragma: no cover - runs in the child process, POSIX only
    import resource

    mem = settings.office_memory_mb * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
    resource.setrlimit(resource.RLIMIT_FSIZE, (200 * 1024 * 1024, 200 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
    os.setsid()


def _run(args: list[str], cwd: str, timeout: int) -> tuple[int, str, str]:
    """Run the worker with a bare environment: no secret, no proxy setting."""
    env = {"PATH": os.environ.get("PATH", ""), "HOME": cwd, "TMPDIR": cwd, "PYTHONUTF8": "1"}
    if os.name != "posix":  # development on Windows needs these to start Python
        env.update({k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP") if k in os.environ})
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
        proc.stdout[:_MAX_OUTPUT].decode("utf-8", "replace"),
        proc.stderr[-4000:].decode("utf-8", "replace"),
    )


def _analyse_sync(data: bytes, password: str, timeout: int) -> dict[str, Any]:
    work = tempfile.mkdtemp(prefix="office_")
    try:
        out_dir = os.path.join(work, "out")
        os.mkdir(out_dir)
        sample = os.path.join(work, "document.bin")
        with open(sample, "wb") as fh:
            fh.write(data)
        args = [sys.executable, "-I", _WORKER, sample, out_dir]
        if password:
            args.append(password)
        code, out, err = _run(args, work, timeout)
        if code == -1:
            return {"status": "timeout", "error": err}
        try:
            result = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            log.warning("office worker failed (%s): %s", code, err[-300:])
            tail = err.strip().splitlines()[-1][:200] if err.strip() else f"exit code {code}"
            return {"status": "error", "error": f"The document could not be parsed ({tail})"}
        if not isinstance(result, dict):
            return {"status": "error", "error": "The document could not be parsed"}
        # Embedded objects: hand the bytes back for the caller to analyse.
        payloads: list[tuple[int, bytes]] = []
        for index, obj in enumerate(result.get("objects") or []):
            name = obj.pop("file", None)
            if not name or not re.fullmatch(r"obj_\d+\.bin", str(name)):
                continue
            try:
                with open(os.path.join(out_dir, name), "rb") as fh:
                    content = fh.read()
            except OSError:
                continue
            obj["sha256"] = hashlib.sha256(content).hexdigest()
            payloads.append((index, content))
        result["_payloads"] = payloads
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


async def analyse(data: bytes, password: str = "", ext: str = "") -> dict[str, Any]:
    """Static analysis of an Office document.

    Returns status 'ok', 'encrypted' (a password is needed), 'disabled',
    'not_available', 'timeout' or 'error'. Under ``_payloads`` come
    (object index, bytes) pairs for the embedded objects: the caller stores
    them as files of their own and must remove the key.
    """
    if not settings.office_enabled:
        return {"status": "disabled", "error": "Document analysis is turned off on this server"}
    if not available():
        return {"status": "not_available", "error": "oletools is not installed on this server"}
    if not kind(data, ext):
        return {"status": "error", "error": "Not an Office or RTF document"}
    if password and not _PASSWORD.match(password):
        return {"status": "error", "error": "That password cannot be used"}
    timeout = settings.office_timeout
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_analyse_sync, data, password, timeout), timeout=timeout + 20
        )
    except TimeoutError:
        return {"status": "timeout", "error": f"timed out after {timeout}s"}
